/*
 * collector.h - eBPF 采集器统一接口
 *
 * 设计依据：设计文档 V1.1 §5.1（BPF Loader 职责）、§9（事件传输）、
 *           §17.2（模块接口）、§17.3（错误处理）
 *
 * 设计要点：
 *   加载方式有两条独立实现（A: skeleton，B: manual），但它们对外暴露
 *   完全相同的一组接口。调用方（runner）不感知差异，因此事件校验、
 *   队列写入、丢失统计只有一份代码。
 *
 *   选择通过编译期决定：KMSCOPE_LOADER_MANUAL 或 KMSCOPE_LOADER_SKELETON。
 */
#ifndef KMSCOPE_COLLECTOR_H
#define KMSCOPE_COLLECTOR_H

#include <stdint.h>

#include "event.h"
#include "event_queue.h"
#include "page_fail.h"

/* 采集器配置（与设计文档 §18.2 配置文件字段对应） */
struct collector_config {
    const char *bpf_obj_path;   /* BPF 对象文件路径，必填 */
    unsigned ring_buffer_bytes; /* Ring Buffer 大小，默认 8 MiB */
    size_t queue_capacity;      /* 用户态队列容量，默认 65536 */
    int enable_alloc;           /* 是否挂载 kmalloc */
    int enable_free;            /* 是否挂载 kfree */
/*
 * 是否补采 kmem_cache_free 中 kmalloc 家族的释放事件。
 *
 * 目的：验证"duplicate_alloc 源于未采集的释放路径"这一假说。
 * 默认关闭——它会引入额外的采集路径与事件量，
 * 必须先经过对比实验确认收益，才能考虑默认开启。
 */
    int enable_cache_free;

    /*
     * 是否补采 kfree_rcu()/kvfree_rcu() 的延迟释放事件。
     *
     * 目的：验证 duplicate_alloc 是否源于 RCU 延迟释放路径。
     * 同时挂两条互斥路径：
     *   __kfree_rcu_sheaf     —— 6.18+/7.0 的 SLUB sheaf 快路径（对象进入
     *                            per-CPU 捆，最终由 static 的
     *                            __kmem_cache_free_bulk 释放，无 tracepoint）；
     *   kmem_cache_free_bulk  —— 老内核的 kvfree_rcu 批量通道，也是 sheaf
     *                            返回 false 或 PREEMPT_RT 跳过 sheaf 时的
     *                            实际释放点。
     * 同一对象正常只走其中一条；sheaf 返回 false 的回落会被两个探针
     * 各报一次，第二次必为未命中账本，不影响账本正确性。
     * 默认关闭——同样是需要先对比实验确认收益的额外采集路径。
     */
    int enable_bulk_free;

    /*
     * 是否采集调用栈（§11 Allocation Fingerprint 的前置）。
     *
     * 默认关闭：栈采集有明显开销（每次事件都要 unwind 内核栈），
     * 高事件速率下会显著增加 Ring Buffer 压力。
     * 启用后账本可按分配路径聚合，输出热点列表。
     */
    int enable_stacks;

    /*
     * 是否采集页面分配失败事件（§4.3 P2）。
     *
     * 默认关闭：kretprobe 必须对【每一次】分配（含成功）做入口暂存与
     * 返回查询，开销落在全部分配路径上。由 --page-fail 显式启用。
     *
     * 采集失败需要 kprobe/kretprobe 探测分配器入口，按内核版本三选一：
     * __alloc_frozen_pages_noprof（6.16+）→ __alloc_pages_noprof（6.11~6.15）
     * → __alloc_pages（5.x）；mm_page_alloc tracepoint 只覆盖成功，
     * 因此不能用它替代。
     */
    int enable_page_fail;

    /*
     * 是否启用合成失败注入（仅仪器验证，默认关闭）。
     *
     * 与编译期的 KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER 构成双门禁：
     * 宏未定义时 CLI 直接拒绝该参数；宏已定义时仍需本字段为 1，
     * 才会写入 .rodata 的 inject_synthetic。
     *
     * 之所以默认关闭且不进入配置文件：配置文件是长期留存的，
     * 一旦被写入 enable_synthetic_fail=true，后续所有采集都会产生
     * 伪造的失败事件。它只允许通过一次性命令行参数开启。
     */
    int enable_synthetic_fail;
};

/* 运行期统计。每个计数都有明确层次，禁止合并（§9.3） */
struct collector_stats {
    /* 内核侧 */
    uint64_t kernel_submit_fail;   /* Ring Buffer reserve 失败次数 */
    /* 传输层 */
    uint64_t ringbuf_consumed;     /* 从 Ring Buffer 取出的记录数 */
    uint64_t event_size_mismatch;  /* 记录长度与结构体定义不符（结构漂移） */
    uint64_t event_zero_timestamp; /* 时间戳为 0：数据源异常，无法排序 */
    uint64_t malformed_event;      /* 真正无法解释的异常（长度不符 + 零时间戳） */
    uint64_t unknown_type;         /* type 不属 ALLOC/FREE 的记录数 */
    /*
     * 以下两类是"合法但无对象"的事件，不是数据异常，必须与 malformed 分开：
     *   free  addr==0 : kfree(NULL)，内核 no-op，tracepoint 仍会触发
     *   alloc addr==0 : 分配失败返回 NULL，是真实内核行为
     */
    uint64_t event_null_addr_free;
    uint64_t event_null_addr_alloc;
    /* 用户态 */
    uint64_t userspace_queue_drop; /* 队列满丢弃数 */
    uint64_t enqueued;             /* 成功入队数 */

    /*
     * free 事件来源拆分。
     * 补采 kmem_cache_free 后必须区分来源，否则无法判断
     * 新增的 free 是来自 kfree 还是补充路径。
     */
    uint64_t free_from_kfree;
    uint64_t free_from_cache_free;
    uint64_t free_from_bulk_free;
    /* 来自 kfree_rcu 延迟释放补采（sheaf 快路径）的事件数 */
    uint64_t free_from_kfree_rcu;

    /*
     * cache_free 事件的地址匹配结果（验证假说的核心证据）。
     *
     * 补采 kmem_cache_free 会收到所有 slab cache 的 free，其中绝大部分
     * 与我们无关（dentry/inode/skb 等）。用账本的地址匹配来区分：
     *   cache_free_matched   : 命中了活动记录 => 这是一次 kmalloc 对象的
     *                          cache_free 释放，正是要找的缺失路径
     *   cache_free_unmatched : 未命中 => 无关 cache，不进入账本
     *
     * 这个统计不依赖任何 cache 命名约定，因此不受内核版本差异影响。
     */
    uint64_t cache_free_matched;
    uint64_t cache_free_unmatched;

    int kernel_submit_fail_readable; /* 统计 map 是否可读 */
    int cache_free_enabled;          /* 本次是否启用了 cache_free 补采 */
    int bulk_free_enabled;           /* 本次是否启用了 bulk_free 补采 */

    /*
     * 页面分配失败事件（§4.3 P2）。
     *
     * 为什么要放进 collector_stats 而不是另一路统计：
     * 它是采集器的产物，必须与 kernel_submit_fail 等一样由采集器
     * 内部累加、通过 km_collector_get_stats() 单一来源读取。
     *
     * measured=0 表示未采集；此时计数为 0 不得解读为"没有失败"。
     */
    struct page_fail_stats page_fail;
};

struct km_collector;

/* 打开并加载（不附带）。失败时通过 errbuf 输出 libbpf 上下文。 */
int km_collector_open(const struct collector_config *cfg,
                      struct km_collector **out, char *errbuf, size_t errlen);

/* 附加全部已启用的 tracepoint。返回 0 表示至少一个成功。 */
int km_collector_attach(struct km_collector *c, char *errbuf, size_t errlen);

/*
 * 预先打开传输通道（Ring Buffer 或 perf buffer）。
 *
 * 必须在 attach 之前调用：perf 通道如果不先为每个 CPU 建好 perf event，
 * attach 之后到首次 poll 之间提交的事件会因 helper 失败而丢失
 * （实测 10 秒采集丢约 10%）。Ring Buffer 路径提前创建也无副作用。
 */
int km_collector_open_transport(struct km_collector *c,
                                struct km_event_queue *q);

/* 轮询传输通道一次，把事件写入队列。timeout_ms<0 表示阻塞等待。 */
int km_collector_poll(struct km_collector *c, struct km_event_queue *q,
                      int timeout_ms);

/* 绑定 Ring Buffer 回调使用的队列（必须在 poll 之前调用） */
void km_collector_set_queue(struct km_collector *c, struct km_event_queue *q);

/* 读取内核侧提交失败计数并累加进 stats */
void km_collector_refresh_stats(struct km_collector *c,
                                struct collector_stats *stats);

/*
 * 取出采集器内部的权威统计（含 Ring Buffer 消费数、格式异常数、
 * 未知 type 数、入队数与队列丢弃数）。
 *
 * 注意：这些计数由 Ring Buffer 回调在采集器内部累加，调用方不能自己
 * 维护一份副本——否则会出现"采集正常但报告显示 0 事件"的静默错误。
 * 原因：km_collector_refresh_stats 只同步内核侧 map 计数，
 *       传输层与用户态的计数必须通过本接口获取。
 */
void km_collector_get_stats(const struct km_collector *c,
                            struct collector_stats *out);

/* 停止采集：detach + 关闭 Ring Buffer。可重复调用。 */
void km_collector_stop(struct km_collector *c);

/* 完全释放。内部会先调用 stop。 */
void km_collector_destroy(struct km_collector *c);

/* 当前加载方式名称，用于报告与自检输出（"manual" / "skeleton"） */
const char *km_collector_loader_name(const struct km_collector *c);

/*
 * 诊断数据：kmem_cache_free 补采为何没有产出事件。
 *
 * 三态区分（这是排障的关键，不能笼统说"没生效"）：
 *   seen == 0        : 程序从未被触发 —— 附加失败或事件名不匹配
 *   seen > 0, matched == 0 : 程序触发了，但没有任何 cache 名通过过滤
 *   matched > 0      : 过滤有效，问题在别处
 *
 * sample 是被拒绝的第一个 cache 名（原样 8 字节 ASCII）。
 */
struct collector_cache_free_diag {
    uint64_t seen;
    uint64_t matched;
    uint64_t sample_packed;
    int stat_readable;
    int sample_readable;
};

void km_collector_get_cache_free_diag(const struct km_collector *c,
                                      struct collector_cache_free_diag *out);

/*
 * 延迟释放补采实际使用的探针。不同内核版本走不同路径，必须向外报告：
 * 两者的"命中率"含义相同，但覆盖范围不同，混在一起会让读者误判假说。
 *
 *   SHEAF : __kfree_rcu_sheaf（6.18+/7.0 的 SLUB sheaf 快路径，覆盖绝大多数）
 *   BULK  : kmem_cache_free_bulk（老内核的 kvfree_rcu 批量通道，
 *           也是 sheaf 快路径失败后的回落）
 *   BOTH  : 两者都挂上。两条路径互斥；sheaf 返回 false 的极少回落会被
 *           两个探针各报一次，第二次因账本已移除而进入未命中，不影响账本。
 */
enum km_bulk_free_mode {
    KM_BULK_FREE_MODE_NONE = 0,
    KM_BULK_FREE_MODE_SHEAF = 1,
    KM_BULK_FREE_MODE_BULK = 2,
    KM_BULK_FREE_MODE_BOTH = 3,
};

/*
 * 诊断数据：延迟释放补采的覆盖情况。
 *
 *   seen == 0            : 程序从未被触发——附加失败或符号不匹配
 *   seen > 0, emitted==0 : 触发了但没有可读的指针（仅 bulk 模式可能：
 *                          p/size 为空；sheaf 模式按单对象采集，必有提交）
 *   skipped > 0          : 存在未采集的指针（超出单次展开上限或读取失败；
 *                          sheaf 模式按单对象采集，skipped 恒为 0）
 */
struct collector_bulk_free_diag {
    uint64_t seen;
    uint64_t emitted;
    uint64_t skipped;
    int stat_readable;
    int mode; /* enum km_bulk_free_mode */
};

void km_collector_get_bulk_free_diag(const struct km_collector *c,
                                     struct collector_bulk_free_diag *out);

/*
 * 读取某个 stack_id 对应的栈帧地址列表。
 *
 * 返回实际帧数；0 表示无此栈或未启用栈采集；负值表示参数错误。
 *
 * 调用方负责提供 frames 缓冲（建议 32 帧以上）。
 * 返回的地址需要经受 ksymtab_resolve 才能变成可读符号。
 */
int km_collector_get_stack(const struct km_collector *c, int32_t stack_id,
                           uint64_t *frames, size_t max_frames);

/* 校验一条事件是否结构合法；不合法返回 0 */
int km_event_validate(const struct km_mem_event *ev);

/*
 * 把一条已校验的事件入队，并同步更新统计。
 * 返回 0=已入队；-1=格式非法；-2=队列满丢弃；-3=type 未知。
 * 供两条加载路径的 Ring Buffer 回调共用。
 */
int km_collector_enqueue_event(struct km_event_queue *q,
                               struct collector_stats *stats,
                               const struct km_mem_event *ev);

#endif /* KMSCOPE_COLLECTOR_H */
