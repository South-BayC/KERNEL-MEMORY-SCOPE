/*
 * ledger.h - Object Ledger 对象生命周期账本
 *
 * 设计依据：设计文档 V1.1 §10（Object Ledger）、§20.2（必测用例）、
 *           §23 阶段 2（验收标准）、§19.1（长时间运行内存有界）
 *
 * 核心定位（§10.1）：
 *   账本是"基于已观测事件建立的状态"，不是内核真实对象状态的绝对镜像。
 *   因此任何输出都必须附带采集质量信息，不得把账本数字当作精确真值。
 *
 * 关键不变式：
 *   1. 所有数据结构容量固定、有上限，长时间运行内存有界（§19.1）；
 *   2. 重复 alloc 禁止静默覆盖，必须计数并保留原记录（§10.3）；
 *   3. 释放归属使用"分配时"的 PID/TID，不是释放时（§10.4）；
 *   4. free 事件不提供大小时，使用 alloc 记录中的大小（§10.4）；
 *   5. 地址不是对象永久身份，复用视为新生命周期（§10.5）。
 *
 * 线程模型：
 *   本模块不含锁。调用方必须保证同一账本实例只被单一线程访问
 *   （当前设计为单消费线程，符合 §9.2 的早期方案）。
 */
#ifndef KMSCOPE_LEDGER_H
#define KMSCOPE_LEDGER_H

#include <stddef.h>
#include <stdint.h>

#include "event.h"
#include "ledger_diag.h"

/* 默认初始容量（活动对象槽位数） */
#define KM_LEDGER_DEFAULT_CAPACITY 65536

/*
 * 默认容量上限。达到上限后不再扩容，插入失败计数。
 *
 * 内存口径（必须与真实结构体一致，不能凭印象写）：
 *   struct ledger_slot = 48 字节记录 + 1 字节状态，8 字节对齐后为 56 字节。
 *   4,194,304 槽位 × 56 B ≈ 224 MiB（另加地址复用缓存 128 KiB）。
 * 实测参考：初始容量 1,048,576 槽位时 ledger.json 的
 * memory_bytes ≈ 56 MiB。
 *
 * 该上限只在负载因子 0.7 且已到 max_capacity 时才触发拒绝插入，
 * 正常采集远达不到；内存受限的目标可在初始化时传更小的 max_capacity。
 */
#define KM_LEDGER_DEFAULT_MAX_CAPACITY (1u << 22)

/*
 * "近期释放地址"缓存的容量（直接映射，非哈希表）。
 * 用于检测地址复用。内存固定为 cap * 8 字节。
 */
#define KM_LEDGER_FREED_CACHE 16384

/* 负载因子阈值：超过则扩容 */
#define KM_LEDGER_LOAD_NUM 7
#define KM_LEDGER_LOAD_DEN 10

/* 活动对象记录（§10.2） */
struct km_allocation_record {
    uint64_t address;            /* 会话内配对标识，非永久身份 */
    uint64_t size;               /* 分配大小（来自 alloc 事件） */
    uint64_t alloc_timestamp_ns; /* 分配时刻（单调时钟） */
    int64_t stack_id;            /* 调用栈标识，-1 表示未采集 */
    uint32_t alloc_pid;          /* 分配时 PID，归属分析用此项 */
    uint32_t alloc_tid;
    uint32_t flags;              /* 事件标志位（缺失信息） */
    uint32_t generation;         /* 该地址的代际号，每复用一次递增 */
};

/* 账本统计（§10.2 扩展） */
struct km_ledger_stats {
    /* 事件计数 */
    uint64_t alloc_events;
    uint64_t free_events;
    /* 当前活动状态 */
    uint64_t active_objects;
    uint64_t active_bytes;
    /* 累计流量（用于核对分配/释放字节总量） */
    uint64_t total_allocated_bytes;
    uint64_t total_freed_bytes;
    /* 异常与限制（全部必须向外报告） */
    uint64_t duplicate_alloc;    /* 同地址重复 alloc 且无中间 free */
    uint64_t unmatched_free;     /* free 找不到活动记录 */
    /*
     * 大对象 alloc 事件重投递的去重计数。
     *
     * 内核 __do_kmalloc_node() 对 size > KMALLOC_MAX_CACHE_SIZE（即
     * 2 * 页大小）的分配会触发两次 kmalloc tracepoint：
     * __kmalloc_large_node_noprof() 内部一次，返回后外层再一次
     * （v6.12 起各版本一致）。两次事件同地址、同大小、同线程、
     * 间隔极短，是同一次分配的重投递，不是真实的重复分配。
     * 这类事件单独计入本字段，不污染 duplicate_alloc。
     */
    uint64_t double_emit_dropped;
    uint64_t address_reuse;      /* 近期释放后同址再次分配 */
    uint64_t invalid_events;     /* 地址为 0 等无法入账的事件 */
    /*
     * 容量限制导致的插入拒绝计数。
     * 触发条件：负载因子达到阈值（0.7）且容量已达 max_capacity。
     * 注意这不是"表完全填满"——在高负载因子下继续线性探测
     * 性能会急剧退化，故提前拒绝。此时活动对象数已不可信。
     */
    uint64_t capacity_exceeded;
    uint64_t zero_size_alloc;    /* 分配大小为 0 的记录数 */
    /* 峰值，用于观察增长趋势 */
    uint64_t peak_active_objects;
    uint64_t peak_active_bytes;
    /* 时间范围 */
    uint64_t first_event_ns;
    uint64_t last_event_ns;
    /* 内部状态（供报告判断账本是否已饱和） */
    size_t capacity;
    size_t max_capacity;
};

struct km_ledger;

/*
 * 初始化账本。
 *   initial_capacity : 初始槽位数，0 表示使用默认值
 *   max_capacity     : 容量上限，0 表示使用默认值
 * 返回 0 成功，负值失败。
 */
int ledger_init(struct km_ledger **out, size_t initial_capacity,
                size_t max_capacity);

void ledger_destroy(struct km_ledger *l);

/*
 * 处理一条事件。
 * 返回 KM_OK 表示已处理（无论是否入账）；负值表示参数错误。
 * 各类异常通过 stats 中的独立计数体现，不通过返回值区分——
 * 因为账本必须"吞掉"异常并计数，不能因为单条异常事件中断采集。
 *
 * 额外提供一个 out 参数用于回传匹配结果：
 *   matched 为 1 表示这条 free 命中了活动记录（成功配对），
 *   为 0 表示未命中。调用方据此判断 cache_free 补采事件是否有价值。
 *   out 可为 NULL。
 */
struct km_ledger_match {
    /*
     * 事件的"实际入账"标志：
     *   alloc: 1 = 成功插入新记录；0 = 被 duplicate/capacity 拒绝
     *   free : 1 = 命中活动记录并成功配对；0 = 未匹配
     *
     * 调用方据此判断能否把该事件计入按路径聚合（§11），
     * 避免指纹统计与账本真实状态不一致。
     */
    int matched;

    /*
     * 该 alloc 被判定为"大对象事件重投递"并已去重。
     *
     * 为什么需要单独一位：matched 为 0 还可能是真实 duplicate 或容量拒绝，
     * 三者的窗口统计口径不同。重复投递是采集噪声，不应计入窗口 alloc 数
     * （否则大对象密集负载下 alloc-free 差值会系统性偏正，干扰
     * RULE-HEAP-001 的第二判据）；真实 duplicate 与容量拒绝则仍是
     * 发生过的 alloc 事件，必须保留。
     */
    int dedup;
};

int ledger_process_event_full(struct km_ledger *l,
                              const struct km_mem_event *ev,
                              struct km_ledger_match *out);

/* 简化接口，等同 ledger_process_event_full(l, ev, NULL) */
int ledger_process_event(struct km_ledger *l, const struct km_mem_event *ev);

/*
 * 查询地址是否在账本中有活动记录。
 *
 * 用途：补采 kmem_cache_free 时，必须在事件进入账本【之前】
 * 用本函数过滤无关对象，否则会污染 unmatched_free 与复用缓存。
 */
int ledger_is_tracked_address(struct km_ledger *l, uint64_t address);

/* 取统计快照 */
void ledger_get_stats(const struct km_ledger *l, struct km_ledger_stats *out);

/* 查询活动记录；不存在返回 NULL。主要用于测试与调试。 */
const struct km_allocation_record *ledger_find(const struct km_ledger *l,
                                               uint64_t address);

/*
 * 估算账本自身内存占用（字节），用于验证"长时间运行内存有界"。
 */
size_t ledger_memory_bytes(const struct km_ledger *l);

/*
 * 启用/获取重复分配诊断。
 * 诊断默认关闭；开启后会对每条 duplicate_alloc 采集上下文，
 * 并追踪该地址后续是否收到 free，用于给 duplicate 定性。
 *
 * 关闭时不产生任何额外开销（仅一次分支判断）。
 */
void ledger_enable_diag(struct km_ledger *l, int enable);
struct km_ledger_diag *ledger_diag(struct km_ledger *l);

/*
 * 设置大对象 alloc 事件重投递的去重窗口。
 *
 *   gap_ns : 两条同址同大小事件允许的最大间隔，0 表示关闭去重。
 *
 * 只对大对象（size > 2 * 页大小）生效：小对象走 slab 缓存，
 * 内核只触发一次 tracepoint；真实的大对象地址复用必须先经过释放，
 * 间隔远大于该窗口，因此不会被误吞。
 */
void ledger_set_double_emit_dedup(struct km_ledger *l, uint64_t gap_ns);

#endif /* KMSCOPE_LEDGER_H */
