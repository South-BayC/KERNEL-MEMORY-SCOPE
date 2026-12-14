/*
 * page_fail.h - 页面分配失败事件（§4.3 P2「更多页面分配/释放事件」）
 *
 * 设计依据：设计文档 V1.1 §4.3（P2 扩展能力）、§8.2（事件结构）、
 *           §12.4 / §12.5（高阶页风险解释与失败事件证据）、§19.1（内存有界）
 *
 * 为什么必须自己探测内核函数，而不能用现成 Tracepoint
 * ==================================================
 * kmem/mm_page_alloc 这个 Tracepoint 只在【分配成功之后】触发，
 * 分配失败根本不会走到它。因此"分配失败"在 Tracepoint 层面不可观测，
 * 只能对分配器入口/返回做 kprobe + kretprobe：
 *   入口  kprobe   : 暂存 order / gfp_flags / preferred_nid
 *   返回  kretprobe: 返回值为 NULL 即判定失败
 *
 * 符号差异（必须显式处理，不能猜）
 * ================================
 * 内核 6.16 起把 buddy 分配器的"心脏"改名为 __alloc_frozen_pages_noprof，
 * 公共入口 alloc_pages、vma_alloc_folio 全部汇入它；
 * __alloc_pages_noprof 退化成只服务少数旧调用方的包装函数。
 *
 * 实测教训（内核 7.0.0）：只探测 __alloc_pages_noprof 时，
 * 自检里 512 次管道页框分配 + 1.6 万次匿名缺页，入口计数仍为 0，
 * 而同期只有 18 次旧调用方命中——热路径根本不经过这个符号。
 * 因此必须按"最深且唯一"的原则挑入口：
 *   1. __alloc_frozen_pages_noprof  （6.16+ 核心，7.x 首选）
 *   2. __alloc_pages_noprof         （6.11~6.15 核心）
 *   3. __alloc_pages                （5.x 旧内核）
 * 三者前三个参数一致：
 *   struct page *f(gfp_t gfp, unsigned int order, int preferred_nid, ...)
 * 因此参数偏移可用同一套 PT_REGS_PARM1/2/3 读取。
 *
 * 只挂一个符号：新符号是旧符号的下层，同时挂会重复计数。
 * 三者都不存在时必须标 UNAVAILABLE，不得静默降级成"没有失败"。
 *
 * 能力边界（必须随结论一起输出）
 * ============================
 * 失败时分配器返回 NULL，拿不到 struct page *，
 * 因此【无法知道这次失败发生在哪个 Zone / 迁移类型上】。
 * 本模块只记录请求侧参数，不做因果结论。
 *
 * 开销
 * ====
 * kretprobe 必须对【每一次】分配（含成功）做入口暂存与返回查询，
 * 开销落在全部分配路径上。因此默认关闭，由 --page-fail 显式启用。
 */
#ifndef KMSCOPE_PAGE_FAIL_H
#define KMSCOPE_PAGE_FAIL_H

/*
 * 类型来源与 event.h 保持同一约定：
 *   BPF 侧由 vmlinux.h 提供，用户态由 <linux/types.h> 提供。
 */
#ifdef __VMLINUX_H__
/* BPF 侧：类型由 vmlinux.h 提供；渲染接口不参与 BPF 编译 */
#else
/*
 * 用户态需要 __u64 与 uint64_t/size_t 两套类型：
 *   __u64 等来自 <linux/types.h>（与 event.h 保持一致）
 *   uint64_t/size_t 来自 <stdint.h>/<stddef.h>
 * 不能只靠 strbuf.h 传递，否则本头文件单独被包含时会缺类型。
 */
#include <stddef.h>
#include <stdint.h>

#include <linux/types.h>

#include "strbuf.h"
#endif

/*
 * 单条失败记录（Ring Buffer 记录，40 字节，8 字节对齐，无隐式填充）。
 *
 * 字段顺序不可随意调整：Ring Buffer 记录必须保持 8 字节对齐。
 *   timestamp_ns   : 单调时钟纳秒，与 km_mem_event / Buddy 帧同源（§14.1）
 *   gfp_flags      : 请求的分配标志（入口探针读出）
 *   order          : 请求的 Order；KM_PAGE_FAIL_ORDER_UNKNOWN 表示未配对到入口
 *   preferred_nid  : 请求偏好 NUMA 节点；负数表示未指定
 *   pid / tid      : 事件发生时上下文
 *   stack_id       : 请求侧调用栈（入口 kprobe 采集）；-1 表示未采集
 *   reserved       : 对齐保留位，必须为 0（保持记录 8 字节对齐）
 *
 * 调用栈只在 Order >= KM_PAGE_FAIL_STACK_MIN_ORDER 时采集：
 * 每次分配入口都 unwind 内核栈的开销过大，而高阶分配本身很少。
 * 低阶失败的 stack_id 恒为 -1，报告必须显示"未采集"而不是空栈。
 *
 * 不记录最终 Zone / 迁移类型：失败时分配器返回 NULL，没有 page 指针，
 * 这些信息在失败路径上不存在，编造会变成"看似精确的错误结论"。
 * 实际附加的入口符号记录在 page_fail_stats.symbol_kind（用户态已知）。
 *
 * 尺寸 40 字节：两个 __u64（16）+ 六个 __u32（24），无填充。
 */
struct km_page_fail_event {
    __u64 timestamp_ns;
    __u64 gfp_flags;
    __u32 order;
    __s32 preferred_nid;
    __u32 pid;
    __u32 tid;
    __s32 stack_id;
    __u32 reserved;
};

/*
 * 调用栈采集门槛：只有 Order >= 该值的失败请求才在入口抓栈。
 *
 * 为什么不是所有 Order：入口 kprobe 对每一次分配都要执行，
 * 每次都 unwind 内核栈会让高频 Order 0 分配产生不可接受的开销。
 * 高阶分配（>=4）数量少、失败后果重，是"失败调用栈"最值得采的部分。
 * 低阶失败的 stack_id 为 -1，UI/报告必须显示"未采集"。
 */
#define KM_PAGE_FAIL_STACK_MIN_ORDER 4

/* 单条失败样本的符号化调用栈文本长度（落盘用，约 10~12 帧）。 */
#define KM_PAGE_FAIL_STACK_TEXT 512

/*
 * 入口暂存栈深：入口探针把请求压栈，返回探针弹栈配对。
 *
 * 为什么放在头文件里：BPF 侧用它定义 map value 的数组长度，用户态用它
 * 解释 stack_overflow 的失配上界（每次溢出最多丢弃 DEPTH 个在途帧）。
 * 两处各写一份必然漂移；一旦不一致，报告的归因结论就会算错。
 *
 * 为什么从 4 提到 8：真机重负载（4 进程 × 256 MiB 触发交换/回收）
 * 实测 16% 的入口因栈满被丢弃、约 65% 的分配配不到请求参数
 * （若此时发生失败，就只能计入"参数缺失"）。
 * 8 层本身把 map value 从 72 字节增到 136 字节；加入 stack_id 后
 * 为 200 字节，4096 个 tid 槽共约 800 KB，仍满足 §19.1 的有界要求。
 */
#define KM_PAGE_FAIL_DEPTH 8

/*
 * "请求参数不可知"的哨兵 Order。
 *
 * 入口探针被跳过（同 CPU 上已有 BPF 程序运行时内核会静默跳过）、
 * 或该帧被栈溢出丢弃时，这次失败的 order/gfp 根本不存在，
 * 但【失败本身必须计数】——否则失败总次数会系统性偏小。
 *
 * 不能用 0 冒充：order=0 是合法请求，会被读成"真的请求了 Order 0"。
 * 用户态据此只把它计入 total 与时间轴，不进入 Order 直方图与样本环。
 */
#define KM_PAGE_FAIL_ORDER_UNKNOWN 0xFFFFFFFFu

/*
 * 合成失败注入的最小 Order（仅用于仪器验证，默认关闭）。
 *
 * 背景：开发机内核未启用 CONFIG_FAULT_INJECTION，既没有
 * /sys/kernel/debug/fail_page_alloc，也无法在运行时打开，因此
 * 制造不出真实的 Order 9 分配失败。为了验证
 * "kretprobe → ringbuf → 聚合 → JSON → 报告" 这条链路本身是否正确，
 * 允许在编译期把本宏设为最小 Order，由返回探针把达到该 Order 的
 * 【成功返回】伪装成 NULL。
 *
 * 三个条件必须同时满足，缺一不可：
 *   1. 编译期本宏 > 0（默认 -1 关闭，生产构建永不包含注入逻辑）；
 *   2. 运行时 .rodata 中 inject_synthetic = 1（--inject-synthetic）；
 *   3. 已启用 --page-fail。
 *
 * 它只改变【观测侧的判定】，不改变内核对分配的真实处理：
 * 被伪装的分配在内核里依然成功。因此合成模式下【不能】用请求侧
 * 失败数做交叉验证——两侧故意不一致，这是设计使然而非缺陷。
 *
 * 取值 9 与 fail_page_alloc 的 min-order=9 语义一致：只让大页级
 * 请求进入事件流，避免 Order 0 的高频分配打满 Ring Buffer。
 *
 * 能力边界（必须随结论一起输出）：
 * 合成注入只能证明"有失败事件时，本工具记录与上报正确"，
 * 不能证明"内核真实失败一定经过所挂入口符号"，也不构成
 * "碎片化导致分配失败"的因果证据（§12.5）。
 */
#ifndef KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER
#define KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER (-1)
#endif

/*
 * 入口符号类别。写入每条记录，便于跨会话核对采集的是哪个函数。
 *
 * 数值只增不改：1/2 已进入历史会话的 JSON，改动会让旧数据无法解释。
 */
enum km_page_fail_symbol {
    KM_PAGE_FAIL_SYMBOL_NONE = 0,      /* 未探测到可用符号 */
    KM_PAGE_FAIL_SYMBOL_NOPROF = 1,    /* __alloc_pages_noprof（6.11~6.15 核心） */
    KM_PAGE_FAIL_SYMBOL_ALLOC_PAGES = 2, /* __alloc_pages（5.x 旧内核） */
    KM_PAGE_FAIL_SYMBOL_FROZEN = 3     /* __alloc_frozen_pages_noprof（6.16+ 核心） */
};

/*
 * Order 直方图槽位：0..10 各一槽，最后一槽为 Order>=11 的溢出桶。
 * 内核 MAX_ORDER 通常为 11（Order 0..10 合法），超出只可能来自
 * 异常输入，单独计数而不是丢弃。
 */
#define KM_PAGE_FAIL_ORDER_SLOTS 12
#define KM_PAGE_FAIL_ORDER_MAX 11

/*
 * 逐事件样本环容量。
 *
 * 为什么不是全量保留：内存压力大的机器上失败次数可达上万，
 * 全量落盘会让会话文件无界增长（§19.1 内存/存储有界）。
 * 总次数与直方图始终精确；样本只用于事后看具体请求形态，
 * 丢弃多少条会由 samples_dropped 明确给出。
 */
#define KM_PAGE_FAIL_SAMPLE_CAPACITY 1024

/*
 * 按 1 秒槽位的时间序列容量。
 *
 * 与 Buddy 帧并排展示时需要一个共同的时间轴；Buddy 帧由另一个线程
 * 按标称间隔写入，无法与之严格逐帧配对，因此这里用失败事件自身的
 * 单调时间戳做 1 秒分桶，并在报告中声明"不能当作逐帧因果配对"。
 */
#define KM_PAGE_FAIL_MAX_BUCKETS 512

/*
 * 页面失败探针的 per-CPU 附加上限。
 *
 * 为什么必须 per-CPU：kprobe 走 perf_event 的 kprobe PMU，
 * 内核在 trace_kprobe.c 里用 this_cpu_ptr(call->perf_events) 取事件，
 * 即 perf event 按 CPU 分区存储。libbpf 的
 * bpf_program__attach_kprobe_opts() 把 cpu 固定写 0，
 * 于是只能收到 CPU 0 上的调用（实测 3 秒仅 entry_seen=1）。
 *
 * 4096 覆盖常见内核的 NR_CPUS 上限；每 CPU 两条 link（入口+返回），
 * 实际占用 4096 × 2 × 8 字节 ≈ 64 KB。
 */
#define KM_PAGE_FAIL_MAX_CPUS 4096

/*
 * 以下全部为【用户态专用】声明（结构与函数），BPF 编译单元只需要上面的
 * 事件结构体与枚举。统一用一个条件块隔离，避免重复嵌套导致条件不闭合，
 * 同时避免 BPF 侧因缺少 stdint/stddef 而编译失败。
 *
 * 采集侧聚合结果：全部计数精确；只有逐事件样本是有界的。
 */
#ifndef __VMLINUX_H__

struct page_fail_stats {
    /*
     * measured : 本次会话是否真的尝试并成功建立了失败探测。
     *   0 表示"未采集"。此时所有计数为 0，报告必须渲染成"未采集"
     *   而不是"失败 0 次"——两者含义完全不同（§16.3 同一原则）。
     */
    int measured;
    int attach_ok;
    int symbol_kind; /* enum km_page_fail_symbol */

    /*
     * 诊断计数是否真的读到了。
     *
     * 为什么必须有：refresh_stats 若找不到 page_fail_stat map、
     * 或 lookup 失败，所有计数会静默保持 0，与"探针确实没触发"
     * 完全无法区分。缺少这个标志时，一个读不到 map 的缺陷
     * 会被误判成"探针失效"而反复排查错误方向。
     */
    int stat_readable;

    /*
     * 探针自证：判定"失败 0 次"这个结论是否可信。
     *
     * 只有 stat_readable 不够。实测出现过 stat_readable=true、但全部计数
     * 恒为 0 的组合：探针看起来附加成功，BPF 程序却一次都没执行。
     * 仅凭"0"无法区分下面三种完全不同的原因，必须分别留证：
     *   rodata_enabled : 加载时 .rodata 中的 collect_page_fail 是否为 1
     *                    （写偏移错位会让整个程序被裁成空函数）
     *   kprobe_listed  : 内核 kprobes/list 中匹配该符号的条目数
     *                    （附加返回值正常、但探针没注册进内核时恒为 0）
     *   kprobe_expected: 按附加 CPU 数推算的应有条目数（入口+返回各一条）
     *   selftest_entry : 启动自检（主动制造页分配）期间入口探针触发次数
     *                    （探针在册、但符号没被调用时恒为 0）
     * 取值为负表示"未能核对"——与"核对结果为 0"必须区分，
     * 否则权限不足或文件缺失会被误读成确定性的失败。
     */
    int rodata_enabled;
    int kprobe_listed;
    int kprobe_expected;
    int selftest_entry;
    int selftest_exit;

    /*
     * 合成失败注入状态（仪器验证专用，见本文件顶部
     * KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER 的说明）。
     *
     * synthetic_mode     : 本次会话是否真的启用了注入（.rodata 回读结果）
     * synthetic_injected : 被伪造成失败的次数（诊断计数 [7]）
     *
     * 两者必须分开：模式已开启但 injected=0，说明观测期内没有达到
     * 阈值 Order 的请求，与"模式根本没生效"是完全不同的结论。
     *
     * total 包含 synthetic_injected，因此 total - synthetic_injected
     * 才是真实失败次数。合成数据不能被当成真实验证结论使用。
     */
    int synthetic_mode;
    uint64_t synthetic_injected;

    uint64_t total; /* 失败总次数（含未配对到请求参数的失败） */

    /*
     * 其中"没有请求参数"的失败次数。
     *
     * 失败计数必须精确，但参数无法凭空恢复：入口探针可能被内核的
     * BPF 递归保护静默跳过，或该帧已被栈溢出丢弃。
     * 这部分只进 total 与时间轴，不进 Order 直方图与样本环；
     * 单独列出是为了让"直方图之和 ≠ total"这件事可解释，
     * 而不是让消费者误以为丢数据。
     */
    uint64_t unattributed;

    /* Order 直方图：下标 0..10 为对应 Order，11 为 >=11 的溢出桶 */
    uint64_t order_hist[KM_PAGE_FAIL_ORDER_SLOTS];

    /*
     * 逐事件样本（环形，保留最近的）。
     * samples_head 为下一次写入位置；samples_kept 为当前有效样本数，
     * samples_dropped 为因环满而被覆盖的条数。
     */
    size_t samples_head;
    uint64_t samples_kept;
    uint64_t samples_dropped;
    struct km_page_fail_event samples[KM_PAGE_FAIL_SAMPLE_CAPACITY];

    /*
     * 符号化后的失败调用栈，与 samples[] 下标一一对应。
     *
     * 为什么不在 samples 里直接放字符串：samples 是 Ring Buffer 记录
     * 的副本，BPF 侧结构必须保持定长；栈文本只在用户态符号化后生成。
     * 指针为 NULL 表示本次会话尚未符号化（或加载符号表失败）。
     */
    char (*sample_stacks)[KM_PAGE_FAIL_STACK_TEXT];

    /* 首末失败时刻；total == 0 时无意义，用 has_timestamps 标记 */
    int has_timestamps;
    uint64_t first_ts_ns;
    uint64_t last_ts_ns;

    /*
     * 每秒失败计数序列。bucket_seconds 为槽位宽度（固定 1 秒），
     * bucket_count 为已用槽位数；超出 KM_PAGE_FAIL_MAX_BUCKETS 的部分
     * 计入 buckets_overflow。
     */
    uint64_t bucket_seconds;
    size_t bucket_count;
    uint64_t buckets[KM_PAGE_FAIL_MAX_BUCKETS];
    uint64_t buckets_overflow;

    /*
     * 采集期的附加诊断：有人把 --page-fail 打开了，但入口/返回探针
     * 只触发了一半（例如返回探针未能附加），此时 total 会恒为 0，
     * 报告必须能解释"为什么是 0"。
     */
    uint64_t entry_seen;   /* 入口探针触发次数（全部分配，含成功） */
    uint64_t exit_seen;    /* 返回探针触发次数 */
    uint64_t entry_missed; /* 返回时栈为空：入口未成功暂存，或该帧已被丢弃 */
    uint64_t submit_fail;  /* 失败事件 Ring Buffer reserve 失败次数 */

    /*
     * 用于区分"失配"的真实原因（实测教训）：
     * entry_missed 单独一项无法判断是嵌套、写入失败还是栈溢出。
     *   entry_update_fail : 暂存条目创建失败（map 满/写入被拒）
     *   stack_overflow    : 嵌套达到每线程栈深上限、被迫清空重来的次数
     *                       每次最多丢弃 KM_PAGE_FAIL_DEPTH 个尚未返回的帧，
     *                       这些帧返回时会逐个计入 entry_missed
     * 两者为 0 时，entry_missed 才可解释为"该线程未经过入口探针"。
     *
     * 注意"该线程未经过入口探针"也可能是内核行为，而不是缺陷：
     * 内核在同一 CPU 已有 BPF 程序执行时会静默跳过本次 kprobe
     * （kernel/trace/bpf_trace.c 的 bpf_prog_active 判断），
     * 而对应的返回探针未必处于同样状态，于是产生无法在 BPF 侧
     * 计数的失配。真机重负载实测约 0.73%，报告会给出无法归因的残差。
     */
    uint64_t entry_update_fail;
    uint64_t stack_overflow;

    char error[256]; /* 附加失败或不可用的原因；空串表示无异常 */
};

/* 以下函数只在用户态实现与调用；BPF 单元只使用事件结构体与枚举 */

/* 清零；measured=0（未采集），自证字段置 -1（未核对） */
void page_fail_stats_init(struct page_fail_stats *out);

/* 记录一条失败事件（由 Ring Buffer 回调调用）。时间戳为 0 时计入异常并丢弃。 */
void page_fail_stats_on_event(struct page_fail_stats *out,
                             const struct km_page_fail_event *ev);

/* 释放 sample_stacks（符号化文本数组）；可重复调用。 */
void page_fail_stats_free_stacks(struct page_fail_stats *s);

/*
 * 覆盖时长（秒），用于判断"观测窗口是否足以谈失败率"。
 * 无时间戳（total == 0）时返回 0。
 */
uint64_t page_fail_covered_seconds(const struct page_fail_stats *s);

/*
 * 渲染为 JSON 正文（以逗号结尾的对象成员，供 report_json.c 直接嵌入）。
 *
 * 独立成函数而不是由 report_json.c 直接内联，是为了让单元测试
 * 能直接验证"未采集"与"采集到 0 次"两种情形的渲染差异。
 *
 * 返回 0 成功。
 *
 * 只在用户态声明：BPF 编译单元没有 strbuf，也不做任何渲染。
 */
int page_fail_render_json_body(struct strbuf *out, int indent,
                               const struct page_fail_stats *s);

/* 符号类别的文本名（未知值回退 "unknown"） */
const char *page_fail_symbol_name(int symbol_kind);

#endif /* !__VMLINUX_H__：用户态专用声明结束 */

#endif /* KMSCOPE_PAGE_FAIL_H */
