/*
 * ledger_diag.h - 账本异常诊断（重复分配取证）
 *
 * 设计依据：设计文档 V1.1 §16.2（质量维度）、§14.1（时间对齐限制）
 *
 * 背景
 * ====
 * 实测 duplicate_alloc ≈ 0.96%（148/15420）。该数字会直接影响阶段 4 的
 * 数据质量判定，因此必须先定性，不能带着未证实的假设往下走。
 *
 * 两个候选假说
 * ============
 *   假说 A（事件重排）：
 *     BPF Ring Buffer 是单队列 FIFO，保证的是"写入顺序"，
 *     不是"事件发生的真实顺序"。多核并发时 CPU0 的 free(A) 可能
 *     比 CPU1 的 alloc(A) 更晚入队。
 *     若成立 => 被记为 duplicate 的地址，之后应收到它的 free。
 *
 *   假说 B（未采集的释放路径）：
 *     对象经 kmalloc 分配，但由 kmem_cache_free 等未采集路径释放，
 *     我们看不到 free，后续同址 alloc 就误判为 duplicate。
 *     若成立 => 被记为 duplicate 的地址，之后不会收到 free。
 *
 * 诊断方法
 * ========
 * 必须能"证伪"，不能只收集支持某一方的证据。因此：
 *   1. duplicate 发生时记录完整上下文（双方时间戳/pid/size）
 *   2. 把该地址放入待查表
 *   3. 后续若收到该地址的 free，标记 arrived_late
 *   4. 会话结束按 arrived_late 比例给出倾向性结论
 *
 * 待查表容量固定，超出后停止新增（并计数），不影响主流程性能。
 */
#ifndef KMSCOPE_LEDGER_DIAG_H
#define KMSCOPE_LEDGER_DIAG_H

#include <stddef.h>
#include <stdint.h>

#include "event.h"

/*
 * 前向声明：struct km_allocation_record 的完整定义在 ledger.h 中。
 * 这里必须用前向声明而非 #include "ledger.h"，
 * 因为 ledger.h 本身会包含本文件，否则形成循环依赖。
 */
struct km_allocation_record;

/* 待查表容量：足够覆盖常见 duplicate 量级，内存固定 */
#define KM_DIAG_MAX_PENDING 4096

/*
 * unmatched_free 地址集合容量（直接映射）。
 *
 * 容量权衡（必须如实说明）：
 *   该缓存要回答"某地址是否曾以 unmatched_free 出现过"。
 *   固定容量必然漏检——后插入的地址会覆盖先前的。
 *
 *   为什么不扩大成"能记住全部历史"：
 *     19 秒实测约 1900 次 unmatched_free，长时间运行会线性增长，
 *     记录全部历史等于无界内存，违反 §19.1。
 *
 *   为什么不用 Bloom filter：
 *     Bloom 有假阳性，会把"从未观察"误判为"曾观察"，
 *     从而错误地归因为"时间顺序问题"。这个方向的错误更危险。
 *
 *   因此选择：容量 65536 的直接映射，并把【覆盖率】作为结论可信度的
 *   硬约束——覆盖率低于 90% 时输出"无法判定"，不给倾向性结论。
 */
#define KM_DIAG_UNMATCHED_SLOTS 65536

/* 单条 duplicate 取证记录 */
struct km_diag_duplicate {
    uint64_t address;
    uint64_t first_ts_ns;   /* 首次 alloc 的时间戳 */
    uint64_t second_ts_ns;  /* 被判为重复的 alloc 时间戳 */
    uint64_t first_size;
    uint64_t second_size;
    uint32_t first_pid;
    uint32_t first_tid;
    uint32_t second_pid;
    uint32_t second_tid;
    int arrived_late;       /* 1=之后收到了该地址的 free */
    /*
     * 该记录所属的 gap 桶索引（0..KM_DIAG_GAP_BUCKETS-1），
     * 供 late_free 交叉统计使用。
     * 不用重算 gap：重算需要再次访问 first_ts_ns，而这里已算过一次。
     */
    int gap_bucket_idx;

    /*
     * 分类标记，供 late_free 分组统计：
     *   0 = 双触发组（gap<10us 且 同TID 且 同size）
     *   1 = 真实复用组（gap>=1ms）
     *  -1 = 未归类（中间态）
     *
     * 为什么在记录里存分类而不是在 free 时重算：
     *   free 到达时手上只有地址，没有 gap 上下文。
     *   而分组统计必须与分类口径严格一致，重算容易漂移。
     */
    int cause_class;
};

/*
 * 两次 alloc 时间差的直方图桶数。
 *
 * 为什么必须用直方图而不是只看平均值：
 *   平均值会被少数大值拉偏，从而掩盖一个真实存在的小间隔峰。
 *   实测曾得到「平均 3386 ms、最小 0.000 ms」——
 *   均值说明主体是秒级间隔，但 0 间隔样本有多少条完全看不出来。
 *   而「双触发」与「未采集释放路径」的区分恰恰取决于这个分布形态。
 *
 * 桶边界按证据含义设计，不是等宽：
 *   <1us    : 同一指令序列内，双触发最强证据
 *   <10us   : 同一函数调用内，仍可能是双触发
 *   <100us  : 同一系统调用内
 *   <1ms    : 调度时间尺度
 *   <10ms   : 内存压力下的快速周转
 *   <1s     : 明显是对象存活后复用
 *   >=1s    : 长期存活后复用
 */
#define KM_DIAG_GAP_BUCKETS 7

struct km_ledger_diag {
    int enabled;

    /* 已捕获的记录（最多 KM_DIAG_MAX_PENDING 条） */
    struct km_diag_duplicate recs[KM_DIAG_MAX_PENDING];
    size_t count;
    uint64_t missed;        /* 因容量不足未捕获的 duplicate 数 */

    /*
     * 待查索引：address -> recs 下标。
     * 用开放寻址哈希避免每个 free 都线性扫描 4096 条记录
     * （实测 6000 事件/秒，线性扫描会成为瓶颈）。
     */
    int32_t index_addr[KM_DIAG_MAX_PENDING * 2];  /* 存 recs 下标，-1 空 */
    uint64_t index_key[KM_DIAG_MAX_PENDING * 2];

    /* 按到达顺序统计 */
    uint64_t late_free_count;   /* duplicate 后收到了 free */
    uint64_t no_free_count;     /* duplicate 后未收到 free */

    /* 时间差统计（用于判断是否为"极短时间内的地址复用"） */
    uint64_t min_gap_ns;
    uint64_t max_gap_ns;
    uint64_t sum_gap_ns;
    uint64_t gap_samples;

    /*
     * 时间差直方图：区分「双触发」与「真实复用」的关键证据。
     *
     * 判据：
     *   若绝大多数落在 <1us/<10us    => tracepoint 双触发（同一 alloc 报两次）
     *   若绝大多数落在 >=1ms         => 对象存活后被复用（free 确实发生过）
     *
     * 这个区分直接决定处置方向：
     *   双触发  -> 账本需要事件去重（账本逻辑要改）
     *   真复用  -> 账本正确，只是 free 未被采集（采集范围要补）
     */
    uint64_t gap_hist[KM_DIAG_GAP_BUCKETS];

    /*
     * 「双触发」的强证据组合计数。
     *
     * 三个条件同时成立才计入：
     *   1. 同 TID（同一 CPU 同一线程，物理上顺序执行）
     *   2. size 完全相同（同一个 kmalloc 请求）
     *   3. gap < 10us（同一调用序列内）
     *
     * 为什么必须三者同时：单独任一项都可能由真实复用满足，
     * 但三者同时成立时，「同一个 alloc 被投递两次」是最简解释。
     *
     * 注意 size 相同在这里是【必要条件】，理由充分：
     * 同一个 kmalloc 请求被重复投递，size 必然一模一样。
     * 若 size 不同，就不可能是同一次请求。
     */
    uint64_t likely_double_emit;

    /*
     * 双触发组与真实复用组后续收到 free 的条数。
     *
     * 【重要】这两个数只在【双触发组内】有判别价值，
     * 真实复用组的比例【不构成判据】。这个结论经过两轮实测修正：
     *
     * 早期错误预期：「双触发组≈100%、真实复用组≈0%，两个预测互相排斥」。
     * 实测证伪：真实复用组从 1.0%（1/99）波动到 9.6%（8/83），差 10 倍。
     *
     * 为什么错：两种情形都可能产生 late_free，都是概率事件。
     *   情形 D（双触发）：1 个对象 O1，late_free 由 O1 的 free 触发
     *   情形 R（真实复用）：2 个对象 O1/O2，O1 的 free 未采集，
     *                      late_free 只能由 O2 的 free 触发
     * 两者都取决于对象在【会话剩余时间】内是否被释放，
     * 与 gap 长度天然相关（gap 越大，O2 越晚产生，越来不及释放）。
     *
     * 真正有价值的观察（双触发组内）：
     *   若这 6 条真是双触发，只有 1 个对象，就只会有 1 次 free；
     *   若是真实复用（2 个对象），应出现 2 次 free。
     *   实测两轮均为 6/6 只收到一次 free，与"单对象"自洽。
     *
     * 实测（两轮）：
     *   双触发组     6/6 = 100.0%    6/6 = 100.0%
     *   真实复用组   1/99 =  1.0%    8/83 =  9.6%
     */
    uint64_t late_free_in_double_emit;  /* 双触发组中收到 free 的条数 */
    uint64_t late_free_in_real_reuse;   /* 真实复用组中收到 free 的条数（不构成判据） */

    /*
     * 「真实复用」的强证据组合计数：gap >= 1ms。
     *
     * 为什么【不要求】size 相同（这是修正后的判据）：
     *
     * 早期版本要求「同 size + gap>=1ms」，理由是"同 slab 槽位复用"。
     * 实测证明这个必要性假设是错的：
     *   103 条 duplicate 中，60 条 size 相同、43 条不同；
     *   而 gap>=1ms 的有 97 条，其中 54 条 size 相同、43 条 size 不同。
     *   43 条 size 不同的样本 gap 全部 >=1ms，却因「size 必须相同」
     *   被一条不剩地丢弃，导致归类率只有 58%，被迫输出"无法判定"。
     *
     * 为什么 size 不同也能证明"free 发生过"：
     *   地址 A 在 t0 分配 64 字节，t+2s 分配 256 字节。
     *   这中间必须发生过 free(A)——否则 A 仍被 kmalloc-64 占用，
     *   内核不可能把同一个地址再分配出去。
     *   大 size 的变化通常意味着整个 slab 页被归还后
     *   重新划给了另一个 kmalloc-N 缓存，这本身就是"归还"的证据。
     *
     * 因此 size 相同对 real_reuse 只是【加分项】（同一槽位复用，
     * 证据更强），不是必要条件。把它当必要条件会丢弃有效证据。
     */
    uint64_t likely_real_reuse;

    /*
     * 交叉统计：区分「同 size」与「不同 size」的真实复用。
     *
     * 用途：让使用者能自行核对上述推理。
     * 若 same_size_reuse 很高，说明同槽位复用为主；
     * 若 diff_size_reuse 显著，说明跨 kmalloc-N 缓存归还。
     * 两者都指向"free 确实发生过"，但表征不同。
     */
    uint64_t reuse_same_size;
    uint64_t reuse_diff_size;

    /*
     * 交叉统计：gap 分布按 size 是否相同拆分。
     * 用于验证「size 不同的样本 gap 是否也 >=1ms」。
     */
    uint64_t gap_hist_same_size[KM_DIAG_GAP_BUCKETS];
    uint64_t gap_hist_diff_size[KM_DIAG_GAP_BUCKETS];

    /*
     * 交叉统计：late_free（duplicate 后收到 free）的 gap 分布。
     *
     * 13 条 late_free 需要与 gap 桶对照：
     *   若集中在 <10us -> 双触发：一份对象一次 free，天然自洽
     *   若分散在大 gap -> free 确实延迟到达
     * 这两种情形对账本处置的要求不同。
     */
    uint64_t late_free_gap_hist[KM_DIAG_GAP_BUCKETS];

    /* 跨 CPU 证据：双方 tid 是否相同 */
    uint64_t same_tid_count;
    uint64_t diff_tid_count;

    /*
     * 二分判据统计（核心）
     * ====================
     * free_seen_as_unmatched : duplicate 地址曾以 unmatched_free 出现过
     *                          => free 被观察到了，只是早于 alloc 到达
     *                          => 时间顺序问题
     * free_never_seen        : duplicate 地址从未出现在 unmatched_free 中
     *                          => free 从未被观察到
     *                          => 采集覆盖问题（如 kmem_cache_free 路径）
     */
    uint64_t free_seen_as_unmatched;
    uint64_t free_never_seen;

    /*
     * 辅助证据：两次 alloc 的 size 是否相同。
     * 相同说明极可能是同一个 slab 槽位被复用（free 确实发生过）。
     */
    uint64_t same_size_count;
    uint64_t diff_size_count;

    /*
     * unmatched_free 地址集合（直接映射，固定容量）。
     * 值为 0 表示空槽（内核对象地址不为 0）。
     */
    uint64_t unmatched_cache[KM_DIAG_UNMATCHED_SLOTS];
    uint64_t unmatched_inserts;  /* 累计插入次数（覆盖率分母） */
    uint64_t unmatched_evicted;  /* 因槽位冲突被覆盖的次数 */
};

void diag_init(struct km_ledger_diag *d, int enable);

/* duplicate 发生时调用，记录上下文并放入待查表 */
void diag_record_duplicate(struct km_ledger_diag *d,
                           const struct km_allocation_record *existing,
                           const struct km_mem_event *ev);

/*
 * 每个 free 事件都调用一次。
 * 若该地址在待查表中，标记 arrived_late 并计入 late_free_count。
 */
void diag_on_free(struct km_ledger_diag *d, uint64_t address);

/*
 * 记录一次 unmatched_free（账本找不到活动记录的 free）。
 *
 * 这是二分判据的数据来源：若某个地址曾以 unmatched_free 形式出现，
 * 说明它的 free 确实被我们观察到了，只是时间上早于 alloc。
 * 若从未出现，说明 free 根本没进入采集。
 *
 * 必须在 diag_on_free 之后调用（同一条 free 可能既晚到又未匹配）。
 */
void diag_on_unmatched_free(struct km_ledger_diag *d, uint64_t address);

/* 汇总输出（文本）。out 为可写缓冲，返回写入长度。 */
int diag_render_text(const struct km_ledger_diag *d, char *out, size_t outlen);

#endif /* KMSCOPE_LEDGER_DIAG_H */
