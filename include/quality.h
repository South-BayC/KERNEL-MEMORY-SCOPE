/*
 * quality.h - 数据质量状态模型
 *
 * 设计依据：设计文档 V1.1 §16（数据质量与诊断可信度）
 *
 * 核心原则（§16.3）
 * ================
 * 不要把所以指标加权成一个看似精确的百分比。改用规则化判断：
 *
 *   关键数据源不可用                    → UNAVAILABLE
 *   关键事件流发生无法界定的丢失        → INCOMPLETE
 *   局部可量化丢失 / 字段缺失 / 符号缺失 → DEGRADED
 *   关键数据源正常且未发现已知问题      → COMPLETE
 *
 * 为什么必须有 UNAVAILABLE 这一态
 * ==============================
 * §16.3 原文要求"关键数据源不可用：相关分析标记 UNAVAILABLE"。
 * 它与 INCOMPLETE 的区别：
 *   UNAVAILABLE : 根本没有数据，连"缺失多少"都不知道
 *   INCOMPLETE  : 有数据，但已知丢失严重到结论不可靠
 * 把两者混同会让"从未采集"伪装成"采集质量差"。
 *
 * COMPLETE 的严格含义（§16.1）
 * ===========================
 * "当前观测范围内未发现已知关键数据质量问题"，
 * 不表示绝对无误，也不构成统计学置信度。
 */
#ifndef KMSCOPE_QUALITY_H
#define KMSCOPE_QUALITY_H

#include <stddef.h>
#include <stdint.h>

/* 质量状态，数值越大表示质量越差，便于比较取最差 */
enum quality_state {
    QUALITY_COMPLETE = 0,   /* 未发现已知关键问题 */
    QUALITY_DEGRADED = 1,   /* 局部可量化丢失或字段缺失 */
    QUALITY_INCOMPLETE = 2, /* 关键数据缺失使结论不可靠 */
    QUALITY_UNAVAILABLE = 3 /* 关键数据源不可用，无数据 */
};

const char *quality_state_name(enum quality_state s);

/* 取两者中较差的一个 */
enum quality_state quality_worse(enum quality_state a, enum quality_state b);

/*
 * 单次采集的质量维度原始输入（§16.2）。
 * 这些是"事实"，不是判断结果；由 quality_evaluate() 转成状态。
 */
struct quality_inputs {
    /* 事件通道 */
    uint64_t kernel_submit_fail;   /* Ring Buffer 提交失败 */
    uint64_t ringbuf_dropped;      /* Ring Buffer 消费侧丢弃（如 reserve 失败） */
    uint64_t queue_dropped;        /* 用户态队列满丢弃 */
    uint64_t malformed_events;     /* 事件格式异常 */
    uint64_t unknown_type_events;  /* 未知事件类型 */

    /* 账本一致性 */
    uint64_t duplicate_alloc;      /* 重复分配 */
    uint64_t unmatched_free;       /* 未匹配释放 */
    uint64_t capacity_exceeded;    /* 账本容量溢出 */

    /*
     * 是否启用了 --bulk-free 延迟释放补采。
     * duplicate_alloc 的归因取决于此：未启用时主因是 kfree_rcu 路径漏采，
     * 已启用且同时发生事件丢弃时主因是丢弃本身，两者不可混为一谈。
     */
    int bulk_free_enabled;

    /* 数据源可用性 */
    int heap_source_available; /* alloc/free 事件源是否可用 */
    int buddy_source_available;
    int buddy_parse_failures; /* Buddy 快照解析失败次数 */
    int buddy_samples;        /* 有效快照数 */

    /*
     * 时间对齐可信度（§14.1 / §16.2）。
     *
     * 内核事件用 ktime、用户态快照用 clock_gettime(CLOCK_MONOTONIC)，
     * 两者同源；真正需要验证的是采样时间戳是否按标称间隔稳定推进。
     * 这里只传原始度量，状态判定交给 quality_evaluate()。
     */
    int alignment_measured;
    uint64_t alignment_max_jitter_ns;
    uint64_t alignment_interval_ns;

    /* 采集进程运行连续性（§16.2）：相邻采样间隔与折算出的漏采次数 */
    int continuity_measured;
    uint64_t continuity_max_gap_ns;
    uint64_t continuity_missed_ticks;
    uint64_t continuity_interval_ns;

    /* 符号解析（Fingerprint，P1 阶段才使用） */
    int symbolization_attempted;
    uint64_t stacks_total;
    uint64_t stacks_symbolized;

    /* 调用栈获取成功率（§16.2）：获取到栈的 alloc 数 / 全部 alloc 数 */
    int stack_acquisition_measured;
    uint64_t allocs_total;
    uint64_t allocs_with_stack;

    /* 观测规模，用于判断"丢失比例是否显著" */
    uint64_t events_observed;

    /*
     * 页面分配失败事件的提交失败次数（§4.3 P2）。
     *
     * 与 kernel_submit_fail 性质相同：发生在内核侧、不可知丢了多少条。
     * 但它只影响"失败次数是否被低估"，不会让账本状态不可靠，
     * 因此降级为 DEGRADED 而不是 INCOMPLETE，并在理由中说明影响范围。
     * 0 表示未启用该采集，不构成质量问题。
     */
    uint64_t page_fail_submit_fail;
};

/*
 * 质量评估结果。
 *
 * 除最终状态外，还记录"为什么是这个状态"，
 * 因为 §16 要求质量信息参与结论，使用者必须能复核判定依据。
 */
struct quality_report {
    enum quality_state state;

    /* 触发降级的维度名称（最多 8 个，按严重程度排序） */
    size_t reason_count;
    char reasons[8][256];

    /*
     * 丢失率（0~1）。仅在 events_observed > 0 时有意义。
     * 注意：这不是"置信度"，只是工程质量指标（§16.3 末尾的约束）。
     */
    int has_loss_ratio;
    double loss_ratio;

    /* 各维度是否触及阈值 */
    int loss_any;
    int ledger_anomaly;
    int capacity_overflow;

    /*
     * 时间对齐与运行连续性的度量（§16.2）。
     *
     * 无论是否降级都原样记录：只输出"降级的理由"会让 COMPLETE 会话
     * 看不出这两个维度是否真的被评估过，无法复核。
     */
    int alignment_measured;
    uint64_t alignment_max_jitter_ns;
    uint64_t alignment_interval_ns;
    int continuity_measured;
    uint64_t continuity_max_gap_ns;
    uint64_t continuity_missed_ticks;

    /* 调用栈获取成功率（§16.2），未采栈时为 0 */
    int stack_acquisition_measured;
    double stack_acquisition_rate;
};

/*
 * 评估质量状态。
 *
 * 判定规则（严格按 §16.3，不做加权评分）：
 *
 *   UNAVAILABLE: 关键数据源不可用（heap 与 buddy 都不可用）
 *   INCOMPLETE : 存在无法界定范围的丢失（提交失败、账本溢出），
 *                或丢失率超过 incomplete_threshold
 *   DEGRADED   : 存在可量化丢失（队列丢弃、格式异常、重复/未匹配）、
 *                或 buddy 解析失败、符号解析不足
 *   COMPLETE   : 以上均不成立
 *
 * incomplete_threshold 为丢失率门槛（如 0.05 表示 5%），
 * 由调用方按目标设备实测校准，不设普适默认值。
 */
int quality_evaluate(const struct quality_inputs *in,
                     double incomplete_threshold,
                     struct quality_report *out);

#endif /* KMSCOPE_QUALITY_H */
