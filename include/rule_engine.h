/*
 * rule_engine.h - 可解释诊断规则引擎
 *
 * 设计依据：设计文档 V1.1 §15（诊断规则引擎）、§16.4（诊断输出结构）、
 *           §20.4（模拟数据集测试）
 *
 * 设计原则
 * ========
 * 1. 每条规则必须自带：ID、名称、适用数据源、最低质量要求、限制说明
 * 2. 规则只输出"证据 + 限制 + 建议"，不做因果断言
 * 3. 质量状态参与判定：质量不足时抑制强结论（§16.3）
 * 4. 规则可通过开关禁用，便于对比"有规则/无规则"的差异
 *
 * 为什么规则不能直接输出"泄漏"结论
 * ================================
 * §10.7：会话结束时仍活动的对象只能称为"未观察到释放的对象"。
 * 判定泄漏需要多窗口持续增长 + 工作负载结束后不回落 + 数据质量足够。
 * 规则的职责是给出线索和证据，不是下终审判决。
 */
#ifndef KMSCOPE_RULE_ENGINE_H
#define KMSCOPE_RULE_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#include "buddy_analyzer.h"
#include "quality.h"

#define KM_RULE_MAX_FINDINGS 16
#define KM_RULE_MAX_EVIDENCE 8
#define KM_RULE_MAX_LIMITS 4
#define KM_RULE_MAX_SUGGEST 4
#define KM_RULE_TEXT_LEN 256

/* 规则严重程度 */
enum rule_severity {
    RULE_SEVERITY_INFO = 0,
    RULE_SEVERITY_WARNING = 1,
    RULE_SEVERITY_CRITICAL = 2
};

const char *rule_severity_name(enum rule_severity s);

/* 单条诊断结论（§16.4 的完整结构） */
struct rule_finding {
    char rule_id[32];
    char rule_name[96];
    enum rule_severity severity;
    enum quality_state quality;

    char summary[KM_RULE_TEXT_LEN];

    /* 证据：必须能被使用者用同一份数据复核 */
    size_t evidence_count;
    char evidence[KM_RULE_MAX_EVIDENCE][KM_RULE_TEXT_LEN];

    /* 限制：必须说明这个结论不成立的条件 */
    size_t limit_count;
    char limitations[KM_RULE_MAX_LIMITS][KM_RULE_TEXT_LEN];

    /* 建议的进一步检查方向 */
    size_t suggest_count;
    char suggested_checks[KM_RULE_MAX_SUGGEST][KM_RULE_TEXT_LEN];
};

/* 规则引擎的输入：来自 Heap 窗口与 Buddy 趋势的聚合结果 */
struct rule_inputs {
    /* 质量 */
    struct quality_report quality;

    /* ---- Heap 侧（窗口聚合） ---- */
    int heap_available;
    /*
     * 每个窗口结束时的活动对象数与字节数，按时间升序。
     *
     * 容量 64 必须与 window_tracker.h 的 KM_WINDOW_CAPACITY 一致：
     * 调用方（cli_collect.c）把 window_tracker 的槽位逐个拷进这些数组，
     * 若两者不等，少则静默截断、多则读越界。
     * rule_engine.h 不包含 window_tracker.h（避免头文件依赖倒置），
     * 因此一致性由 cli_collect.c 里的编译期断言保证，见该文件的
     * km_static_assert_window_capacity。
     */
    size_t window_count;
    uint64_t window_active_objects[64];
    uint64_t window_active_bytes[64];
    /* 每个窗口的 alloc/free 计数（用于计算"差值持续为正"） */
    uint64_t window_alloc[64];
    uint64_t window_free[64];
    /* 窗口时长（秒），用于判断观测时间是否足够 */
    uint64_t window_seconds;

    /* 账本异常（随结论一起输出） */
    uint64_t duplicate_alloc;
    uint64_t unmatched_free;

    /* ---- Buddy 侧 ---- */
    int buddy_available;
    struct buddy_risk_report buddy_risk;

    /* ---- 配置 ---- */
    /*
     * 阈值全部可配置（§15.3）。默认值仅用于初始运行，
     * 不应当作普适科学阈值。
     */
    uint32_t heap_growth_min_windows; /* 连续增长多少个窗口才触发 */
    uint32_t buddy_min_declines;      /* 连续下降多少次（与 Buddy 判定共用） */
    uint32_t min_observation_seconds; /* 最短观测时长 */

    /*
     * 是否启用跨层共现规则（§18.2 analysis.enable_cross_layer_rules）。
     *
     * 关闭时只输出 Heap 与 Buddy 的独立结论，不输出"共现"线索——
     * 对应设计书 Gate C 的 No-Go 降级路径（§21.4）。
     */
    int enable_cross_layer;

    /*
     * 页面分配失败事件的可用性与计数（§4.3 P2 / §12.5）。
     *
     * 为什么放进 rule_inputs：RULE-BUDDY-001 的"证据强度"直接依赖它。
     * 未采集时必须输出"无法确认"，已采集时才允许说"失败共 N 次"。
     */
    int page_fail_available;
    uint64_t page_fail_total;
    uint64_t page_fail_covered_seconds;
};

/* 规则集输出 */
struct rule_set {
    size_t count;
    struct rule_finding findings[KM_RULE_MAX_FINDINGS];
    /* 因质量不足被抑制的规则数（必须如实报告，不能静默） */
    size_t suppressed;
};

void rule_inputs_init(struct rule_inputs *in);

/*
 * 执行全部规则。
 * 返回 0 成功；负值参数错误。
 */
int rule_engine_run(const struct rule_inputs *in, struct rule_set *out);

/* 单独执行某条规则（用于单元测试与模拟数据集） */
int rule_heap_001(const struct rule_inputs *in, struct rule_finding *out);
int rule_buddy_001(const struct rule_inputs *in, struct rule_finding *out);
int rule_cross_001(const struct rule_inputs *in, struct rule_finding *out);
int rule_quality_001(const struct rule_inputs *in, struct rule_finding *out);

#endif /* KMSCOPE_RULE_ENGINE_H */
