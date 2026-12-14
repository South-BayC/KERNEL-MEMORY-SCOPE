/*
 * test_phase4.c - 阶段 4 单元测试：质量系统与规则引擎
 *
 * 设计依据：设计文档 V1.1 §20.4（规则引擎模拟数据测试）、
 *           §23 阶段 4（验收标准）
 *
 * 覆盖范围
 * ========
 * 1. 质量状态判定（§16.3 的四种状态，逐一可触发）
 * 2. S1–S9 模拟数据集（§20.4 表格）
 * 3. 规则的反例与质量抑制：
 *    - 正例按预期触发
 *    - 反例不会错误触发
 *    - 丢失事件会降低或抑制结论
 *    - INCOMPLETE 数据不产生强诊断结论
 *
 * 为什么模拟数据集必须先做
 * ======================
 * §20.4 原文：「模拟数据验证规则逻辑，不证明真实采集链路正确。」
 * 它的作用是先把规则逻辑锁死，再用真实数据验证。
 * 如果顺序反过来，就无法区分"规则逻辑错"和"真实数据异常"。
 */
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "quality.h"
#include "rule_engine.h"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        g_checks++;                                                   \
        if (!(cond)) {                                                \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s (%s:%d)\n", msg, __FILE__,    \
                    __LINE__);                                        \
        }                                                             \
    } while (0)

#define CHECK_EQ_U64(actual, expected, msg)                           \
    do {                                                              \
        unsigned long long a_ = (unsigned long long)(actual);         \
        unsigned long long e_ = (unsigned long long)(expected);       \
        g_checks++;                                                   \
        if (a_ != e_) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu (%s:%d)\n", \
                    msg, e_, a_, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

/* ------------------------------------------------------------------ */
/* 构造辅助                                                            */
/* ------------------------------------------------------------------ */

/* 干净的输入：两路数据源可用，无任何丢失与异常。
 *
 * 关键设计：r->quality 由 quality_evaluate 从 q 推导，
 * 不是硬编码 QUALITY_COMPLETE。
 * 这样模拟数据集走的是与真实运行完全相同的判定路径，
 * 避免"测试里写死状态、生产里靠评估"造成两条不一致的路径。
 */
static void base_inputs(struct quality_inputs *q, struct rule_inputs *r)
{
    memset(q, 0, sizeof(*q));
    q->heap_source_available = 1;
    q->buddy_source_available = 1;
    q->buddy_samples = 10;
    q->events_observed = 100000;

    if (r) {
        rule_inputs_init(r);
        quality_evaluate(q, 0.05, &r->quality);
        r->heap_available = 1;
        r->buddy_available = 1;
        r->window_seconds = 5;
    }
}

/*
 * 构造 Heap 窗口序列：objects[] 与 bytes[] 均按时间升序。
 *
 * 默认让 alloc == free（平衡），因为"平衡"是大多数模拟数据集的基线。
 * 需要增长场景的测试必须显式调用 set_alloc_free_positive()，
 * 避免构造出"alloc>free 但 active 不涨"这种数据自相矛盾的输入。
 */
static void set_windows(struct rule_inputs *r, const uint64_t *objects,
                        const uint64_t *bytes, size_t n)
{
    size_t i;

    r->window_count = n;
    for (i = 0; i < n && i < 64; i++) {
        r->window_active_objects[i] = objects[i];
        r->window_active_bytes[i] = bytes[i];
        r->window_alloc[i] = 1000;
        r->window_free[i] = 1000;
    }
}

/* 让 alloc 一致多于 free（配合真实增长场景使用） */
static void set_alloc_free_positive(struct rule_inputs *r, uint64_t alloc,
                                    uint64_t free_count)
{
    size_t i;

    for (i = 0; i < r->window_count && i < 64; i++) {
        r->window_alloc[i] = alloc;
        r->window_free[i] = free_count;
    }
}

/* 构造 Buddy 风险信号 */
static void set_buddy_signal(struct rule_inputs *r, const char *zone,
                             uint64_t start, uint64_t end)
{
    r->buddy_risk.level = BUDDY_RISK_SIGNAL;
    km_strlcpy(r->buddy_risk.node_name, "0", sizeof(r->buddy_risk.node_name));
    km_strlcpy(r->buddy_risk.zone_name, zone,
               sizeof(r->buddy_risk.zone_name));
    r->buddy_risk.from_order = 4;
    r->buddy_risk.start_blocks = start;
    r->buddy_risk.end_blocks = end;
    r->buddy_risk.delta = (int64_t)end - (int64_t)start;
    r->buddy_risk.consecutive_declines = 3;
    r->buddy_risk.steps = 4;
    r->buddy_risk.total_steps = 4;
    r->buddy_risk.decline_steps = 3;
    r->buddy_risk.frames_compared = 5;
    r->buddy_risk.total_trend = BUDDY_TOTAL_STABLE;
    r->buddy_risk.start_total_pages = 800000;
    r->buddy_risk.end_total_pages = 800100;
    r->buddy_risk.total_pages_delta = 100;
    r->buddy_risk.low_order_blocks = 5000;
    r->buddy_risk.low_order_pages = 5200;
    r->buddy_risk.start_split_capacity = 100;
    r->buddy_risk.end_split_capacity = 50;
}

/* ------------------------------------------------------------------ */
/* 质量状态测试（§16.3 四态）                                          */
/* ------------------------------------------------------------------ */

static void test_quality_complete(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：干净数据 -> COMPLETE\n");
    base_inputs(&q, NULL);

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_COMPLETE, "状态为 COMPLETE");
    CHECK_EQ_U64(r.reason_count, 0, "无降级理由");
    CHECK(r.has_loss_ratio == 1, "有丢失率");
    CHECK(r.loss_ratio == 0.0, "丢失率为 0");
}

static void test_quality_degraded_queue_loss(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：用户态队列丢失 -> DEGRADED\n");
    base_inputs(&q, NULL);
    q.queue_dropped = 100;

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_DEGRADED, "状态为 DEGRADED");
    CHECK(r.reason_count > 0, "有降级理由");
    CHECK(r.loss_any == 1, "标记为有丢失");
    /* 100/100000 = 0.1%，低于 5% 阈值 */
    CHECK(r.loss_ratio > 0.0009 && r.loss_ratio < 0.0011, "丢失率约 0.1%");
}

static void test_quality_incomplete_submit_fail(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：Ring Buffer 提交失败 -> INCOMPLETE（无法界定范围）\n");
    base_inputs(&q, NULL);
    q.kernel_submit_fail = 5;

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_INCOMPLETE, "状态为 INCOMPLETE");
    CHECK(strstr(r.reasons[0], "不可知") != NULL ||
              strstr(r.reasons[0], "不可靠") != NULL,
          "理由说明丢失范围不可知");
}

static void test_quality_incomplete_high_loss(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：高丢失率 -> 升级为 INCOMPLETE\n");
    base_inputs(&q, NULL);
    /* 100000 观测中丢 8000 = 8%，超过 5% 阈值 */
    q.queue_dropped = 8000;

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_INCOMPLETE, "超阈值升级为 INCOMPLETE");
    CHECK(r.loss_ratio > 0.079 && r.loss_ratio < 0.081, "丢失率约 8%");
}

static void test_quality_unavailable(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：两路数据源都不可用 -> UNAVAILABLE\n");
    base_inputs(&q, NULL);
    q.heap_source_available = 0;
    q.buddy_source_available = 0;

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_UNAVAILABLE, "状态为 UNAVAILABLE");
    CHECK(strstr(r.reasons[0], "均不可用") != NULL,
          "理由说明两路都不可用");
}

static void test_quality_partial_source(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：单路不可用 -> DEGRADED（不是 UNAVAILABLE）\n");
    base_inputs(&q, NULL);
    q.heap_source_available = 0; /* Buddy 仍可用 */

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_DEGRADED, "单路缺失降为 DEGRADED");
    CHECK(strstr(r.reasons[0], "Buddy 分析不受影响") != NULL,
          "理由说明另一路不受影响");
}

static void test_quality_ledger_anomaly(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("质量：账本异常 -> DEGRADED（不是 INCOMPLETE）\n");
    base_inputs(&q, NULL);
    q.duplicate_alloc = 500;
    q.unmatched_free = 1000;

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_DEGRADED, "账本异常降为 DEGRADED");
    CHECK(r.ledger_anomaly == 1, "标记账本异常");
    CHECK(strstr(r.reasons[0], "kfree_rcu") != NULL ||
              strstr(r.reasons[1], "kfree_rcu") != NULL,
          "理由说明延迟释放路径是主因");
}

static void test_quality_worst_wins(void)
{
    printf("质量：多个问题取最差\n");

    CHECK(quality_worse(QUALITY_COMPLETE, QUALITY_DEGRADED) ==
              QUALITY_DEGRADED,
          "COMPLETE 与 DEGRADED 取 DEGRADED");
    CHECK(quality_worse(QUALITY_DEGRADED, QUALITY_INCOMPLETE) ==
              QUALITY_INCOMPLETE,
          "取 INCOMPLETE");
    CHECK(quality_worse(QUALITY_INCOMPLETE, QUALITY_UNAVAILABLE) ==
              QUALITY_UNAVAILABLE,
          "取 UNAVAILABLE");
    CHECK(quality_worse(QUALITY_COMPLETE, QUALITY_COMPLETE) ==
              QUALITY_COMPLETE,
          "同类保持");
}

/* ------------------------------------------------------------------ */
/* S1–S9 模拟数据集（§20.4）                                           */
/* ------------------------------------------------------------------ */

/* S1 正常稳定：alloc/free 大体平衡，Buddy 稳定 -> 不触发任何规则 */
static void test_S1_normal_stable(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {500, 505, 498, 502, 500};
    const uint64_t bytes[] = {64000, 64500, 63000, 64200, 64000};

    printf("S1 正常稳定 -> 不触发\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    /* alloc/free 平衡 */
    {
        size_t i;

        for (i = 0; i < 5; i++) {
            r.window_alloc[i] = 1000;
            r.window_free[i] = 1000;
        }
    }
    r.buddy_risk.level = BUDDY_RISK_NONE;

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 0, "无任何结论");
    CHECK_EQ_U64(set.suppressed, 0, "无抑制");
}

/* S2 Heap 持续增长：多窗口活动对象持续增加 -> 触发 Heap 规则 */
static void test_S2_heap_growth(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300, 400, 500};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200, 64000};

    printf("S2 Heap 持续增长 -> 触发 RULE-HEAP-001\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    /* 增长场景：alloc 一致多于 free，与活动对象增长一致 */
    set_alloc_free_positive(&r, 1000, 900);
    r.buddy_risk.level = BUDDY_RISK_NONE;

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 1, "只有 1 条结论");

    if (set.count >= 1) {
        CHECK(strcmp(set.findings[0].rule_id, "RULE-HEAP-001") == 0,
              "触发 Heap 规则");
        CHECK(set.findings[0].severity == RULE_SEVERITY_WARNING,
              "严重度为 warning");
        CHECK(set.findings[0].evidence_count > 0, "有证据");
        CHECK(set.findings[0].limit_count > 0, "有限制说明");
        /* 关键：不得输出"泄漏"结论 */
        CHECK(strstr(set.findings[0].summary, "泄漏") == NULL,
              "不能在无负载语境下判定泄漏");
        CHECK(strstr(set.findings[0].limitations[0], "不能单凭增长判定泄漏") !=
                  NULL,
              "限制明确禁止单凭增长判泄漏");
    }
}

/* S3 Buddy 高阶下降：指定 Zone 高阶块连续下降 -> 触发 Buddy 规则 */
static void test_S3_buddy_decline(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {500, 500, 500, 500};
    const uint64_t bytes[] = {64000, 64000, 64000, 64000};

    printf("S3 Buddy 高阶下降 -> 触发 RULE-BUDDY-001\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 4);
    set_buddy_signal(&r, "Normal", 400, 100);

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 1, "只有 1 条结论");

    if (set.count >= 1) {
        CHECK(strcmp(set.findings[0].rule_id, "RULE-BUDDY-001") == 0,
              "触发 Buddy 规则");
        CHECK(strstr(set.findings[0].summary, "Normal") != NULL,
              "指出具体 Zone");
        /* 关键：必须声明这是风险信号而非因果 */
        CHECK(strstr(set.findings[0].limitations[0], "风险信号") != NULL,
              "限制说明声明这是风险信号");
    }
}

/*
 * RULE-BUDDY-001 的证据强度必须随"是否采集到失败事件"变化（§12.5）。
 *
 * 未采集时只能说"无法确认"；采集到时必须给出可复核的失败次数，
 * 但仍不得把失败归因到具体 Zone。
 */
static void test_buddy_001_page_fail_evidence(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_finding f;
    const uint64_t objs[] = {500, 500, 500, 500};
    const uint64_t bytes[] = {64000, 64000, 64000, 64000};
    size_t i;
    int has_unmeasured = 0;
    int has_measured = 0;
    int has_attribution_limit = 0;
    int has_zero_fail_claim = 0;

    printf("S10 Buddy 失败证据强度随采集状态变化\n");

    /* 情形 1：未采集失败事件 */
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 4);
    set_buddy_signal(&r, "Normal", 400, 100);
    r.page_fail_available = 0;
    r.page_fail_total = 0;
    r.page_fail_covered_seconds = 0;

    CHECK(rule_buddy_001(&r, &f) == 0, "未采集时规则执行成功");
    for (i = 0; i < f.limit_count; i++) {
        if (strstr(f.limitations[i], "未采集页面分配失败事件") != NULL)
            has_unmeasured = 1;
        if (strstr(f.limitations[i], "无法确认分配是否真的失败") != NULL)
            has_unmeasured = 1;
        /* 未采集时绝不能声称"失败 0 次" */
        if (strstr(f.limitations[i], "失败 0 次") != NULL)
            has_zero_fail_claim = 1;
    }
    CHECK(has_unmeasured == 1, "未采集时声明无法确认");
    CHECK(has_zero_fail_claim == 0, "未采集时不得声称失败 0 次");

    /* 情形 2：已采集且记录到 12 次失败 */
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 4);
    set_buddy_signal(&r, "Normal", 400, 100);
    r.page_fail_available = 1;
    r.page_fail_total = 12;
    r.page_fail_covered_seconds = 30;

    CHECK(rule_buddy_001(&r, &f) == 0, "已采集时规则执行成功");
    for (i = 0; i < f.limit_count; i++) {
        if (strstr(f.limitations[i], "失败 12 次") != NULL)
            has_measured = 1;
        if (strstr(f.limitations[i], "无法把失败归因到具体 Zone") != NULL)
            has_attribution_limit = 1;
    }
    CHECK(has_measured == 1, "已采集时给出失败总次数");
    CHECK(has_attribution_limit == 1, "仍声明无法归因到具体 Zone");

    /* 关键：即使有失败证据，结论仍是 WARNING 而非 CRITICAL（不做因果断言） */
    CHECK(f.severity == RULE_SEVERITY_WARNING,
          "有失败证据也不升级为因果结论");
}

/* S4 跨层共现：Heap 增长与 Buddy 高阶下降同时出现
 *     -> 输出关联线索，不输出因果结论 */
static void test_S4_cross_layer(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300, 400, 500};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200, 64000};

    printf("S4 跨层共现 -> 输出关联线索，不输出因果\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    set_alloc_free_positive(&r, 1000, 900);
    set_buddy_signal(&r, "Normal", 400, 100);

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 3, "Heap + Buddy + Cross 三条结论");

    {
        size_t i;
        int found_cross = 0;

        for (i = 0; i < set.count; i++) {
            if (strcmp(set.findings[i].rule_id, "RULE-CROSS-001") == 0) {
                found_cross = 1;

                /* 关键：措辞必须是"共现"，且明确否认因果 */
                CHECK(strstr(set.findings[i].summary, "共现") != NULL,
                      "使用「共现」措辞");
                CHECK(strstr(set.findings[i].summary, "不代表因果") != NULL,
                      "明确否认因果");

                /*
                 * 限制说明必须包含"共现不能证明因果"
                 */
                {
                    size_t j;
                    int found_limit = 0;

                    for (j = 0; j < set.findings[i].limit_count; j++) {
                        if (strstr(set.findings[i].limitations[j],
                                   "不能证明因果") != NULL)
                            found_limit = 1;
                    }
                    CHECK(found_limit, "限制说明包含「不能证明因果」");
                }
            }
        }
        CHECK(found_cross, "存在跨层共现结论");
    }
}

/* S5 丢失事件：窗口内存在事件丢失 -> 降低质量或抑制强结论 */
static void test_S5_event_loss_suppresses(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300, 400, 500};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200, 64000};

    printf("S5 事件丢失 -> 抑制强结论\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    set_buddy_signal(&r, "Normal", 400, 100);

    /* 模拟 Ring Buffer 提交失败：无法界定范围 -> INCOMPLETE */
    q.kernel_submit_fail = 10;
    CHECK(quality_evaluate(&q, 0.05, &r.quality) == 0, "质量评估成功");
    CHECK(r.quality.state == QUALITY_INCOMPLETE, "质量为 INCOMPLETE");

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");

    /*
     * 预期：
     *   - Heap 规则被抑制（输出"抑制"说明，不是增长结论）
     *   - Cross 规则被抑制
     *   - Buddy 规则仍可触发（Buddy 侧质量不受 Heap 丢失影响）
     *   - QUALITY 规则触发（报告质量问题）
     */
    {
        size_t i;
        int heap_suppressed = 0;
        int cross_suppressed = 0;

        for (i = 0; i < set.count; i++) {
            if (strcmp(set.findings[i].rule_id, "RULE-HEAP-001") == 0 &&
                strstr(set.findings[i].summary, "抑制") != NULL)
                heap_suppressed = 1;
            if (strcmp(set.findings[i].rule_id, "RULE-CROSS-001") == 0 &&
                strstr(set.findings[i].summary, "抑制") != NULL)
                cross_suppressed = 1;
        }

        CHECK(heap_suppressed, "Heap 规则被质量门槛抑制");
        CHECK(cross_suppressed, "Cross 规则被质量门槛抑制");
        CHECK(set.suppressed > 0, "抑制计数被记录（不静默）");
    }
}

/* S6 时间错位：两类指标变化不在同一窗口 -> 不触发跨层共现 */
static void test_S6_time_misalignment(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {500, 500, 500, 500}; /* Heap 稳定 */
    const uint64_t bytes[] = {64000, 64000, 64000, 64000};

    printf("S6 时间错位（Heap 稳定但 Buddy 下降）-> 不触发跨层共现\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 4);
    set_buddy_signal(&r, "Normal", 400, 100);

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");

    {
        size_t i;
        int found_cross = 0;
        int found_buddy = 0;

        for (i = 0; i < set.count; i++) {
            if (strcmp(set.findings[i].rule_id, "RULE-CROSS-001") == 0)
                found_cross = 1;
            if (strcmp(set.findings[i].rule_id, "RULE-BUDDY-001") == 0)
                found_buddy = 1;
        }

        CHECK(!found_cross, "不触发跨层共现（Heap 侧未增长）");
        CHECK(found_buddy, "仍触发 Buddy 规则（独立成立）");
    }
}

/* S7 符号解析失败：部分栈无法解析 -> 保留未知栈并降低指纹质量 */
static void test_S7_symbolization_failure(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("S7 符号解析失败 -> 降低质量\n");
    base_inputs(&q, NULL);
    q.symbolization_attempted = 1;
    q.stacks_total = 1000;
    q.stacks_symbolized = 200; /* 20% < 50% 阈值 */

    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功");
    CHECK(r.state == QUALITY_DEGRADED, "符号解析率低降为 DEGRADED");

    {
        size_t i;
        int found = 0;

        for (i = 0; i < r.reason_count; i++) {
            if (strstr(r.reasons[i], "符号解析率") != NULL)
                found = 1;
        }
        CHECK(found, "理由指出符号解析率偏低");
    }
}

static void test_threshold_affects_quality(void)
{
    struct quality_inputs q;
    struct quality_report r;

    printf("阈值可配置：丢失率门槛改变质量状态\n");

    /*
     * 不用 base_inputs：它的签名要求 q 非空，且这里需要一份
     * 带 3% 丢失的输入，与"干净基线"语义相反。
     */
    memset(&q, 0, sizeof(q));
    q.heap_source_available = 1;
    q.buddy_source_available = 1;
    q.buddy_samples = 10;
    q.events_observed = 100000;
    q.queue_dropped = 3000; /* 3% */

    /* 门槛 5%：3% 未超，只降为 DEGRADED */
    CHECK(quality_evaluate(&q, 0.05, &r) == 0, "评估成功（门槛 5%）");
    CHECK(r.state == QUALITY_DEGRADED, "3% 丢失在 5% 门槛下是 DEGRADED");

    /* 门槛降到 2%：同一份数据必须升级为 INCOMPLETE */
    CHECK(quality_evaluate(&q, 0.02, &r) == 0, "评估成功（门槛 2%）");
    CHECK(r.state == QUALITY_INCOMPLETE, "3% 丢失在 2% 门槛下是 INCOMPLETE");

    /* 门槛提高到 10%：仍为 DEGRADED，证明门槛是双向生效的 */
    CHECK(quality_evaluate(&q, 0.10, &r) == 0, "评估成功（门槛 10%）");
    CHECK(r.state == QUALITY_DEGRADED, "3% 丢失在 10% 门槛下是 DEGRADED");
}

/* S8 反例：Heap 增长但 Buddy 高阶块稳定 -> 只触发 Heap 规则 */
static void test_S8_counter_heap_only(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300, 400, 500};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200, 64000};

    printf("S8 反例（Heap 增长但 Buddy 稳定）-> 只触发 Heap 规则\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    set_alloc_free_positive(&r, 1000, 900);
    r.buddy_risk.level = BUDDY_RISK_NONE;

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 1, "只有 1 条结论");

    if (set.count >= 1)
        CHECK(strcmp(set.findings[0].rule_id, "RULE-HEAP-001") == 0,
              "只触发 Heap 规则");
}

/* S9 反例：Buddy 高阶块下降但 Heap 稳定 -> 只触发 Buddy 规则 */
static void test_S9_counter_buddy_only(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {500, 500, 500, 500};
    const uint64_t bytes[] = {64000, 64000, 64000, 64000};

    printf("S9 反例（Buddy 下降但 Heap 稳定）-> 只触发 Buddy 规则\n");
    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 4);
    set_buddy_signal(&r, "Normal", 400, 100);

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");

    if (set.count != 1) {
        size_t i;

        fprintf(stderr, "  [诊断] S9 实际触发 %zu 条:\n", set.count);
        for (i = 0; i < set.count; i++)
            fprintf(stderr, "    %s: %s\n", set.findings[i].rule_id,
                    set.findings[i].summary);
    }

    CHECK_EQ_U64(set.count, 1, "只有 1 条结论");

    if (set.count >= 1)
        CHECK(strcmp(set.findings[0].rule_id, "RULE-BUDDY-001") == 0,
              "只触发 Buddy 规则");
}

/* ------------------------------------------------------------------ */
/* 阈值可配置性（§15.3）                                               */
/* ------------------------------------------------------------------ */

static void test_threshold_configurable(void)
{
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300}; /* 2 次增长 */
    const uint64_t bytes[] = {12800, 25600, 38400};

    printf("阈值可配置：提高门槛后不触发\n");

    rule_inputs_init(&r);
    r.quality.state = QUALITY_COMPLETE;
    r.heap_available = 1;
    r.window_seconds = 5;
    r.window_count = 3;
    {
        size_t i;

        for (i = 0; i < 3; i++) {
            r.window_active_objects[i] = objs[i];
            r.window_active_bytes[i] = bytes[i];
            r.window_alloc[i] = 1000;
            r.window_free[i] = 900;
        }
    }

    /* 默认门槛 3：2 次增长不够 */
    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 0, "默认门槛 3 时不触发");

    /* 把门槛降到 2：应触发 */
    r.heap_growth_min_windows = 2;
    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");
    CHECK_EQ_U64(set.count, 1, "门槛降为 2 后触发");
}

/*
 * 跨层规则可被配置关闭（§18.2 analysis.enable_cross_layer_rules）。
 *
 * 设计纪律：关闭时不是"没有共现"，而是"没有请求共现判定"。
 * 因此必须表现为"不输出 RULE-CROSS-001"，且不得计入被抑制数——
 * 否则使用者会误以为"判定过、但被质量门槛挡掉了"。
 */
static void test_cross_layer_disable(void)
{
    struct quality_inputs q;
    struct rule_inputs r;
    struct rule_set set;
    const uint64_t objs[] = {100, 200, 300, 400, 500};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200, 64000};
    size_t i;
    int found_cross = 0;

    printf("跨层规则可关闭：关闭后不输出共现，也不计入抑制\n");

    base_inputs(&q, &r);
    set_windows(&r, objs, bytes, 5);
    set_alloc_free_positive(&r, 1000, 900);
    set_buddy_signal(&r, "Normal", 400, 100);

    r.enable_cross_layer = 0;

    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功");

    for (i = 0; i < set.count; i++) {
        if (strcmp(set.findings[i].rule_id, "RULE-CROSS-001") == 0)
            found_cross = 1;
    }
    CHECK(!found_cross, "关闭后不输出 RULE-CROSS-001");

    /* Heap 与 Buddy 两条独立规则必须仍然输出 */
    {
        int found_heap = 0;
        int found_buddy = 0;

        for (i = 0; i < set.count; i++) {
            if (strcmp(set.findings[i].rule_id, "RULE-HEAP-001") == 0)
                found_heap = 1;
            if (strcmp(set.findings[i].rule_id, "RULE-BUDDY-001") == 0)
                found_buddy = 1;
        }
        CHECK(found_heap, "Heap 规则仍输出");
        CHECK(found_buddy, "Buddy 规则仍输出");
    }

    CHECK_EQ_U64(set.suppressed, 0, "关闭不等于被抑制");

    /* 打开后应重新出现，证明开关本身有效（不是碰巧没触发） */
    r.enable_cross_layer = 1;
    CHECK(rule_engine_run(&r, &set) == 0, "引擎执行成功（重新启用）");

    found_cross = 0;
    for (i = 0; i < set.count; i++) {
        if (strcmp(set.findings[i].rule_id, "RULE-CROSS-001") == 0)
            found_cross = 1;
    }
    CHECK(found_cross, "重新启用后输出 RULE-CROSS-001");
}

/* ------------------------------------------------------------------ */
/* 时间对齐与采集连续性（§14.1 / §16.2）                               */
/* ------------------------------------------------------------------ */

static int reason_contains(const struct quality_report *rep, const char *needle)
{
    size_t i;

    for (i = 0; i < rep->reason_count; i++) {
        if (strstr(rep->reasons[i], needle))
            return 1;
    }
    return 0;
}

static void test_quality_duplicate_cause(void)
{
    struct quality_inputs q;
    struct quality_report rep;

    printf("质量：duplicate 归因随补采前提变化\n");

    /*
     * 已启用补采 + 有丢弃：必须指向丢弃，不能再说"未补采"——
     * 否则使用者会去打开一个已经打开的开关。
     */
    base_inputs(&q, NULL);
    q.duplicate_alloc = 2725;
    q.bulk_free_enabled = 1;
    q.queue_dropped = 5000;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功");
    CHECK(reason_contains(&rep, "事件丢弃"), "归因指向事件丢弃");
    CHECK(!reason_contains(&rep, "kfree_rcu"), "不再声称 kfree_rcu 漏采");
    CHECK(rep.state == QUALITY_DEGRADED, "不计为 INCOMPLETE（丢弃已量化）");

    /* 已启用补采 + 无丢弃：残留应归因为真实地址复用 */
    base_inputs(&q, NULL);
    q.duplicate_alloc = 3;
    q.bulk_free_enabled = 1;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功");
    CHECK(reason_contains(&rep, "真实地址复用"), "归因指向真实复用");

    /* 未启用补采：保持原归因 */
    base_inputs(&q, NULL);
    q.duplicate_alloc = 500;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功");
    CHECK(reason_contains(&rep, "kfree_rcu"), "未启用补采时仍归因 kfree_rcu");
}

/*
 * 两个维度的判定边界：
 *   - 抖动不超过标称间隔 50% 不降级，超过才降级；
 *   - 漏采次数 > 0 即降级（趋势窗口已经出现空缺）；
 *   - 未评估（少于两帧）时不得凭空报问题。
 */
static void test_alignment_and_continuity(void)
{
    struct quality_inputs q;
    struct quality_report rep;
    const uint64_t MS = 1000000ULL;

    printf("时间对齐与采集连续性：抖动/漏采才降级，未评估不误报\n");

    base_inputs(&q, NULL);
    q.alignment_measured = 1;
    q.alignment_interval_ns = 1000 * MS;
    q.alignment_max_jitter_ns = 10 * MS;
    q.continuity_measured = 1;
    q.continuity_interval_ns = 1000 * MS;
    q.continuity_max_gap_ns = 1010 * MS;
    q.continuity_missed_ticks = 0;

    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功");
    CHECK(rep.state == QUALITY_COMPLETE, "稳定采样保持 COMPLETE");
    CHECK(rep.alignment_measured == 1, "时间对齐已记录");
    CHECK(rep.continuity_measured == 1, "连续性已记录");
    CHECK(!reason_contains(&rep, "抖动"), "稳定时不报时间对齐问题");
    CHECK(!reason_contains(&rep, "漏采"), "稳定时不报漏采");

    /* 抖动超过标称间隔的 50%：跨源对齐不可信 */
    q.alignment_max_jitter_ns = 600 * MS;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功（抖动）");
    CHECK(rep.state == QUALITY_DEGRADED, "抖动超 50% 降级");
    CHECK(reason_contains(&rep, "抖动"), "理由包含抖动");

    /* 漏采 2 次：趋势窗口出现空缺 */
    q.alignment_max_jitter_ns = 10 * MS;
    q.continuity_missed_ticks = 2;
    q.continuity_max_gap_ns = 3000 * MS;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功（漏采）");
    CHECK(rep.state == QUALITY_DEGRADED, "漏采降级");
    CHECK(reason_contains(&rep, "漏采 2 次"), "理由包含漏采次数");

    /* 调用栈获取成功率：30% < 50% 降级，90% 不降级 */
    base_inputs(&q, NULL);
    q.stack_acquisition_measured = 1;
    q.allocs_total = 100;
    q.allocs_with_stack = 30;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功（栈获取率低）");
    CHECK(rep.state == QUALITY_DEGRADED, "栈获取率低于 50% 降级");
    CHECK(rep.stack_acquisition_measured == 1, "栈获取率已记录");
    CHECK(reason_contains(&rep, "调用栈获取成功率"), "理由包含栈获取率");

    q.allocs_with_stack = 90;
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功（栈获取率正常）");
    CHECK(rep.state == QUALITY_COMPLETE, "栈获取率正常不降级");

    /* 未评估：字段保持 0，不得把"没检查"当成"通过"或"失败" */
    base_inputs(&q, NULL);
    CHECK(quality_evaluate(&q, 0.05, &rep) == 0, "评估成功（未评估）");
    CHECK(rep.state == QUALITY_COMPLETE, "未评估不降级");
    CHECK(rep.alignment_measured == 0, "未评估时 alignment_measured=0");
    CHECK(rep.continuity_measured == 0, "未评估时 continuity_measured=0");
}

/* ------------------------------------------------------------------ */
/* 规则结构完整性（§15.1 七要素）                                      */
/* ------------------------------------------------------------------ */

static void test_finding_structure(void)
{
    struct rule_inputs r;
    struct rule_finding f;
    const uint64_t objs[] = {100, 200, 300, 400};
    const uint64_t bytes[] = {12800, 25600, 38400, 51200};

    printf("规则结构：§15.1 要求的七要素齐全\n");

    rule_inputs_init(&r);
    r.quality.state = QUALITY_COMPLETE;
    r.heap_available = 1;
    r.window_seconds = 5;
    r.window_count = 4;
    {
        size_t i;

        for (i = 0; i < 4; i++) {
            r.window_active_objects[i] = objs[i];
            r.window_active_bytes[i] = bytes[i];
            r.window_alloc[i] = 1000;
            r.window_free[i] = 900;
        }
    }

    CHECK(rule_heap_001(&r, &f) == 0, "规则执行成功");
    CHECK(f.summary[0] != '\0', "1. 有摘要");
    CHECK(strlen(f.rule_id) > 0, "2. 有规则 ID");
    CHECK(strlen(f.rule_name) > 0, "3. 有规则名称");
    CHECK(f.evidence_count > 0, "4. 有证据列表");
    CHECK(f.limit_count > 0, "5. 有限制说明");
    CHECK(f.quality != QUALITY_UNAVAILABLE, "6. 记录适用质量状态");
    CHECK(f.suggest_count > 0, "7. 有建议检查方向");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 4 单元测试（规则与质量系统）\n");
    printf("=====================================================\n");
    printf("含 §20.4 的 S1–S9 模拟数据集\n\n");

    /* 质量状态 */
    test_quality_complete();
    test_quality_degraded_queue_loss();
    test_quality_incomplete_submit_fail();
    test_quality_incomplete_high_loss();
    test_quality_unavailable();
    test_quality_partial_source();
    test_quality_ledger_anomaly();
    test_quality_duplicate_cause();
    test_quality_worst_wins();
    test_alignment_and_continuity();

    /* S1–S9 模拟数据集 */
    test_S1_normal_stable();
    test_S2_heap_growth();
    test_S3_buddy_decline();
    test_buddy_001_page_fail_evidence();
    test_S4_cross_layer();
    test_S5_event_loss_suppresses();
    test_S6_time_misalignment();
    test_S7_symbolization_failure();
    test_S8_counter_heap_only();
    test_S9_counter_buddy_only();

    /* 阈值与结构 */
    test_threshold_configurable();
    test_threshold_affects_quality();
    test_cross_layer_disable();
    test_finding_structure();

    printf("\n-----------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
