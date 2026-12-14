/*
 * rule_engine.c - 可解释诊断规则引擎实现
 *
 * 设计依据：设计文档 V1.1 §15、§16.3、§16.4
 *
 * 实现纪律
 * ========
 * 1. 每条规则先检查质量门槛，不足则抑制（并计数），
 *    绝不在数据不可靠时输出强结论。
 * 2. 每条规则都必须填充 limitations：说清"这个结论在什么情况下不成立"。
 * 3. 不做因果断言：共现只说共现，泄漏只说"疑似线索"。
 * 4. 阈值来自输入结构，不写死在代码里。
 */
#include "rule_engine.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

const char *rule_severity_name(enum rule_severity s)
{
    switch (s) {
    case RULE_SEVERITY_WARNING:
        return "warning";
    case RULE_SEVERITY_CRITICAL:
        return "critical";
    case RULE_SEVERITY_INFO:
    default:
        return "info";
    }
}

void rule_inputs_init(struct rule_inputs *in)
{
    if (!in)
        return;

    memset(in, 0, sizeof(*in));

    /*
     * 默认阈值。§15.3：默认值只用于初始运行，
     * 必须在使用时向使用者声明这一点。
     */
    in->heap_growth_min_windows = 3;
    in->buddy_min_declines = 2;
    in->min_observation_seconds = 10;
    /* 默认启用跨层规则；配置文件可显式关闭（§18.2） */
    in->enable_cross_layer = 1;
}

/* 追加证据 */
static void add_evidence(struct rule_finding *f, const char *fmt, ...)
{
    va_list ap;

    if (f->evidence_count >= KM_RULE_MAX_EVIDENCE)
        return;

    va_start(ap, fmt);
    vsnprintf(f->evidence[f->evidence_count], KM_RULE_TEXT_LEN, fmt, ap);
    va_end(ap);
    /* 证据常整段复制质量理由，截断处可能切开汉字 */
    km_utf8_trim_incomplete(f->evidence[f->evidence_count]);
    f->evidence_count++;
}

/* 追加限制 */
static void add_limit(struct rule_finding *f, const char *fmt, ...)
{
    va_list ap;

    if (f->limit_count >= KM_RULE_MAX_LIMITS)
        return;

    va_start(ap, fmt);
    vsnprintf(f->limitations[f->limit_count], KM_RULE_TEXT_LEN, fmt, ap);
    va_end(ap);
    km_utf8_trim_incomplete(f->limitations[f->limit_count]);
    f->limit_count++;
}

/* 追加建议 */
static void add_suggest(struct rule_finding *f, const char *fmt, ...)
{
    va_list ap;

    if (f->suggest_count >= KM_RULE_MAX_SUGGEST)
        return;

    va_start(ap, fmt);
    vsnprintf(f->suggested_checks[f->suggest_count], KM_RULE_TEXT_LEN, fmt, ap);
    va_end(ap);
    km_utf8_trim_incomplete(f->suggested_checks[f->suggest_count]);
    f->suggest_count++;
}

/* 初始化 finding 的公共字段 */
static void finding_init(struct rule_finding *f, const char *id,
                         const char *name, enum quality_state q)
{
    memset(f, 0, sizeof(*f));
    km_strlcpy(f->rule_id, id, sizeof(f->rule_id));
    km_strlcpy(f->rule_name, name, sizeof(f->rule_name));
    f->quality = q;
    f->severity = RULE_SEVERITY_INFO;
}

/* ------------------------------------------------------------------ */
/* RULE-HEAP-001：对象账面持续增长                                     */
/* ------------------------------------------------------------------ */

int rule_heap_001(const struct rule_inputs *in, struct rule_finding *out)
{
    size_t i;
    size_t growth_windows = 0;
    size_t positive_alloc_free = 0;

    if (!in || !out)
        return -1;

    finding_init(out, "RULE-HEAP-001", "对象账面持续增长", in->quality.state);

    if (!in->heap_available) {
        /* 不设置 severity/summary：由调用方根据 summary 是否为空判断"未触发" */
        return 0;
    }

    /*
     * 质量门槛：INCOMPLETE 及以上（更差）时不得输出强结论。
     * §16.3：INCOMPLETE 数据不会产生强诊断结论。
     */
    if (in->quality.state >= QUALITY_INCOMPLETE) {
        km_strlcpy(out->summary,
                   "数据质量不足（INCOMPLETE 或 UNAVAILABLE），"
                   "抑制账面增长判定",
                   sizeof(out->summary));
        add_limit(out, "事件丢失或数据源缺失使活动对象数不可信，"
                       "增长趋势可能是采集缺陷而非真实增长");
        return 0;
    }

    if (in->window_count < 2) {
        return 0; /* 窗口不足，未触发 */
    }

    /*
     * 观测时间门槛（§15.2 明确列为触发条件之一）。
     *
     * 为什么必须检查：短时间的对象增长可能只是负载启动阶段的
     * 临时波动，不足以说明"持续增长"。设计文档要求
     * "观测时间达到配置要求"才允许输出增长结论。
     */
    {
        uint64_t observed_seconds =
            (uint64_t)in->window_count * in->window_seconds;

        if (observed_seconds < in->min_observation_seconds) {
            /*
             * 不触发，但记录原因：使用者需要知道
             * "没报警"是因为观测太短，而不是因为没有增长。
             */
            snprintf(out->summary, sizeof(out->summary),
                     "观测时长 %llu 秒未达门槛 %u 秒，暂不判定账面增长",
                     (unsigned long long)observed_seconds,
                     in->min_observation_seconds);
            add_limit(out,
                      "短时间内的对象增长可能是负载启动阶段的临时波动，"
                      "不足以构成持续增长证据");
            return 0;
        }
    }

    /* 统计连续增长的窗口数（活动对象数与前一个窗口比较） */
    for (i = 1; i < in->window_count; i++) {
        if (in->window_active_objects[i] > in->window_active_objects[i - 1])
            growth_windows++;
        else
            growth_windows = 0;

        /* alloc 减 free 持续为正 */
        if (in->window_alloc[i] > in->window_free[i])
            positive_alloc_free++;
        else
            positive_alloc_free = 0;
    }

    /*
     * 触发条件（§15.2）：以下两项必须【同时】成立。
     *
     * 为什么是 AND 而不是 OR：
     *   active_objects = 累计插入 - 累计释放。
     *   若某窗口 alloc > free 但活动对象数没有增长，
     *   唯一的可能是存在 unmatched_free（释放了会话外或未采集分配路径
     *   产生的对象），即数据本身矛盾。
     *   把这种矛盾判为"账面增长"会造成误报，
     *   正确做法是由质量系统降级，而不是触发增长告警。
     *
     * 因此两项必须同时成立才构成可信的增长证据。
     */
    if (growth_windows < in->heap_growth_min_windows ||
        positive_alloc_free < in->heap_growth_min_windows)
        return 0;

    {
        uint64_t first = in->window_active_objects[0];
        uint64_t last = in->window_active_objects[in->window_count - 1];
        uint64_t first_bytes = in->window_active_bytes[0];
        uint64_t last_bytes = in->window_active_bytes[in->window_count - 1];

        out->severity = RULE_SEVERITY_WARNING;

        snprintf(out->summary, sizeof(out->summary),
                 "账面活动对象在连续 %zu 个窗口内增长（%llu → %llu，Δ=%lld）",
                 growth_windows, (unsigned long long)first,
                 (unsigned long long)last,
                 (long long)last - (long long)first);

        add_evidence(out, "窗口数 %zu，每个窗口 %llu 秒，总观测 %zu 秒",
                     in->window_count, (unsigned long long)in->window_seconds,
                     in->window_count * (size_t)in->window_seconds);
        add_evidence(out, "活动对象: %llu → %llu（Δ=%lld）",
                     (unsigned long long)first, (unsigned long long)last,
                     (long long)last - (long long)first);
        add_evidence(out, "活动字节: %llu → %llu（Δ=%lld）",
                     (unsigned long long)first_bytes,
                     (unsigned long long)last_bytes,
                     (long long)last_bytes - (long long)first_bytes);
        add_evidence(out, "连续增长窗口数 %zu，alloc>free 连续窗口数 %zu",
                     growth_windows, positive_alloc_free);
        add_evidence(out, "账本异常: duplicate_alloc=%llu, unmatched_free=%llu",
                     (unsigned long long)in->duplicate_alloc,
                     (unsigned long long)in->unmatched_free);

        /*
         * 限制说明：这是规则最重要的部分。
         * §10.7 明确禁止单凭增长判定泄漏。
         */
        add_limit(out,
                  "不能单凭增长判定泄漏：会话结束时仍活动的对象只能称为"
                  "「未观察到释放的对象」");
        add_limit(out,
                  "判定泄漏需同时满足：多窗口持续增长 + 工作负载结束后不回落"
                  " + 数据质量足够");
        add_limit(out,
                  "本规则只追踪 kmalloc/kfree 路径，不含 kmem_cache_alloc 等路径，"
                  "增长可能来自未观测的分配路径");
        if (in->duplicate_alloc > 0 || in->unmatched_free > 0)
            add_limit(out,
                      "账本存在 %llu 次重复分配与 %llu 次未匹配释放，"
                      "活动对象数本身存在偏差",
                      (unsigned long long)in->duplicate_alloc,
                      (unsigned long long)in->unmatched_free);

        add_suggest(out, "在负载结束后继续观察若干窗口，确认活动对象是否回落");
        add_suggest(out, "结合工作负载时间线，确认增长是否与特定操作相关");
        add_suggest(out, "若能采集调用栈，按分配路径指纹进一步定位");
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* RULE-BUDDY-001：高阶块持续下降                                      */
/* ------------------------------------------------------------------ */

int rule_buddy_001(const struct rule_inputs *in, struct rule_finding *out)
{
    if (!in || !out)
        return -1;

    finding_init(out, "RULE-BUDDY-001", "高阶块持续下降", in->quality.state);

    if (!in->buddy_available)
        return 0;

    if (in->buddy_risk.level != BUDDY_RISK_SIGNAL)
        return 0;

    out->severity = RULE_SEVERITY_WARNING;

    snprintf(out->summary, sizeof(out->summary),
             "Zone %s/%s 的 Order>=%u 空闲块持续下降"
             "（%llu → %llu，净降 %.1f%%）",
             in->buddy_risk.node_name, in->buddy_risk.zone_name,
             in->buddy_risk.from_order,
             (unsigned long long)in->buddy_risk.start_blocks,
             (unsigned long long)in->buddy_risk.end_blocks,
             in->buddy_risk.has_ratio
                 ? -in->buddy_risk.delta_ratio * 100.0
                 : 0.0);

    add_evidence(out, "Zone %s/%s，Order>=%u",
                 in->buddy_risk.node_name, in->buddy_risk.zone_name,
                 in->buddy_risk.from_order);
    add_evidence(out, "空闲块: %llu → %llu（Δ=%lld）",
                 (unsigned long long)in->buddy_risk.start_blocks,
                 (unsigned long long)in->buddy_risk.end_blocks,
                 (long long)in->buddy_risk.delta);
    if (in->buddy_risk.has_ratio)
        add_evidence(out, "变化比例 %.1f%%",
                     in->buddy_risk.delta_ratio * 100.0);
    add_evidence(out, "下降步数 %u / 总步数 %u，连续下降 %u 步",
                 in->buddy_risk.decline_steps, in->buddy_risk.total_steps,
                 in->buddy_risk.consecutive_declines);
    add_evidence(out, "理论可拆分能力 C_m: %llu → %llu",
                 (unsigned long long)in->buddy_risk.start_split_capacity,
                 (unsigned long long)in->buddy_risk.end_split_capacity);
    add_evidence(out, "总空闲页: %llu → %llu（Δ=%lld），低阶块 %llu / %llu 页",
                 (unsigned long long)in->buddy_risk.start_total_pages,
                 (unsigned long long)in->buddy_risk.end_total_pages,
                 (long long)in->buddy_risk.total_pages_delta,
                 (unsigned long long)in->buddy_risk.low_order_blocks,
                 (unsigned long long)in->buddy_risk.low_order_pages);

    /*
     * 限制说明（§12.5 硬性要求）：
     * 没有分配请求/失败证据时只是风险信号。
     */
    add_limit(out,
              "没有目标高阶分配请求或失败事件的证据时，这只是风险信号，"
              "不能声称「碎片化已导致分配失败」");
    add_limit(out,
              "C_m 只是 Buddy 统计下的理论可拆分数量，不保证实际分配成功；"
              "实际分配还受迁移类型、Zone、水位与运行时约束影响");
    /*
     * 失败事件是否被采集会改变这条结论的强度，因此必须按实情说明：
     *   未采集  -> 无法确认是否真的失败（只能停留在风险信号）
     *   已采集  -> 有失败总数可据此判断"是否真的发生"，但仍无法归因到具体 Zone
     */
    if (in->page_fail_available) {
        add_limit(out,
                  "本次已采集页面分配失败事件（失败 %llu 次，观测 %llu 秒），"
                  "可用于确认是否真的发生失败；但失败时无 page 指针，"
                  "无法把失败归因到具体 Zone / 迁移类型",
                  (unsigned long long)in->page_fail_total,
                  (unsigned long long)in->page_fail_covered_seconds);
    } else {
        add_limit(out,
                  "本工具本次未采集页面分配失败事件"
                  "（未启用 --page-fail 或分配器符号不可用），"
                  "无法确认分配是否真的失败");
    }
    if (in->buddy_risk.total_trend == BUDDY_TOTAL_DECREASING)
        add_limit(out,
                  "观察期内总空闲页同时减少，这更像内存被消耗而非碎片化，"
                  "应结合工作负载判断");

    add_suggest(out, "检查该 Zone 的高阶分配需求（如大页、DMA 缓冲区）");
    add_suggest(out, "查看 /proc/pagetypeinfo 确认迁移类型分布");
    add_suggest(out, "延长观测窗口，排除瞬时波动");

    return 0;
}

/* ------------------------------------------------------------------ */
/* RULE-CROSS-001：Heap 增长与 Buddy 高阶块下降共现                    */
/* ------------------------------------------------------------------ */

int rule_cross_001(const struct rule_inputs *in, struct rule_finding *out)
{
    struct rule_finding heap;
    struct rule_finding buddy;

    if (!in || !out)
        return -1;

    finding_init(out, "RULE-CROSS-001", "Heap 增长与 Buddy 高阶块下降共现",
                 in->quality.state);

    if (!in->heap_available || !in->buddy_available)
        return 0;

    /*
     * 跨层关联要求两侧都触发了各自的规则。
     * 这是最低门槛：任一侧不成立，共现就无从谈起。
     */
    if (rule_heap_001(in, &heap) != 0 || rule_buddy_001(in, &buddy) != 0)
        return -1;

    if (heap.summary[0] == '\0' || buddy.summary[0] == '\0')
        return 0;

    /*
     * 质量门槛（§15.2 明确要求）：时间对齐质量满足要求、
     * 数据质量不为 INCOMPLETE。
     */
    if (in->quality.state >= QUALITY_INCOMPLETE) {
        km_strlcpy(out->summary,
                   "数据质量不足（INCOMPLETE 或 UNAVAILABLE），"
                   "抑制跨层共现判定",
                   sizeof(out->summary));
        add_limit(out, "跨层关联依赖 Heap 与 Buddy 两侧数据的时序可信度，"
                       "任一侧质量不足都会使共现失去意义");
        return 0;
    }

    out->severity = RULE_SEVERITY_WARNING;

    /*
     * 措辞必须精确：说"共现"，不说"导致"。
     * §14.4 明确禁止把共现改写成因果。
     */
    snprintf(out->summary, sizeof(out->summary),
             "Heap 账面增长与 Zone %s/%s 的 Order>=%u 块下降在同一观测期出现"
             "（时间共现，不代表因果）",
             in->buddy_risk.node_name, in->buddy_risk.zone_name,
             in->buddy_risk.from_order);

    add_evidence(out, "Heap 侧: %s", heap.summary);
    add_evidence(out, "Buddy 侧: %s", buddy.summary);
    add_evidence(out, "两侧规则均已独立触发，构成时间共现");
    add_evidence(out, "数据质量: %s", quality_state_name(in->quality.state));

    /*
     * 这是本规则最重要的限制：共现 ≠ 因果。
     */
    add_limit(out,
              "时间共现不能证明因果关系：Heap 分配未必来自同一 Zone，"
              "也未必对应受影响的 Order");
    add_limit(out,
              "Heap 对象事件不携带物理页归属信息，"
              "无法证明某个对象的分配导致了特定 Order 的块减少");
    add_limit(out,
              "缺少高阶分配请求/失败事件的直接证据，"
              "只能作为线索指向进一步排查");
    add_limit(out,
              "两侧采样节奏不同（事件流 vs 周期快照），"
              "时间窗口对齐存在固有误差");

    add_suggest(out, "在更细的时间粒度上对齐两侧数据，确认变化是否同步");
    add_suggest(out, "检查 Heap 增长路径是否涉及大块分配（> 8KB 走页分配器）");
    add_suggest(out, "用可控工作负载复现，分别验证两侧的响应");

    return 0;
}

/* ------------------------------------------------------------------ */
/* RULE-QUALITY-001：观测数据不完整                                    */
/* ------------------------------------------------------------------ */

int rule_quality_001(const struct rule_inputs *in, struct rule_finding *out)
{
    size_t i;

    if (!in || !out)
        return -1;

    finding_init(out, "RULE-QUALITY-001", "观测数据不完整", in->quality.state);

    if (in->quality.state == QUALITY_COMPLETE)
        return 0;

    out->severity = (in->quality.state == QUALITY_UNAVAILABLE)
                        ? RULE_SEVERITY_CRITICAL
                        : RULE_SEVERITY_WARNING;

    snprintf(out->summary, sizeof(out->summary),
             "数据质量为 %s，影响结论可靠性",
             quality_state_name(in->quality.state));

    /* 把质量评估的每条理由都作为证据输出 */
    for (i = 0; i < in->quality.reason_count; i++)
        add_evidence(out, "%s", in->quality.reasons[i]);

    if (in->quality.has_loss_ratio)
        add_evidence(out, "丢失率 %.2f%%（基于已观测事件数）",
                     in->quality.loss_ratio * 100.0);

    add_limit(out,
              "质量状态是规则化判定，不是统计学置信概率（§16.3）");
    add_limit(out, "COMPLETE 不表示绝对无误，只表示当前观测范围内"
                   "未发现已知关键问题");

    add_suggest(out, "检查采集权限与内核能力探测结果（kmscope caps）");
    add_suggest(out, "降低事件速率或增大 Ring Buffer / 队列容量后重测");
    add_suggest(out, "对受影响的窗口重新采集以获得干净基线");

    return 0;
}

/* ------------------------------------------------------------------ */
/* 引擎                                                               */
/* ------------------------------------------------------------------ */

/* 把 finding 加入结果集（summary 为空表示未触发，不加入） */
static void push_finding(struct rule_set *set, const struct rule_finding *f)
{
    if (f->summary[0] == '\0')
        return;
    if (set->count >= KM_RULE_MAX_FINDINGS)
        return;

    set->findings[set->count++] = *f;
}

int rule_engine_run(const struct rule_inputs *in, struct rule_set *out)
{
    struct rule_finding f;
    size_t before;

    if (!in || !out)
        return -1;

    memset(out, 0, sizeof(*out));

    /*
     * 执行顺序有意义：
     *   先跑 QUALITY（它总是最后一个被加入，但先算能确保质量信息完整），
     *   再跑两条独立规则，最后跑跨层关联（依赖前两者）。
     */
    before = out->count;
    if (rule_heap_001(in, &f) == 0)
        push_finding(out, &f);

    if (rule_buddy_001(in, &f) == 0)
        push_finding(out, &f);

    /*
     * 跨层规则可被配置关闭（§18.2 analysis.enable_cross_layer_rules）。
     * 关闭时不是"没有共现"，而是"没有请求共现判定"——
     * 报告必须能区分这两者，因此不把它计入 suppressed。
     */
    if (in->enable_cross_layer && rule_cross_001(in, &f) == 0)
        push_finding(out, &f);

    if (rule_quality_001(in, &f) == 0)
        push_finding(out, &f);

    /*
     * 统计被质量门槛抑制的规则数。
     *
     * 为什么必须报告：如果只输出"没有发现风险"，
     * 使用者无法区分"确实没有风险"和"因为数据质量差而没判定"。
     */
    if (in->quality.state >= QUALITY_INCOMPLETE) {
        /* Heap 与 Cross 两条规则依赖干净的 Heap 数据 */
        if (in->heap_available)
            out->suppressed += in->enable_cross_layer ? 2 : 1;
    }

    (void)before;
    return 0;
}
