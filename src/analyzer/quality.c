/*
 * quality.c - 数据质量评估实现
 *
 * 设计依据：设计文档 V1.1 §16.3（质量状态策略）
 *
 * 实现纪律
 * ========
 * 1. 不做加权评分：所有判定都是"某条件成立 → 某状态"，可逐条复核
 * 2. 降级理由必须记录：使用者要能知道为什么不是 COMPLETE
 * 3. 状态取最差：任何一条致命问题都不能被其他指标"平均掉"
 */
#include "quality.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

const char *quality_state_name(enum quality_state s)
{
    switch (s) {
    case QUALITY_COMPLETE:
        return "COMPLETE";
    case QUALITY_DEGRADED:
        return "DEGRADED";
    case QUALITY_INCOMPLETE:
        return "INCOMPLETE";
    case QUALITY_UNAVAILABLE:
        return "UNAVAILABLE";
    default:
        return "UNKNOWN";
    }
}

enum quality_state quality_worse(enum quality_state a, enum quality_state b)
{
    return (a >= b) ? a : b;
}

/* 追加一条降级理由（容量满时静默丢弃，不覆盖已有理由） */
static void add_reason(struct quality_report *r, const char *fmt, ...)
{
    va_list ap;

    if (r->reason_count >= sizeof(r->reasons) / sizeof(r->reasons[0]))
        return;

    va_start(ap, fmt);
    vsnprintf(r->reasons[r->reason_count], sizeof(r->reasons[0]), fmt, ap);
    va_end(ap);
    /* 截断可能正好切开汉字，留下半截 UTF-8 会让 quality.json 非法 */
    km_utf8_trim_incomplete(r->reasons[r->reason_count]);

    r->reason_count++;
}

int quality_evaluate(const struct quality_inputs *in,
                     double incomplete_threshold,
                     struct quality_report *out)
{
    enum quality_state state = QUALITY_COMPLETE;
    uint64_t loss_total;
    uint64_t dropped_total;

    if (!in || !out)
        return -1;

    memset(out, 0, sizeof(*out));

    /*
     * 第一步：数据源可用性（最高优先级）。
     *
     * 两个来源都不可用 => UNAVAILABLE，与"采集质量差"完全不同：
     * 前者是"从未采集"，后者是"采集了但丢了很多"。
     */
    if (!in->heap_source_available && !in->buddy_source_available) {
        out->state = QUALITY_UNAVAILABLE;
        add_reason(out,
                   "Heap 与 Buddy 数据源均不可用，无任何可用观测数据");
        return 0;
    }

    /*
     * 单个数据源不可用时，只影响依赖它的分析，
     * 整体质量降为 DEGRADED 而不是 UNAVAILABLE——
     * 因为另一路数据仍然可信（§16.3 "相关分析标记 UNAVAILABLE"）。
     */
    if (!in->heap_source_available) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out, "Heap 事件源不可用：依赖 Heap 的分析不成立，"
                        "Buddy 分析不受影响");
    }
    if (!in->buddy_source_available) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out, "Buddy 数据源不可用：依赖 Buddy 的分析不成立，"
                        "Heap 分析不受影响");
    }

    /*
     * 第二步：无法界定范围的丢失 => INCOMPLETE。
     *
     * 为什么"无法界定"最严重：
     *   kernel_submit_fail 发生在内核侧，用户态不知道具体丢了多少条、
     *   丢了哪些地址。这种不确定性无法量化，因此结论不可靠。
     */
    if (in->kernel_submit_fail > 0) {
        state = quality_worse(state, QUALITY_INCOMPLETE);
        add_reason(out,
                   "Ring Buffer 提交失败 %llu 次：内核侧丢弃，"
                   "丢失的具体事件与地址不可知，账本状态不可靠",
                   (unsigned long long)in->kernel_submit_fail);
    }

    if (in->capacity_exceeded > 0) {
        state = quality_worse(state, QUALITY_INCOMPLETE);
        add_reason(out,
                   "账本容量溢出 %llu 次：超出容量的分配未入账，"
                   "活动对象数已不可信",
                   (unsigned long long)in->capacity_exceeded);
    }

    /*
     * 第三步：可量化的丢失 => DEGRADED，但若比例过高则升级为 INCOMPLETE。
     *
     * 这是唯一使用数值阈值的地方，且阈值由调用方提供，
     * 不在代码里写死——§15.3 要求阈值按目标设备实测校准。
     */
    dropped_total = in->ringbuf_dropped + in->queue_dropped;
    loss_total = dropped_total + in->malformed_events +
                 in->unknown_type_events;

    if (in->events_observed > 0) {
        out->has_loss_ratio = 1;
        out->loss_ratio = (double)loss_total / (double)in->events_observed;
    }

    out->loss_any = (loss_total > 0) ? 1 : 0;

    if (dropped_total > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out,
                   "事件传输丢失 %llu 条（Ring Buffer %llu + 用户态队列 %llu）："
                   "账本不完整",
                   (unsigned long long)dropped_total,
                   (unsigned long long)in->ringbuf_dropped,
                   (unsigned long long)in->queue_dropped);
    }

    if (in->malformed_events > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out, "事件格式异常 %llu 条：结构定义可能与内核不一致",
                   (unsigned long long)in->malformed_events);
    }

    if (in->unknown_type_events > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out, "未知事件类型 %llu 条：事件语义可能变化",
                   (unsigned long long)in->unknown_type_events);
    }

    /*
     * 页面分配失败事件的提交失败（§4.3 P2）。
     *
     * 与第一、二步的内核提交失败同一性质（内核侧丢弃、丢了多少不可知），
     * 但它只影响"失败次数是否被低估"，不会让账本状态不可靠，
     * 因此只降为 DEGRADED，并在理由里说明影响范围。
     * 未启用该采集时恒为 0，不构成质量问题。
     */
    if (in->page_fail_submit_fail > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out,
                   "页面分配失败事件提交失败 %llu 次：失败次数可能被低估，"
                   "但对象账本不受影响",
                   (unsigned long long)in->page_fail_submit_fail);
    }

    /*
     * 丢失率超过阈值时升级为 INCOMPLETE。
     *
     * 判据：当丢失比例高到一定程度，"哪些对象还在"这个核心结论
     * 就不再成立，此时应明确说"不可靠"而不是"DEGRADED"。
     */
    if (out->has_loss_ratio && incomplete_threshold > 0.0 &&
        out->loss_ratio > incomplete_threshold) {
        state = quality_worse(state, QUALITY_INCOMPLETE);
        add_reason(out,
                   "事件丢失率 %.2f%% 超过阈值 %.2f%%："
                   "丢失程度使账本核心结论不可靠",
                   out->loss_ratio * 100.0, incomplete_threshold * 100.0);
    }

    /*
     * 第四步：账本内部异常。
     *
     * duplicate_alloc 的主因已定位：kfree_rcu/kvfree_rcu 的延迟释放
     * 在 6.18/7.0 走 SLUB sheaf 快路径与批量通道，两条路都无 tracepoint，
     * 导致这类 free 未被采集；可用 --bulk-free 同时挂载两个探针补采
     * （实测 duplicate 下降 99.9991%）。成因说明与实验见
     * docs/phase2-object-ledger.md。
     *
     * 但即便已知成因，未启用补采时账本的活跃对象数仍会偏高，
     * 因此按"已知限制"处理：降为 DEGRADED，不作为 INCOMPLETE。
     *
     * 这个判断有明确依据，不是回避问题：
     * 账本自洽性已验证（active = allocated - freed），
     * 异常是采集覆盖范围的已知边界。
     */
    if (in->duplicate_alloc > 0) {
        /*
         * 归因必须随前提变化，不能一句"kfree_rcu 漏采"套到底：
         *   - 未启用补采：延迟释放路径确实没采到，但不能断言它是唯一原因；
         *   - 已启用补采且存在事件丢弃：duplicate 是丢弃造成的假性升高，
         *     此时若还归因为"未补采"，使用者会去开一个已经开着的开关；
         *   - 已启用补采且无丢弃：残留的是真实地址复用。
         */
        int has_drop = (in->kernel_submit_fail > 0 ||
                        in->ringbuf_dropped > 0 || in->queue_dropped > 0);

        state = quality_worse(state, QUALITY_DEGRADED);
        out->ledger_anomaly = 1;

        if (in->bulk_free_enabled && has_drop) {
            add_reason(out,
                       "重复分配 %llu 次：本轮存在事件丢弃，free 缺失使地址复用"
                       "无法配对，duplicate 被高估（非账本逻辑缺陷）；"
                       "加大 --ring-buffer / --queue 后重跑",
                       (unsigned long long)in->duplicate_alloc);
        } else if (in->bulk_free_enabled) {
            add_reason(out,
                       "重复分配 %llu 次：已启用 --bulk-free 补采且链路无丢弃，"
                       "残留多为真实地址复用（free 落在会话外或未采集路径）",
                       (unsigned long long)in->duplicate_alloc);
        } else {
            add_reason(out,
                       "重复分配 %llu 次：未启用 --bulk-free，kfree_rcu 延迟释放"
                       "事件未被采集（这是重复分配的常见来源之一）；"
                       "账本活跃对象数存在偏差",
                       (unsigned long long)in->duplicate_alloc);
        }
    }

    if (in->unmatched_free > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        out->ledger_anomaly = 1;
        add_reason(out,
                   "未匹配释放 %llu 次：可能为会话外分配或未采集的分配路径"
                   "（如 kmem_cache_alloc），账本覆盖不完整",
                   (unsigned long long)in->unmatched_free);
    }

    /*
     * 第五步：Buddy 侧质量。
     */
    if (in->buddy_source_available && in->buddy_samples == 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out, "Buddy 数据源可用但未取得任何有效快照：无法形成趋势");
    } else if (in->buddy_parse_failures > 0) {
        state = quality_worse(state, QUALITY_DEGRADED);
        add_reason(out,
                   "Buddy 快照解析失败 %d 次：趋势窗口存在空缺，"
                   "连续下降判定可能漏检",
                   in->buddy_parse_failures);
    }

    /*
     * 第六步：调用栈质量（Fingerprint，P1）。
     *
     * 只在真的尝试过采集/解析调用栈时才评估，避免未启用 --stacks 的
     * 会话被误判为"栈获取失败"。
     */
    if (in->stack_acquisition_measured && in->allocs_total > 0) {
        double rate = (double)in->allocs_with_stack /
                      (double)in->allocs_total;

        out->stack_acquisition_measured = 1;
        out->stack_acquisition_rate = rate;

        if (rate < 0.5) {
            state = quality_worse(state, QUALITY_DEGRADED);
            add_reason(out,
                       "调用栈获取成功率 %.1f%% 偏低："
                       "分配路径指纹覆盖面不足",
                       rate * 100.0);
        }
    }

    if (in->symbolization_attempted && in->stacks_total > 0) {
        double rate =
            (double)in->stacks_symbolized / (double)in->stacks_total;

        if (rate < 0.5) {
            state = quality_worse(state, QUALITY_DEGRADED);
            add_reason(out,
                       "符号解析率 %.1f%% 偏低：分配路径指纹可能失真",
                       rate * 100.0);
        }
    }

    /*
     * 第七步：时间对齐与采集连续性（§14.1 / §16.2）。
     *
     * 与前面几步不同，这里评估的是"时间戳本身是否可信"：
     *   - 时间对齐：相邻快照实际间隔相对标称间隔的最大抖动。
     *     §14.1 要求无法证明跨源时间戳可比时必须在报告中声明限制；
     *     抖动过大意味着 Buddy 快照与 Heap 事件窗口的边界对不齐。
     *   - 运行连续性：按标称间隔折算出的漏采次数。漏采会让趋势窗口
     *     出现空缺，Buddy 连续下降等判据可能漏检。
     *
     * 判据使用"标称间隔的比例"而不是绝对纳秒，便于不同采样间隔复用。
     */
    if (in->alignment_measured && in->alignment_interval_ns > 0) {
        out->alignment_measured = 1;
        out->alignment_max_jitter_ns = in->alignment_max_jitter_ns;
        out->alignment_interval_ns = in->alignment_interval_ns;

        if ((double)in->alignment_max_jitter_ns >
            (double)in->alignment_interval_ns * 0.5) {
            state = quality_worse(state, QUALITY_DEGRADED);
            add_reason(out,
                       "采样时间戳最大抖动 %.1f ms（标称间隔 %.1f ms）："
                       "跨源时间对齐可信度下降",
                       (double)in->alignment_max_jitter_ns / 1000000.0,
                       (double)in->alignment_interval_ns / 1000000.0);
        }
    }

    if (in->continuity_measured && in->continuity_interval_ns > 0) {
        out->continuity_measured = 1;
        out->continuity_max_gap_ns = in->continuity_max_gap_ns;
        out->continuity_missed_ticks = in->continuity_missed_ticks;

        if (in->continuity_missed_ticks > 0) {
            state = quality_worse(state, QUALITY_DEGRADED);
            add_reason(out,
                       "采集循环漏采 %llu 次（相邻快照最大间隔 %.1f ms，"
                       "标称 %.1f ms）：趋势窗口存在空缺",
                       (unsigned long long)in->continuity_missed_ticks,
                       (double)in->continuity_max_gap_ns / 1000000.0,
                       (double)in->continuity_interval_ns / 1000000.0);
        }
    }

    out->state = state;
    return 0;
}
