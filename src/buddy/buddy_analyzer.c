/*
 * buddy_analyzer.c - Buddy 趋势与高阶页风险分析实现
 *
 * 设计依据：设计文档 V1.1 §12、§23 阶段 3
 *
 * 实现原则
 * ========
 * 1. 纯计算，不读文件、不分配内存——因此可完全离线验证
 * 2. 每个异常情形都有明确返回值，不静默跳过
 * 3. 公式与文档逐字对应，注释标注章节号
 * 4. 判定必须同时输出"限制说明"，避免把统计趋势误读为因果结论
 */
#include "buddy_analyzer.h"

#include <stdio.h>
#include <string.h>

#include "common.h"

/* 安全移位：order >= 63 时返回 0，避免未定义行为 */
static uint64_t safe_shl(uint64_t base, uint32_t shift)
{
    if (shift >= 63)
        return 0;
    return base << shift;
}

void buddy_series_init(struct buddy_series *s)
{
    if (!s)
        return;

    memset(s, 0, sizeof(*s));
    s->count = 0;
    s->head = 0;
    s->overwritten = 0;
}

int buddy_series_append(struct buddy_series *s, const struct buddy_frame *f)
{
    if (!s || !f)
        return -1;

    s->frames[s->head] = *f;
    s->head = (s->head + 1) % KM_BUDDY_MAX_SNAPSHOTS;

    if (s->count < KM_BUDDY_MAX_SNAPSHOTS) {
        s->count++;
    } else {
        /*
         * 缓冲区已满：覆盖最旧帧。
         * 必须记录覆盖次数——这是"长时间运行、内存有界"的直接证据，
         * 也让使用者知道趋势窗口只有最近 N 帧。
         */
        s->overwritten++;
    }

    return 0;
}

const struct buddy_frame *buddy_series_at(const struct buddy_series *s,
                                          size_t i)
{
    size_t idx;

    if (!s || s->count == 0 || i >= s->count)
        return NULL;

    /*
     * 逻辑顺序：下标 0 是最旧帧。
     * 当缓冲区未满时 head == count，最旧帧在 0；
     * 当已覆盖时，最旧帧位于 head（即将被覆盖的位置）。
     */
    if (s->count < KM_BUDDY_MAX_SNAPSHOTS)
        idx = i;
    else
        idx = (s->head + i) % KM_BUDDY_MAX_SNAPSHOTS;

    return &s->frames[idx];
}

const struct buddy_frame *buddy_series_latest(const struct buddy_series *s)
{
    if (!s || s->count == 0)
        return NULL;

    return buddy_series_at(s, s->count - 1);
}

/* ------------------------------------------------------------------ */
/* 指标计算                                                            */
/* ------------------------------------------------------------------ */

uint64_t buddy_order_free_bytes(uint64_t blocks, uint32_t order,
                                uint64_t page_size)
{
    if (blocks == 0 || page_size == 0)
        return 0;

    /*
     * §12.3：B_k = N_k × 2^k × P
     * 分两步做乘，避免 (blocks << order) 在极端值下溢出后
     * 再乘 page_size 时静默回绕。这里接受溢出（uint64 上限），
     * 但保证 order 越界时返回 0 而不是未定义行为。
     */
    return safe_shl(blocks, order) * page_size;
}

uint64_t buddy_zone_free_pages(const struct buddy_zone_sample *z)
{
    uint64_t total = 0;
    uint32_t k;

    if (!z)
        return 0;

    /*
     * §12.3：B_zone = Σ N_k × 2^k × P
     *
     * 本函数返回 Σ N_k × 2^k，即"等效基础页数"（不含 P）。
     * 需要字节数时用 buddy_zone_free_bytes_of()。
     */
    for (k = 0; k <= z->max_order && k < KM_BUDDY_MAX_ORDERS; k++)
        total += safe_shl(z->blocks[k], k);

    return total;
}

uint64_t buddy_zone_free_bytes_of(const struct buddy_zone_sample *z,
                                  uint64_t page_size)
{
    if (page_size == 0)
        return 0;
    return buddy_zone_free_pages(z) * page_size;
}

uint64_t buddy_split_capacity(const struct buddy_zone_sample *z,
                              uint32_t target_order)
{
    uint64_t total = 0;
    uint32_t k;

    if (!z)
        return 0;

    /*
     * §12.4：C_m = Σ_{k=m}^{K} N_k × 2^(k-m)
     *
     * 含义：把 Order>=m 的空闲块全部拆成 Order m 的块，
     * 理论上能得到多少块。
     *
     * 必须强调（§12.4 结尾）：这是 Buddy 统计下的理论值，
     * 不保证实际分配成功。
     */
    for (k = target_order; k <= z->max_order && k < KM_BUDDY_MAX_ORDERS; k++) {
        uint64_t blocks = z->blocks[k];

        if (blocks == 0)
            continue;
        total += safe_shl(blocks, k - target_order);
    }

    return total;
}

int buddy_frame_find_zone(const struct buddy_frame *f, const char *node,
                          const char *zone)
{
    size_t i;

    if (!f || !node || !zone)
        return -1;

    for (i = 0; i < f->zone_count; i++) {
        if (strcmp(f->zones[i].node_name, node) == 0 &&
            strcmp(f->zones[i].zone_name, zone) == 0)
            return (int)i;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* 趋势分析                                                            */
/* ------------------------------------------------------------------ */

int buddy_compute_order_trend(const struct buddy_series *s, const char *node,
                              const char *zone, uint32_t order,
                              struct buddy_order_trend *out)
{
    size_t i;
    int found_any = 0;
    uint64_t prev_blocks = 0;

    if (!s || !node || !zone || !out)
        return -1;
    if (order >= KM_BUDDY_MAX_ORDERS)
        return -1;
    if (s->count < 2)
        return -1; /* 单帧无法形成趋势 */

    memset(out, 0, sizeof(*out));
    km_strlcpy(out->node_name, node, sizeof(out->node_name));
    km_strlcpy(out->zone_name, zone, sizeof(out->zone_name));
    out->order = order;

    /*
     * 单次线性扫描即可：只遍历完整帧，且只在"该帧确实包含目标 Zone"
     * 时更新状态。prev_blocks 只在真正比较过的相邻观测之间推进，
     * 因此 consecutive_declines 的语义严格是"连续观测到下降"，
     * 而不是"跳帧后碰巧更小"。
     */
    for (i = 0; i < s->count; i++) {
        const struct buddy_frame *f = buddy_series_at(s, i);
        const struct buddy_zone_sample *z;
        uint64_t blocks;
        int zi;

        if (!f || !f->complete)
            continue;

        zi = buddy_frame_find_zone(f, node, zone);
        if (zi < 0)
            continue;

        z = &f->zones[zi];

        /*
         * 两个层级的完整性检查都必须做：
         *   f->complete   : 整帧可用
         *   z->complete   : 该 Zone 的数据可用
         * 只检查前者会漏掉"整帧读取成功但单个 Zone 解析异常"的情形，
         * 那种情况会把 0 值当真值，算出虚假暴降。
         */
        if (!z->complete)
            continue;

        /* Order 超出该 Zone 实际范围时视为 0（内核减少了 Order 数） */
        blocks = (order <= z->max_order) ? z->blocks[order] : 0;

        if (!found_any) {
            out->start_blocks = blocks;
            out->min_blocks = blocks;
            out->max_blocks = blocks;
            found_any = 1;
        } else {
            if (blocks < out->min_blocks)
                out->min_blocks = blocks;
            if (blocks > out->max_blocks)
                out->max_blocks = blocks;

            out->comparable_steps++;
            if (blocks < prev_blocks)
                out->consecutive_declines++;
            else
                out->consecutive_declines = 0;
        }

        out->end_blocks = blocks;
        prev_blocks = blocks;
    }

    if (!found_any)
        return -1; /* 所有帧都缺少该 Zone/Order */

    out->delta = (int64_t)out->end_blocks - (int64_t)out->start_blocks;

    if (out->start_blocks > 0) {
        out->has_ratio = 1;
        out->delta_ratio = (double)out->delta / (double)out->start_blocks;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* 高阶页风险判定                                                      */
/* ------------------------------------------------------------------ */

/* 汇总某帧中 Order>=target 的块数（§12.5 的"高阶块"口径） */
static int sum_blocks_from_order(const struct buddy_frame *f,
                                 const char *node, const char *zone,
                                 uint32_t target, uint64_t *out)
{
    int zi;
    uint32_t k;
    uint64_t total = 0;

    if (!f || !node || !zone || !out)
        return -1;

    zi = buddy_frame_find_zone(f, node, zone);
    if (zi < 0)
        return -1;

    for (k = target; k <= f->zones[zi].max_order && k < KM_BUDDY_MAX_ORDERS;
         k++)
        total += f->zones[zi].blocks[k];

    *out = total;
    return 0;
}

/* 总空闲页变化的判定容差（百分比）。
 *
 * 为什么需要容差：实测 836876 页变化 -1101 页仅 0.13%，
 * 属采样噪声。若按正负号判定，会把"总空闲基本不变 + 高阶减少"
 * 这一真正的碎片化特征误判为"内存被消耗"，造成漏报。
 *
 * 5% 的依据：Buddy 空闲页在秒级窗口内受工作负载波动影响，
 * 通常远小于 5%；而真实的内存消耗趋势（如缓存填充）会在
 * 数十秒内累积到远超 5%。该值应在目标设备上按实测校准。
 */
#define KM_BUDDY_TOTAL_TOLERANCE_PCT 5.0

/* 根据起止值判定总空闲页的变化趋势 */
static enum buddy_total_trend classify_total_trend(uint64_t start,
                                                   uint64_t end,
                                                   int *has_ratio,
                                                   double *ratio_pct)
{
    int64_t delta;
    double pct;

    if (has_ratio)
        *has_ratio = 0;
    if (ratio_pct)
        *ratio_pct = 0.0;

    if (start == 0) {
        /* 起始为 0 时相对变化无定义，只能按绝对量判断 */
        if (end == 0)
            return BUDDY_TOTAL_STABLE;
        return end > 0 ? BUDDY_TOTAL_INCREASING : BUDDY_TOTAL_STABLE;
    }

    delta = (int64_t)end - (int64_t)start;
    pct = (double)delta / (double)start * 100.0;

    if (has_ratio)
        *has_ratio = 1;
    if (ratio_pct)
        *ratio_pct = pct;

    if (pct > KM_BUDDY_TOTAL_TOLERANCE_PCT)
        return BUDDY_TOTAL_INCREASING;
    if (pct < -KM_BUDDY_TOTAL_TOLERANCE_PCT)
        return BUDDY_TOTAL_DECREASING;
    return BUDDY_TOTAL_STABLE;
}

int buddy_analyze_high_order_risk_opts(const struct buddy_series *s,
                                       uint32_t target_order,
                                       size_t min_frames,
                                       uint32_t min_declines,
                                       double min_net_decline_ratio,
                                       int require_stable_total,
                                       struct buddy_risk_report *out)
{
    size_t i;
    size_t complete_frames = 0;

    if (!s || !out)
        return -1;

    /* 未指定阈值时用默认值，避免除零与误触发 */
    if (min_net_decline_ratio <= 0.0)
        min_net_decline_ratio = 0.10;

    memset(out, 0, sizeof(*out));

    if (s->count < min_frames || target_order >= KM_BUDDY_MAX_ORDERS) {
        out->level = BUDDY_RISK_INSUFFICIENT;
        snprintf(out->rationale, sizeof(out->rationale),
                 "现有帧数 %zu，所需 %zu。", s->count, min_frames);
        snprintf(out->limitation, sizeof(out->limitation),
                 "有效帧数 %zu 少于所需 %zu，无法形成趋势判定",
                 s->count, min_frames);
        return 0;
    }

    /* 统计完整帧数，用于判断数据是否足够 */
    for (i = 0; i < s->count; i++) {
        const struct buddy_frame *f = buddy_series_at(s, i);

        if (f && f->complete)
            complete_frames++;
    }

    if (complete_frames < min_frames) {
        out->level = BUDDY_RISK_INSUFFICIENT;
        snprintf(out->rationale, sizeof(out->rationale),
                 "完整帧 %zu 个，不完整帧 %zu 个。", complete_frames,
                 s->count - complete_frames);
        snprintf(out->limitation, sizeof(out->limitation),
                 "完整帧仅 %zu 个（总 %zu），少于所需 %zu；"
                 "解析不完整的帧不参与判定",
                 complete_frames, s->count, min_frames);
        return 0;
    }

    /*
     * 逐个 Zone 检查。取"下降最明显"的那一个作为代表性结论。
     * 注意：多 Zone 同时下降时只报告一个，这是有意的简化——
     * 报告格式只支持单个 Zone，若需全量输出应扩展为列表。
     */
    {
        const struct buddy_frame *first_frame = NULL;
        size_t zi;
        int best_score_set = 0;
        int64_t best_delta = 0;
        struct buddy_risk_report best;

        /*
         * 诊断用：记录"净下降最明显"的候选，即使未触发也输出。
         * 用于区分「确实无趋势」与「判据过严导致漏检」。
         */
        int diag_set = 0;
        double diag_net_ratio = 0.0;
        uint64_t diag_start_blocks = 0;
        uint64_t diag_end_blocks = 0;
        uint32_t diag_decline_steps = 0;
        uint32_t diag_total_steps = 0;
        uint32_t diag_consecutive = 0;
        int diag_path_a = 0;
        int diag_path_b_raw = 0;
        int diag_blocked_by_total = 0;
        char diag_node[KM_BUDDY_NODE_LEN] = "";
        char diag_zone[KM_BUDDY_ZONE_LEN] = "";

        memset(&best, 0, sizeof(best));

        /* 以第一个完整帧确定 Zone 清单 */
        for (i = 0; i < s->count; i++) {
            const struct buddy_frame *f = buddy_series_at(s, i);

            if (f && f->complete) {
                first_frame = f;
                break;
            }
        }
        if (!first_frame) {
            out->level = BUDDY_RISK_INSUFFICIENT;
            snprintf(out->limitation, sizeof(out->limitation),
                     "没有完整帧可用于确定 Zone 清单");
            return 0;
        }

        for (zi = 0; zi < first_frame->zone_count; zi++) {
            const char *node = first_frame->zones[zi].node_name;
            const char *zone = first_frame->zones[zi].zone_name;
            uint64_t start_blocks = 0;
            uint64_t end_blocks = 0;
            int have_start = 0;
            int have_end = 0;
            uint64_t start_split = 0;
            uint64_t end_split = 0;
            uint32_t declines = 0;
            uint32_t steps = 0;
            uint32_t total_steps = 0;
            uint32_t decline_steps = 0;
            uint64_t prev = 0;
            int have_prev = 0;
            uint64_t low_blocks = 0;
            uint64_t low_pages = 0;
            uint64_t start_total_pages = 0;
            uint64_t end_total_pages = 0;
            int have_start_pages = 0;

            for (i = 0; i < s->count; i++) {
                const struct buddy_frame *f = buddy_series_at(s, i);
                uint64_t cur = 0;
                int zi_cur;

                if (!f || !f->complete)
                    continue;

                if (sum_blocks_from_order(f, node, zone, target_order, &cur) !=
                    0)
                    continue;

                zi_cur = buddy_frame_find_zone(f, node, zone);
                if (zi_cur < 0)
                    continue;

                /* Zone 级完整性检查：与趋势函数保持一致 */
                if (!f->zones[zi_cur].complete)
                    continue;

                if (!have_start) {
                    start_blocks = cur;
                    start_split = buddy_split_capacity(&f->zones[zi_cur],
                                                       target_order);
                    have_start = 1;
                }

                if (have_prev) {
                    steps++;
                    total_steps++;

                    /*
                     * 两个独立计数器：
                     *   declines       : 连续下降帧数，遇上升即归零（路径 A）
                     *   decline_steps  : 累计下降步数，不归零（路径 B）
                     *
                     * 为什么必须分开记录：真实 Buddy 数据抖动大，
                     * 连续下降帧数往往为 0，但整体趋势可能明显下降。
                     * 只靠 declines 会漏检（实测 10.1% 净下降未被检出）。
                     */
                    if (cur < prev) {
                        declines++;
                        decline_steps++;
                    } else {
                        declines = 0;
                    }
                }

                prev = cur;
                have_prev = 1;
                end_blocks = cur;
                end_split = buddy_split_capacity(&f->zones[zi_cur],
                                                 target_order);
                have_end = 1;

                /*
                 * 低阶块是否充裕（§12.5 第 2 点）：
                 * 若低阶也紧张，则高阶下降不足以说明"碎片化"，
                 * 可能只是整体内存不足。
                 *
                 * 同时记录总空闲页数——这是区分"碎片化"与"内存消耗"的
                 * 关键依据：
                 *   总空闲页不变或增加 + 高阶块减少 => 碎片化
                 *   总空闲页减少 + 高阶块减少     => 内存被消耗
                 */
                {
                    uint32_t k;
                    uint64_t low = 0;
                    uint64_t low_pg = 0;
                    uint64_t total_pg = 0;

                    for (k = 0; k < target_order && k < KM_BUDDY_MAX_ORDERS;
                         k++) {
                        low += f->zones[zi_cur].blocks[k];
                        low_pg += safe_shl(f->zones[zi_cur].blocks[k], k);
                    }
                    total_pg = buddy_zone_free_pages(&f->zones[zi_cur]);

                    low_blocks = low;
                    low_pages = low_pg;

                    if (!have_start_pages) {
                        start_total_pages = total_pg;
                        have_start_pages = 1;
                    }
                    end_total_pages = total_pg;
                }
            }

            if (!have_start || !have_end || steps == 0)
                continue;

            {
                int64_t delta = (int64_t)end_blocks - (int64_t)start_blocks;
                double net_ratio = 0.0;
                int ratio_valid = (start_blocks > 0);
                int path_a = 0;
                int path_b = 0;
                int blocked_by_total = 0;

                if (ratio_valid)
                    net_ratio = (double)delta / (double)start_blocks;

                /*
                 * 路径 A：连续下降（原判据）
                 *   适用于平滑单调下降，反误报能力强。
                 */
                path_a = (delta < 0 && declines >= min_declines);

                /*
                 * 路径 B：净下降 + 多数步下降（新增）
                 *
                 * 为什么需要：真实 Buddy 数据抖动大，几乎不会出现
                 * 连续多帧单调下降。实测 order>=4 整体下降 10.1%
                 * 但 declines 不足 2，导致漏检。
                 *
                 * 判据：
                 *   - 净下降比例 <= -min_net_decline_ratio
                 *   - 下降步数 >= 总步数的 50%（多数步在下降）
                 * 两者同时成立，说明是持续趋势而非单点波动。
                 */
                if (ratio_valid && total_steps > 0 &&
                    net_ratio <= -min_net_decline_ratio &&
                    (uint64_t)decline_steps * 2 >= (uint64_t)total_steps)
                    path_b = 1;

                /*
                 * 记录"净下降最明显"的候选，即使最终未触发。
                 *
                 * 为什么必须记录：若不记录，报告只有"未发现风险"，
                 * 使用者无法区分"确实无趋势"与"判据过严导致漏检"。
                 * 实测 19.6% 净下降未触发时，必须能看到是哪一项拦住的。
                 */
                if (delta < 0) {
                    if (!diag_set || net_ratio < diag_net_ratio) {
                        diag_set = 1;
                        diag_net_ratio = net_ratio;
                        diag_start_blocks = start_blocks;
                        diag_end_blocks = end_blocks;
                        diag_decline_steps = decline_steps;
                        diag_total_steps = total_steps;
                        diag_consecutive = declines;
                        diag_path_a = path_a;
                        diag_path_b_raw = path_b;
                        km_strlcpy(diag_node, node, sizeof(diag_node));
                        km_strlcpy(diag_zone, zone, sizeof(diag_zone));
                    }
                }

                if (path_a || path_b) {
                    /*
                     * 额外约束：若总空闲页明显减少，
                     * 更像"内存被消耗"而非碎片化，不触发信号。
                     *
                     * 该检查只对路径 B 生效——路径 A 是平滑强信号，
                     * 保留原有行为以免改变已验证的场景。
                     */
                    if (path_b && !path_a && require_stable_total) {
                        int has_r = 0;
                        double pct = 0.0;
                        enum buddy_total_trend tt = classify_total_trend(
                            have_start_pages ? start_total_pages : 0,
                            end_total_pages, &has_r, &pct);

                        if (tt == BUDDY_TOTAL_DECREASING) {
                            /* 被"总空闲减少"约束拦住，记录原因 */
                            if (diag_set)
                                blocked_by_total = 1;
                            diag_blocked_by_total = 1;
                            continue;
                        }
                    }

                    if (!best_score_set || delta < best_delta) {
                        best_delta = delta;
                        best_score_set = 1;
                        memset(&best, 0, sizeof(best));
                        best.level = BUDDY_RISK_SIGNAL;
                        km_strlcpy(best.node_name, node,
                                   sizeof(best.node_name));
                        km_strlcpy(best.zone_name, zone,
                                   sizeof(best.zone_name));
                        best.from_order = target_order;
                        best.start_blocks = start_blocks;
                        best.end_blocks = end_blocks;
                        best.delta = delta;
                        if (start_blocks > 0) {
                            best.has_ratio = 1;
                            best.delta_ratio = (double)delta /
                                               (double)start_blocks;
                        }
                        best.start_split_capacity = start_split;
                        best.end_split_capacity = end_split;
                        best.frames_compared = (size_t)steps + 1;
                        best.consecutive_declines = declines;
                        best.steps = steps;
                        best.decline_steps = decline_steps;
                        best.total_steps = total_steps;
                        best.low_order_blocks = low_blocks;
                        best.low_order_pages = low_pages;
                        best.start_total_pages =
                            have_start_pages ? start_total_pages : 0;
                        best.end_total_pages = end_total_pages;
                        best.total_pages_delta =
                            (int64_t)end_total_pages -
                            (int64_t)(have_start_pages ? start_total_pages : 0);
                        best.total_trend = classify_total_trend(
                            best.start_total_pages, best.end_total_pages,
                            &best.has_total_ratio, &best.total_ratio_pct);
                    }
                }

                (void)blocked_by_total;
            }
        }

        if (!best_score_set) {
            /*
             * 未触发风险信号时，也必须给出判读依据。
             *
             * 只有"未发现风险"四个字是不够的——使用者无法判断
             * 是真的没有风险，还是判定维度选错了。
             * 这里主动输出总空闲页数的变化方向，让结论可复核。
             */
            uint64_t s_pages = 0;
            uint64_t e_pages = 0;
            int have_s = 0;

            /* 取首个与末个完整帧中所有 Zone 的总空闲页数 */
            for (i = 0; i < s->count; i++) {
                const struct buddy_frame *f = buddy_series_at(s, i);
                size_t k;

                if (!f || !f->complete)
                    continue;

                {
                    uint64_t tot = 0;

                    for (k = 0; k < f->zone_count; k++)
                        tot += buddy_zone_free_pages(&f->zones[k]);

                    if (!have_s) {
                        s_pages = tot;
                        have_s = 1;
                    }
                    e_pages = tot;
                }
            }

            out->level = BUDDY_RISK_NONE;
            out->from_order = target_order;
            out->start_total_pages = s_pages;
            out->end_total_pages = e_pages;
            out->total_pages_delta = (int64_t)e_pages - (int64_t)s_pages;
            out->total_trend = classify_total_trend(
                s_pages, e_pages, &out->has_total_ratio,
                &out->total_ratio_pct);

            snprintf(out->rationale, sizeof(out->rationale),
                     "Order>=%u 未触发风险信号；"
                     "同期全系统 Buddy 空闲页 %llu → %llu（Δ=%lld%s）。",
                     target_order,
                     (unsigned long long)s_pages,
                     (unsigned long long)e_pages,
                     (long long)out->total_pages_delta,
                     out->has_total_ratio ? "" : "，比例无定义");

            /*
             * 关键诊断输出：展示"净下降最明显"的 Zone 及其未触发原因。
             *
             * 放在 rationale 而非 limitation：
             * limitation 已被主说明占去大半（约 300 字节 / 512），
             * 追加诊断会被 snprintf 截断而丢失——这正是实测踩到的坑。
             *
             * 没有这段信息，使用者无法区分：
             *   - 确实没有下降趋势（判据正确）
             *   - 有明显的净下降但步数判据/总空闲约束拦住了（可能漏检）
             */
            if (diag_set) {
                size_t used = strlen(out->rationale);

                snprintf(out->rationale + used,
                         sizeof(out->rationale) - used,
                         " [最接近触发] %s/%s Order>=%u：%llu → %llu"
                         "（净降 %.1f%%），下降步数 %u/%u，连续下降 %u 步；"
                         "路径A=%s，路径B=%s%s。",
                         diag_node, diag_zone, target_order,
                         (unsigned long long)diag_start_blocks,
                         (unsigned long long)diag_end_blocks,
                         diag_net_ratio * 100.0, diag_decline_steps,
                         diag_total_steps, diag_consecutive,
                         diag_path_a ? "成立" : "不成立",
                         diag_path_b_raw ? "成立" : "不成立",
                         diag_blocked_by_total ? "（但总空闲明显减少，被拒绝）"
                                               : "");
            }

            snprintf(out->limitation, sizeof(out->limitation),
                     "在 %zu 个完整帧、%u 个 Zone 中未发现 "
                     "Order>=%u 连续下降达到 %u 步的情形。%s",
                     complete_frames, (unsigned)first_frame->zone_count,
                     target_order, min_declines,
                     out->total_trend == BUDDY_TOTAL_INCREASING
                         ? "空闲页明显增加，属于内存释放。"
                         : (out->total_trend == BUDDY_TOTAL_DECREASING
                                ? "空闲页明显减少，属于内存被消耗；"
                                  "若需评估碎片化，应关注「总空闲基本不变"
                                  "而高阶块持续减少」的情形。"
                                : "空闲页总量在容差内基本不变；"
                                  "此时若高阶块持续减少，即符合碎片化特征。"));
            return 0;
        }

        *out = best;

        /*
         * 判读依据：明确给出"为什么判定为风险信号"，
         * 并指出是否满足碎片化的定义特征（总空闲不变/增加 + 高阶减少）。
         *
         * 同时说明触发路径：连续下降（A）还是净趋势下降（B），
         * 让使用者知道判定的依据强度。
         */
        snprintf(out->rationale, sizeof(out->rationale),
                 "Zone %s/%s 的 Order>=%u 块数 %llu → %llu（Δ=%lld，"
                 "%s）；理论可拆分能力 C_%u 由 %llu 变为 %llu；"
                 "同期该 Zone 总空闲页 %llu → %llu（Δ=%lld）。",
                 out->node_name, out->zone_name, target_order,
                 (unsigned long long)out->start_blocks,
                 (unsigned long long)out->end_blocks, (long long)out->delta,
                 out->consecutive_declines >= min_declines
                     ? "满足连续下降"
                     : "无连续下降但整体趋势下降且多数步在下降",
                 target_order,
                 (unsigned long long)out->start_split_capacity,
                 (unsigned long long)out->end_split_capacity,
                 (unsigned long long)out->start_total_pages,
                 (unsigned long long)out->end_total_pages,
                 (long long)out->total_pages_delta);

        /*
         * 限制说明必须随结论一起给出（§12.5 / §14.4：
         * 没有分配请求或失败证据时，只能输出风险信号）。
         */
        snprintf(out->limitation, sizeof(out->limitation),
                 "这是基于 Buddy 空闲块统计的趋势信号，"
                 "不构成「碎片化已导致分配失败」的证据。%s"
                 "要确认真实影响，还需要目标高阶分配请求或失败事件的证据；"
                 "实际分配还受 Zone、迁移类型、分配标志与运行时约束影响。",
                 out->total_trend == BUDDY_TOTAL_STABLE
                     ? "观察期内总空闲页基本不变，"
                       "符合「总空闲不变而高阶块减少」的碎片化特征。"
                     : (out->total_trend == BUDDY_TOTAL_INCREASING
                            ? "观察期内总空闲页同时增加，"
                              "符合「总空闲增加而高阶块减少」的碎片化特征。"
                            : "注意：观察期内总空闲页明显减少，"
                              "这更像内存被消耗而非碎片化，"
                              "应结合工作负载判断。"));
    }

    return 0;
}

/*
 * 简化接口：使用默认阈值。
 *
 * 默认值：
 *   min_net_decline_ratio = 10%（路径 B 的净下降门槛）
 *   require_stable_total  = 1（总空闲明显减少时不触发路径 B）
 *
 * 这两个默认值来自一次实测校准：30 秒负载下 Order>=4 从 670 降到 602
 * （-10.1%），连续下降帧数不足 2 但下降步数占多数。
 * 属于"初始运行值"，不是普适科学阈值（§15.3）。
 */
int buddy_analyze_high_order_risk(const struct buddy_series *s,
                                  uint32_t target_order, size_t min_frames,
                                  uint32_t min_declines,
                                  struct buddy_risk_report *out)
{
    return buddy_analyze_high_order_risk_opts(s, target_order, min_frames,
                                              min_declines, 0.10, 1, out);
}
