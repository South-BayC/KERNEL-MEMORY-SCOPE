/*
 * snapshot_report.c - Buddy 一次性快照渲染
 *
 * 设计依据：设计文档 V1.1 §12.2 / §12.3 / §18.1
 *
 * 口径（必须与报告中的 Buddy 章节一致）
 * ====================================
 * Order k 的每个空闲块含 2^k 个基础页；
 *   等效页数 = Σ N_k × 2^k
 *   空闲字节 = 等效页数 × 页大小
 * 这是 Buddy 空闲块统计的估算，不是 /proc/meminfo 的“可用内存”。
 */
#include "snapshot_report.h"

#include <stdio.h>

#include "common.h"

/* 各 Zone 中最大的 Order 个数（buddyinfo 通常为 11，即 Order 0..10） */
static size_t max_order_count(const struct buddy_snapshot *snap)
{
    size_t i;
    size_t max = 0;

    for (i = 0; i < snap->zone_count; i++) {
        if (snap->zones[i].order_count > max)
            max = snap->zones[i].order_count;
    }
    return max;
}

/* 取某个 Zone 在指定 Order 上的空闲块数；不存在时返回 0 */
static uint64_t zone_blocks_at(const struct buddy_zone_snapshot *zone,
                               uint32_t order)
{
    size_t i;

    for (i = 0; i < zone->order_count; i++) {
        if (zone->orders[i].order == order)
            return zone->orders[i].free_blocks;
    }
    return 0;
}

/* 等效页数 = Σ N_k × 2^k；Order >= 63 的异常值跳过（避免移位未定义） */
static uint64_t zone_equiv_pages(const struct buddy_zone_snapshot *zone)
{
    uint64_t total = 0;
    size_t i;

    for (i = 0; i < zone->order_count; i++) {
        uint32_t order = zone->orders[i].order;

        if (order >= 63)
            continue;
        total += zone->orders[i].free_blocks * ((uint64_t)1 << order);
    }
    return total;
}

static int validate(const struct snapshot_report *report, struct strbuf *out)
{
    if (!report || !report->snap || !out)
        return KM_ERR_INVALID_ARG;
    return KM_OK;
}

int snapshot_report_render_text(const struct snapshot_report *report,
                                struct strbuf *out)
{
    const struct buddy_snapshot *snap;
    size_t i;
    size_t k;
    size_t max_orders;
    uint64_t total_pages = 0;
    uint64_t total_bytes = 0;
    char ts[32];
    int rc = validate(report, out);

    if (rc != KM_OK)
        return rc;

    snap = report->snap;
    strbuf_reset(out);
    km_utc_now_iso8601(ts, sizeof(ts));

    strbuf_append(out, "Buddy 空闲页快照\n");
    strbuf_append(out, "================\n");
    strbuf_appendf(out, "  数据源            : %s\n",
                   report->source ? report->source : "(未知)");
    strbuf_appendf(out, "  生成时刻 (UTC)    : %s\n", ts);
    strbuf_appendf(out, "  单调时钟          : %llu ns\n",
                   (unsigned long long)snap->timestamp_ns);
    strbuf_appendf(out, "  页大小            : %llu 字节\n",
                   (unsigned long long)report->page_size);
    strbuf_appendf(out,
                   "  解析              : %zu 行（异常 %zu 行，Order 不一致 %zu）\n",
                   snap->line_count, snap->bad_line_count,
                   snap->order_mismatch_count);
    strbuf_appendf(out, "  Zone 数           : %zu\n", snap->zone_count);

    if (snap->bad_line_count > 0) {
        /*
         * 解析失败的行不进入表格，但必须让使用者知道表格不完整。
         * 静默跳过会让“Zone 数”看起来像真实的全集。
         */
        strbuf_appendf(out,
                       "  ! 有 %zu 行无法解析，未计入下表\n",
                       snap->bad_line_count);
    }

    max_orders = max_order_count(snap);

    if (snap->zone_count == 0) {
        strbuf_append(out, "\n  （没有可显示的 Zone）\n");
    } else {
        strbuf_append(out, "\n");

        /*
         * 表头：O0/O1/... 是 Order 编号，完整含义见下方口径说明。
         * 不写 "Order 0" 是为了在 11 个 Order 时仍能在一屏内放下。
         */
        strbuf_appendf(out, "  %-6s%-12s", "Node", "Zone");
        for (k = 0; k < max_orders; k++)
            strbuf_appendf(out, "O%-6zu", k);
        strbuf_append(out, "  等效页数     空闲(MiB)\n");

        strbuf_append(out,
                      "  ------------------------------------------------------------"
                      "----------------\n");

        for (i = 0; i < snap->zone_count; i++) {
            const struct buddy_zone_snapshot *z = &snap->zones[i];
            uint64_t pages = zone_equiv_pages(z);
            uint64_t bytes = pages * report->page_size;

            total_pages += pages;
            total_bytes += bytes;

            strbuf_appendf(out, "  %-6s%-12s", z->node_name, z->zone_name);
            for (k = 0; k < max_orders; k++)
                strbuf_appendf(out, "%-7llu",
                               (unsigned long long)zone_blocks_at(z,
                                                                  (uint32_t)k));
            strbuf_appendf(out, "  %-12llu  %.2f\n",
                           (unsigned long long)pages,
                           (double)bytes / (1024.0 * 1024.0));
        }

        strbuf_appendf(out,
                       "\n  合计              : 等效页数 %llu，空闲 %.2f MiB\n",
                       (unsigned long long)total_pages,
                       (double)total_bytes / (1024.0 * 1024.0));
    }

    /*
     * 迁移类型分布（§12.1，仅当 pagetypeinfo 可解析时输出）。
     *
     * 这段回答的是 buddyinfo 回答不了的问题：
     *   "Order>=4 的空闲块里，有多少是 Movable、多少是 Unmovable？"
     * Movable 的大块再多也满足不了 Unmovable 请求，这是碎片化
     * 分析里区分"有内存"与"能分配"的关键（§12.5）。
     *
     * 只在 report->pti 非 NULL 时输出，保持无该数据源时的行为不变。
     */
    if (report->pti) {
        const struct pagetypeinfo_snapshot *pt = report->pti;

        strbuf_append(out, "\n  迁移类型分布（/proc/pagetypeinfo）\n");

        if (!pt->have_header) {
            strbuf_append(out, "    ! 未解析到 Order 表头，无法按列对应\n");
        } else {
            strbuf_appendf(out,
                           "  解析              : %zu 行（可疑 %zu，列数不符 %zu）%s\n",
                           pt->data_line_count, pt->bad_line_count,
                           pt->order_mismatch_count,
                           pt->complete ? "" : "  ! 不完整");
            strbuf_appendf(out, "  Zone 数           : %zu\n",
                           pt->zone_count);
            if (pt->have_block_count_section)
                strbuf_appendf(
                    out,
                    "  已分配块统计      : %zu 行（第二张表，未纳入本表）\n",
                    pt->block_count_line_count);

            if (pt->dropped_zone_count > 0 ||
                pt->dropped_type_count > 0 ||
                pt->dropped_order_count > 0)
                strbuf_appendf(
                    out,
                    "  ! 因容量上限丢弃：Zone %zu / 类型 %zu / Order %zu\n",
                    pt->dropped_zone_count, pt->dropped_type_count,
                    pt->dropped_order_count);

            /*
             * 只列 Order>=4 的汇总——这是高阶页风险关注的区间。
             * 逐 Order 明细在 JSON 里完整保留，文本表保持一屏可读。
             */
            strbuf_appendf(out,
                           "\n  %-8s%-14s%-14s%-12s%-12s%s\n", "Node", "Zone",
                           "类型", "Order>=4块", "等效页", "全零?");
            strbuf_append(out,
                          "  ----------------------------------------------------"
                          "--------------------\n");

            {
                size_t zi;

                for (zi = 0; zi < pt->zone_count; zi++) {
                    const struct pti_zone *z = &pt->zones[zi];
                    size_t ti;

                    for (ti = 0; ti < z->type_count; ti++) {
                        const struct pti_migrate_type *t = &z->types[ti];
                        uint64_t blocks = 0;
                        uint64_t pages = 0;
                        size_t oi;

                        for (oi = 0; oi < t->order_count; oi++) {
                            if (t->orders[oi].order < 4 ||
                                t->orders[oi].order >= 63)
                                continue;
                            blocks += t->orders[oi].free_blocks;
                            pages += t->orders[oi].free_blocks
                                     << t->orders[oi].order;
                        }

                        strbuf_appendf(out, "  %-8s%-14s%-14s%-12llu%-12llu%s\n",
                                       z->node_name, z->zone_name,
                                       t->type_name,
                                       (unsigned long long)blocks,
                                       (unsigned long long)pages,
                                       z->all_zero ? "是" : "");
                    }
                }
            }

            strbuf_append(out,
                          "\n  判读边界\n"
                          "    - 迁移类型是内核的分配策略分类，不是物理属性；\n"
                          "      Movable 的空闲块不能被 Unmovable 请求直接使用\n"
                          "    - 本表只是瞬时分布，不能据此断定某次分配已失败；\n"
                          "      分配成败还受 Zone、分配标志与运行时约束影响（§12.5）\n");
        }
    } else if (report->pti_error && report->pti_error[0]) {
        /*
         * 读不到 pagetypeinfo 时必须说明原因，不能静默省略整段——
         * 否则使用者无法区分"这台机器没有该数据源"与
         * "工具忘了输出"。
         */
        strbuf_appendf(out,
                       "\n  迁移类型分布      : 不可用（%s）\n",
                       report->pti_error);
    }

    strbuf_append(out, "\n  口径说明\n");
    strbuf_append(out, "    - Order k 的每个空闲块含 2^k 个基础页\n");
    strbuf_append(out,
                  "    - 等效页数 = Σ N_k × 2^k；乘以页大小才是字节数\n");
    strbuf_append(out,
                  "    - 本表是 /proc/buddyinfo 的瞬时值，不构成碎片化结论；\n");
    strbuf_append(out,
                  "      判断碎片化需要多次采样与趋势分析（见 kmscope start）\n");

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}

int snapshot_report_render_json(const struct snapshot_report *report,
                                struct strbuf *out)
{
    const struct buddy_snapshot *snap;
    size_t i;
    size_t k;
    uint64_t total_pages = 0;
    uint64_t total_bytes = 0;
    char ts[32];
    int rc = validate(report, out);

    if (rc != KM_OK)
        return rc;

    snap = report->snap;
    strbuf_reset(out);
    km_utc_now_iso8601(ts, sizeof(ts));

    strbuf_append(out, "{\n");
    strbuf_appendf(out, "  \"schema_version\": %d,\n", KMSCOPE_SCHEMA_VERSION);
    strbuf_append(out, "  \"tool\": \"kmscope\",\n");
    strbuf_appendf(out, "  \"tool_version\": \"%s\",\n", KMSCOPE_VERSION);
    strbuf_appendf(out, "  \"generated_at_utc\": \"%s\",\n", ts);
    strbuf_append(out, "  \"source\": \"");
    strbuf_append_json_escaped(out, report->source ? report->source : "");
    strbuf_append(out, "\",\n");
    strbuf_appendf(out, "  \"timestamp_ns\": %llu,\n",
                   (unsigned long long)snap->timestamp_ns);
    strbuf_appendf(out, "  \"page_size\": %llu,\n",
                   (unsigned long long)report->page_size);

    strbuf_append(out, "  \"parse\": {\n");
    strbuf_appendf(out, "    \"lines\": %zu,\n", snap->line_count);
    strbuf_appendf(out, "    \"bad_lines\": %zu,\n", snap->bad_line_count);
    strbuf_appendf(out, "    \"order_mismatch\": %zu\n",
                   snap->order_mismatch_count);
    strbuf_append(out, "  },\n");

    strbuf_append(out, "  \"zones\": [\n");
    for (i = 0; i < snap->zone_count; i++) {
        const struct buddy_zone_snapshot *z = &snap->zones[i];
        uint64_t pages = zone_equiv_pages(z);
        uint64_t bytes = pages * report->page_size;

        total_pages += pages;
        total_bytes += bytes;

        strbuf_append(out, "    {\n");
        strbuf_append(out, "      \"node\": \"");
        strbuf_append_json_escaped(out, z->node_name);
        strbuf_append(out, "\",\n");
        strbuf_append(out, "      \"zone\": \"");
        strbuf_append_json_escaped(out, z->zone_name);
        strbuf_append(out, "\",\n");

        strbuf_append(out, "      \"orders\": [\n");
        for (k = 0; k < z->order_count; k++) {
            strbuf_appendf(
                out, "        { \"order\": %u, \"free_blocks\": %llu }%s\n",
                z->orders[k].order,
                (unsigned long long)z->orders[k].free_blocks,
                (k + 1 == z->order_count) ? "" : ",");
        }
        strbuf_append(out, "      ],\n");

        strbuf_appendf(out, "      \"equivalent_pages\": %llu,\n",
                       (unsigned long long)pages);
        strbuf_appendf(out, "      \"free_bytes\": %llu\n",
                       (unsigned long long)bytes);
        strbuf_appendf(out, "    }%s\n",
                       (i + 1 == snap->zone_count) ? "" : ",");
    }
    strbuf_append(out, "  ],\n");

    strbuf_append(out, "  \"totals\": {\n");
    strbuf_appendf(out, "    \"equivalent_pages\": %llu,\n",
                   (unsigned long long)total_pages);
    strbuf_appendf(out, "    \"free_bytes\": %llu\n",
                   (unsigned long long)total_bytes);
    strbuf_append(out, "  },\n");

    /*
     * 迁移类型分布（§12.1）。pti 为 NULL 时不输出该键，
     * 保持无该数据源时的 JSON 结构与之前一致。
     */
    if (report->pti) {
        const struct pagetypeinfo_snapshot *pt = report->pti;

        strbuf_append(out, "  \"migrate_types\": {\n");
        strbuf_append(out, "    \"available\": true,\n");
        strbuf_appendf(out, "    \"source\": \"%s\",\n",
                       KM_PAGETYPEINFO_PATH);
        strbuf_appendf(out, "    \"have_header\": %s,\n",
                       pt->have_header ? "true" : "false");
        strbuf_appendf(out, "    \"page_block_order\": %u,\n",
                       pt->page_block_order);
        strbuf_appendf(out, "    \"pages_per_block\": %llu,\n",
                       (unsigned long long)pt->pages_per_block);
        strbuf_appendf(out, "    \"complete\": %s,\n",
                       pt->complete ? "true" : "false");
        strbuf_appendf(out, "    \"data_lines\": %zu,\n",
                       pt->data_line_count);
        strbuf_appendf(out, "    \"bad_lines\": %zu,\n", pt->bad_line_count);
        strbuf_appendf(out, "    \"order_mismatch\": %zu,\n",
                       pt->order_mismatch_count);
        strbuf_appendf(out, "    \"block_count_lines\": %zu,\n",
                       pt->block_count_line_count);
        strbuf_appendf(out, "    \"have_block_count_section\": %s,\n",
                       pt->have_block_count_section ? "true" : "false");
        strbuf_appendf(out, "    \"dropped\": { \"zones\": %zu, \"types\": %zu,"
                            " \"orders\": %zu },\n",
                       pt->dropped_zone_count, pt->dropped_type_count,
                       pt->dropped_order_count);

        strbuf_append(out, "    \"zones\": [\n");
        {
            size_t zi;

            for (zi = 0; zi < pt->zone_count; zi++) {
                const struct pti_zone *z = &pt->zones[zi];
                size_t ti;

                strbuf_append(out, "      {\n");
                strbuf_append(out, "        \"node\": \"");
                strbuf_append_json_escaped(out, z->node_name);
                strbuf_append(out, "\",\n");
                strbuf_append(out, "        \"zone\": \"");
                strbuf_append_json_escaped(out, z->zone_name);
                strbuf_append(out, "\",\n");
                strbuf_appendf(out, "        \"all_zero\": %s,\n",
                               z->all_zero ? "true" : "false");
                strbuf_append(out, "        \"types\": [\n");

                for (ti = 0; ti < z->type_count; ti++) {
                    const struct pti_migrate_type *t = &z->types[ti];
                    size_t oi;

                    strbuf_append(out, "          {\n");
                    strbuf_append(out, "            \"type\": \"");
                    strbuf_append_json_escaped(out, t->type_name);
                    strbuf_append(out, "\",\n");
                    strbuf_append(out, "            \"orders\": [");

                    for (oi = 0; oi < t->order_count; oi++)
                        strbuf_appendf(
                            out, "%s{ \"order\": %u, \"free_blocks\": %llu }",
                            oi ? ", " : "", t->orders[oi].order,
                            (unsigned long long)t->orders[oi].free_blocks);

                    strbuf_append(out, "]\n");
                    strbuf_appendf(out, "          }%s\n",
                                   (ti + 1 == z->type_count) ? "" : ",");
                }
                strbuf_append(out, "        ]\n");
                strbuf_appendf(out, "      }%s\n",
                               (zi + 1 == pt->zone_count) ? "" : ",");
            }
        }
        strbuf_append(out, "    ],\n");

        strbuf_append(out, "    \"limitations\": [\n");
        strbuf_append(out,
                      "      \"迁移类型是分配策略分类，不是物理属性\",\n");
        strbuf_append(out,
                      "      \"Movable 的空闲块不能被 Unmovable 请求直接使用\",\n");
        strbuf_append(out,
                      "      \"瞬时分布不能断定某次分配已失败（§12.5）\"\n");
        strbuf_append(out, "    ]\n");
        strbuf_append(out, "  },\n");
    } else if (report->pti_error && report->pti_error[0]) {
        /*
         * 读不到 pagetypeinfo 时必须在 JSON 里也标明原因。
         *
         * 只省略 migrate_types 键是不够的：JSON 消费者无法区分
         * "这台机器没有该数据源"与"工具读取/解析失败"。
         * 文本输出已明确写出原因，两种格式必须一致。
         */
        strbuf_append(out, "  \"migrate_types\": {\n");
        strbuf_append(out, "    \"available\": false,\n");
        strbuf_append(out, "    \"error\": \"");
        strbuf_append_json_escaped(out, report->pti_error);
        strbuf_append(out, "\"\n");
        strbuf_append(out, "  },\n");
    }

    strbuf_append(out, "  \"limitations\": [\n");
    strbuf_append(out,
                  "    \"本快照是 /proc/buddyinfo 的瞬时值，不构成碎片化结论\",\n");
    strbuf_append(out,
                  "    \"判断碎片化需要多次采样与趋势分析（kmscope start）\",\n");
    strbuf_append(out,
                  "    \"等效页数按 Order k = 2^k 个基础页估算，不代表分配一定成功\"\n");
    strbuf_append(out, "  ]\n");
    strbuf_append(out, "}\n");

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}
