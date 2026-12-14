/*
 * capability_report.c - 能力矩阵渲染（文本 / JSON）
 *
 * 输出纪律（设计文档 §7.5、§18.4、§16.4）：
 *   - 每项能力必须同时给出状态、数据源、原因、限制；
 *   - 未验证能力不得显示为可用；
 *   - JSON 含 schema 版本，便于后续会话文件兼容处理。
 */
#include "capability.h"

#include <stdio.h>
#include <string.h>

#include "json.h"
#include "strbuf.h"

static void render_header_text(const struct capability_report *r,
                               struct strbuf *out)
{
    const struct target_info *t = &r->target;

    strbuf_appendf(out, "KERNEL-MEMORY-SCOPE 能力探测报告\n");
    strbuf_appendf(out, "==================================================\n");
    strbuf_appendf(out, "工具版本      : %s (schema %d)\n", KMSCOPE_VERSION,
                   KMSCOPE_SCHEMA_VERSION);
    strbuf_appendf(out, "探测时间(UTC) : %s\n", t->probe_time);
    strbuf_appendf(out, "主机名        : %s\n", t->hostname);
    strbuf_appendf(out, "内核 release  : %s\n", t->kernel_release);
    strbuf_appendf(out, "架构          : %s\n", t->arch);
    strbuf_appendf(out, "CPU 数量      : %llu\n", (unsigned long long)t->cpu_count);
    strbuf_appendf(out, "基础页大小    : %llu 字节（来源: %s）\n",
                   (unsigned long long)t->page_size, t->page_size_source);
    strbuf_appendf(out, "运行身份      : uid=%d euid=%d%s\n", t->uid, t->euid,
                   t->is_root ? "（root）" : "（非 root）");
    strbuf_appendf(out, "\n");
}

static void render_capability_table(const struct capability_report *r,
                                    struct strbuf *out)
{
    size_t i;

    strbuf_appendf(out, "能力矩阵\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");
    /* 中文表头需按显示宽度对齐，不能用 printf 的 %-Ns */
    strbuf_append_cell(out, "能力", 36);
    strbuf_append_cell(out, "状态", 13);
    strbuf_appendf(out, "%s\n", "原因");

    for (i = 0; i < r->item_count; i++) {
        const struct capability_item *it = &r->items[i];

        /* 36 列可容纳最长名称（Tracepoint: kmem/kmem_cache_alloc） */
        strbuf_append_cell(out, it->name, 36);
        strbuf_append_cell(out, km_status_name(it->status), 13);
        strbuf_appendf(out, "%s\n", it->reason);
    }

    strbuf_appendf(out, "\n限制说明\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");

    for (i = 0; i < r->item_count; i++) {
        const struct capability_item *it = &r->items[i];

        if (it->limitation[0] == '\0')
            continue;
        strbuf_appendf(out, "- %s: %s\n", it->name, it->limitation);
    }
    strbuf_appendf(out, "\n");
}

static const char *candidate_kind_text(enum km_event_kind kind)
{
    return km_event_kind_name(kind);
}

static void render_tracepoints_text(const struct capability_report *r,
                                    struct strbuf *out)
{
    size_t i;

    if (r->candidate_count == 0) {
        strbuf_appendf(out, "候选 Tracepoint 验证\n");
        strbuf_appendf(out, "  未执行（tracefs 不可用）\n\n");
        return;
    }

    strbuf_appendf(out, "候选 Tracepoint 验证（事件名以目标内核实际为准）\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");
    strbuf_append_cell(out, "事件", 26);
    strbuf_append_cell(out, "语义", 13);
    strbuf_append_cell(out, "状态", 13);
    strbuf_appendf(out, "%s\n", "字段校验结论");

    for (i = 0; i < r->candidate_count; i++) {
        const struct tracepoint_candidate *c = &r->candidates[i];

        strbuf_append_cell(out, c->event, 26);
        strbuf_append_cell(out, candidate_kind_text(c->kind), 13);
        strbuf_append_cell(out, km_status_name(c->status), 13);
        strbuf_appendf(out, "%s\n", c->reason);
    }
    strbuf_appendf(out, "\n");

    /* 选定事件源及其字段布局，便于人工核对 offset/size */
    if (r->selected_alloc_index >= 0) {
        const struct tracepoint_candidate *c =
            &r->candidates[r->selected_alloc_index];
        size_t k;

        strbuf_appendf(out, "alloc 事件源已选定: %s（ID=%u）\n", c->event,
                       c->format.id);
        for (k = 0; k < c->format.field_count; k++) {
            const struct tracepoint_field *f = &c->format.fields[k];

            strbuf_appendf(out, "  %-24s offset=%-4u size=%-3u signed=%d  %s\n",
                           f->name, f->offset, f->size, f->is_signed, f->type);
        }
        strbuf_appendf(out, "\n");
    }

    if (r->selected_free_index >= 0) {
        const struct tracepoint_candidate *c =
            &r->candidates[r->selected_free_index];

        strbuf_appendf(out, "free 事件源已选定: %s（ID=%u）\n", c->event,
                       c->format.id);
        strbuf_appendf(out, "  format 字段数=%zu\n\n", c->format.field_count);
    }
}

static void render_buddy_text(const struct capability_report *r,
                              struct strbuf *out)
{
    size_t i;

    strbuf_appendf(out, "Buddy 数据源采样\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");

    if (!r->buddy_parse_ok) {
        strbuf_appendf(out, "  未取得有效快照: %s\n\n",
                       r->buddy_error[0] ? r->buddy_error : "原因未知");
        return;
    }

    strbuf_append_cell(out, "Node", 8);
    strbuf_append_cell(out, "Zone", 12);
    strbuf_append_cell(out, "Order 数", 10);
    strbuf_append_cell(out, "Order>=4 块数", 15);
    strbuf_appendf(out, "%s\n", "估算空闲字节");

    for (i = 0; i < r->buddy_sample.zone_count; i++) {
        const struct buddy_zone_snapshot *z = &r->buddy_sample.zones[i];
        char num[32];

        strbuf_append_cell(out, z->node_name, 8);
        strbuf_append_cell(out, z->zone_name, 12);
        snprintf(num, sizeof(num), "%zu", z->order_count);
        strbuf_append_cell(out, num, 10);
        snprintf(num, sizeof(num), "%llu",
                 (unsigned long long)buddy_snapshot_blocks_from_order(z, 4));
        strbuf_append_cell(out, num, 15);
        strbuf_appendf(out, "%llu\n",
                       (unsigned long long)buddy_snapshot_free_bytes(
                           z, r->target.page_size));
    }

    strbuf_appendf(out,
                   "\n  口径说明: Order k 表示 2^k 个基础页；估算值 = Σ N_k × 2^k × P，"
                   "仅为 Buddy 空闲块估算，不可与 /proc/meminfo 指标混用。\n\n");
}

static const char *cma_state_name(enum cma_data_state state)
{
    switch (state) {
    case CMA_DATA_USABLE:
        return "usable";
    case CMA_DATA_PARTIAL:
        return "partial";
    case CMA_DATA_INCONSISTENT:
        return "inconsistent";
    case CMA_DATA_ZERO_TOTAL:
        return "zero_total";
    case CMA_DATA_ABSENT:
    default:
        return "absent";
    }
}

static void render_cma_text(const struct capability_report *r,
                            struct strbuf *out)
{
    enum cma_data_state state = meminfo_cma_state(&r->meminfo);

    strbuf_appendf(out, "CMA 数据源\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");

    switch (state) {
    case CMA_DATA_ABSENT:
        strbuf_appendf(out,
                       "  未发现 CmaTotal/CmaFree；CMA 相关结论不得输出，"
                       "不得以 DMA 指标替代。\n\n");
        break;
    case CMA_DATA_ZERO_TOTAL:
        strbuf_appendf(out,
                       "  CmaTotal=0 kB：目标系统未预留 CMA 区域。\n"
                       "  即使存在 CmaFree 字段，也不得用于趋势或诊断结论。\n\n");
        break;
    case CMA_DATA_INCONSISTENT:
        strbuf_appendf(out,
                       "  数据自相矛盾：CmaFree=%llu kB > CmaTotal=%llu kB。\n"
                       "  该组数据不可信，已标记 FAILED，禁止用于任何 CMA 结论。\n\n",
                       (unsigned long long)r->meminfo.cma_free_kb,
                       (unsigned long long)r->meminfo.cma_total_kb);
        break;
    case CMA_DATA_PARTIAL:
        strbuf_appendf(out, "  CmaTotal=%llu kB（缺少 CmaFree）\n",
                       (unsigned long long)r->meminfo.cma_total_kb);
        strbuf_appendf(out,
                       "  仅有总量，无法计算使用量趋势；不输出 CMA 结论。\n\n");
        break;
    case CMA_DATA_USABLE:
        strbuf_appendf(out, "  CmaTotal=%llu kB，CmaFree=%llu kB\n",
                       (unsigned long long)r->meminfo.cma_total_kb,
                       (unsigned long long)r->meminfo.cma_free_kb);
        strbuf_appendf(out,
                       "  仅统计口径可用；缺分配事件与调用方信息，"
                       "CMA 专项分析（P2）未实现，当前不输出 CMA 诊断结论。\n\n");
        break;
    }
}

static void render_verdict_text(const struct capability_report *r,
                                struct strbuf *out)
{
    strbuf_appendf(out, "阶段 0 结论\n");
    strbuf_appendf(out,
                   "--------------------------------------------------"
                   "----------------------------------------\n");

    if (r->route_a_precondition) {
        strbuf_appendf(out, "  路线 A（Heap + Buddy 联合观测）前置条件: 具备\n");
        strbuf_appendf(out, "  依据: %s\n", r->route_a_reason);
        strbuf_appendf(out,
                       "  注意: 这仅表示具备进入采集实现的条件，"
                       "Gate A 仍需真实负载验证事件触发与字段语义。\n");
    } else {
        strbuf_appendf(out, "  路线 A（Heap + Buddy 联合观测）前置条件: 不具备\n");
        strbuf_appendf(out, "  原因: %s\n", r->route_a_reason);

        if (r->buddy_parse_ok) {
            strbuf_appendf(out,
                           "  可交付降级路线 B（Buddy-only）: "
                           "Buddy 解析可用\n");
            strbuf_appendf(out,
                           "  路线 B 必须在 README/CLI/报告中声明: "
                           "不具备 Heap 对象级生命周期观测能力。\n");
        } else {
            strbuf_appendf(out,
                           "  路线 B 亦不成立: Buddy 数据源不可用；"
                           "需先解决目标内核观测能力问题。\n");
        }
    }
    strbuf_appendf(out, "\n");
}

int capability_report_render_text(const struct capability_report *report,
                                  struct strbuf *out)
{
    if (!report || !out)
        return KM_ERR_INVALID_ARG;

    strbuf_reset(out);

    render_header_text(report, out);
    render_capability_table(report, out);
    render_tracepoints_text(report, out);
    render_buddy_text(report, out);
    render_cma_text(report, out);
    render_verdict_text(report, out);

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}

static void json_kv_str(struct strbuf *out, const char *key, const char *value,
                        int last)
{
    strbuf_appendf(out, "    \"%s\": \"", key);
    strbuf_append_json_escaped(out, value ? value : "");
    strbuf_appendf(out, "\"%s\n", last ? "" : ",");
}

int capability_report_render_json(const struct capability_report *report,
                                  struct strbuf *out)
{
    size_t i;

    if (!report || !out)
        return KM_ERR_INVALID_ARG;

    strbuf_reset(out);

    strbuf_appendf(out, "{\n");
    strbuf_appendf(out, "  \"schema_version\": %d,\n", KMSCOPE_SCHEMA_VERSION);
    strbuf_appendf(out, "  \"tool\": \"kmscope\",\n");
    strbuf_appendf(out, "  \"tool_version\": \"%s\",\n", KMSCOPE_VERSION);

    /* target */
    strbuf_appendf(out, "  \"target\": {\n");
    json_kv_str(out, "probe_time", report->target.probe_time, 0);
    json_kv_str(out, "hostname", report->target.hostname, 0);
    json_kv_str(out, "kernel_release", report->target.kernel_release, 0);
    json_kv_str(out, "arch", report->target.arch, 0);
    strbuf_appendf(out, "    \"cpu_count\": %llu,\n",
                   (unsigned long long)report->target.cpu_count);
    strbuf_appendf(out, "    \"page_size\": %llu,\n",
                   (unsigned long long)report->target.page_size);
    json_kv_str(out, "page_size_source", report->target.page_size_source, 0);
    strbuf_appendf(out, "    \"uid\": %d,\n", report->target.uid);
    strbuf_appendf(out, "    \"euid\": %d,\n", report->target.euid);
    strbuf_appendf(out, "    \"is_root\": %s\n",
                   report->target.is_root ? "true" : "false");
    strbuf_appendf(out, "  },\n");

    /* capabilities */
    strbuf_appendf(out, "  \"capabilities\": [\n");
    for (i = 0; i < report->item_count; i++) {
        const struct capability_item *it = &report->items[i];

        strbuf_appendf(out, "    {\n");
        json_kv_str(out, "name", it->name, 0);
        json_kv_str(out, "status", km_status_name(it->status), 0);
        json_kv_str(out, "source", it->source, 0);
        json_kv_str(out, "reason", it->reason, 0);
        json_kv_str(out, "limitation", it->limitation, 1);
        strbuf_appendf(out, "    }%s\n", (i + 1 < report->item_count) ? "," : "");
    }
    strbuf_appendf(out, "  ],\n");

    /* tracepoint candidates */
    strbuf_appendf(out, "  \"tracepoint_candidates\": [\n");
    for (i = 0; i < report->candidate_count; i++) {
        const struct tracepoint_candidate *c = &report->candidates[i];

        strbuf_appendf(out, "    {\n");
        json_kv_str(out, "event", c->event, 0);
        json_kv_str(out, "kind", km_event_kind_name(c->kind), 0);
        json_kv_str(out, "status", km_status_name(c->status), 0);
        strbuf_appendf(out, "      \"exists\": %s,\n",
                       c->exists ? "true" : "false");
        strbuf_appendf(out, "      \"format_readable\": %s,\n",
                       c->format_readable ? "true" : "false");
        strbuf_appendf(out, "      \"format_id\": %u,\n",
                       (unsigned)(c->has_format ? c->format.id : 0u));
        strbuf_appendf(out, "      \"field_count\": %zu,\n",
                       c->has_format ? c->format.field_count : (size_t)0);
        json_kv_str(out, "reason", c->reason, 1);
        strbuf_appendf(out, "    }%s\n",
                       (i + 1 < report->candidate_count) ? "," : "");
    }
    strbuf_appendf(out, "  ],\n");

    /* selected sources */
    strbuf_appendf(out, "  \"selected_sources\": {\n");
    json_kv_str(out, "alloc_event",
                report->selected_alloc_index >= 0
                    ? report->candidates[report->selected_alloc_index].event
                    : "",
                0);
    json_kv_str(out, "free_event",
                report->selected_free_index >= 0
                    ? report->candidates[report->selected_free_index].event
                    : "",
                1);
    strbuf_appendf(out, "  },\n");

    /* buddy sample */
    strbuf_appendf(out, "  \"buddy\": {\n");
    strbuf_appendf(out, "    \"buddyinfo_readable\": %s,\n",
                   report->buddy_info_readable ? "true" : "false");
    strbuf_appendf(out, "    \"parse_ok\": %s,\n",
                   report->buddy_parse_ok ? "true" : "false");
    json_kv_str(out, "error", report->buddy_error, 0);
    strbuf_appendf(out, "    \"zones\": [\n");
    for (i = 0; i < report->buddy_sample.zone_count; i++) {
        const struct buddy_zone_snapshot *z = &report->buddy_sample.zones[i];
        size_t k;

        strbuf_appendf(out, "      {\n");
        json_kv_str(out, "node", z->node_name, 0);
        json_kv_str(out, "zone", z->zone_name, 0);
        strbuf_appendf(out, "        \"free_bytes_estimate\": %llu,\n",
                       (unsigned long long)buddy_snapshot_free_bytes(
                           z, report->target.page_size));
        strbuf_appendf(out, "        \"orders\": [");
        for (k = 0; k < z->order_count; k++) {
            strbuf_appendf(out, "%s{\"order\": %u, \"free_blocks\": %llu}",
                           k ? ", " : "", z->orders[k].order,
                           (unsigned long long)z->orders[k].free_blocks);
        }
        strbuf_appendf(out, "]\n      }%s\n",
                       (i + 1 < report->buddy_sample.zone_count) ? "," : "");
    }
    strbuf_appendf(out, "    ]\n");
    strbuf_appendf(out, "  },\n");

    /* cma */
    {
        enum cma_data_state state = meminfo_cma_state(&report->meminfo);

        strbuf_appendf(out, "  \"cma\": {\n");
        strbuf_appendf(out, "    \"has_cma_total\": %s,\n",
                       report->meminfo.has_cma_total ? "true" : "false");
        strbuf_appendf(out, "    \"cma_total_kb\": %llu,\n",
                       (unsigned long long)report->meminfo.cma_total_kb);
        strbuf_appendf(out, "    \"has_cma_free\": %s,\n",
                       report->meminfo.has_cma_free ? "true" : "false");
        strbuf_appendf(out, "    \"cma_free_kb\": %llu,\n",
                       (unsigned long long)report->meminfo.cma_free_kb);
        json_kv_str(out, "data_state", cma_state_name(state), 0);
        strbuf_appendf(out, "    \"usable_for_analysis\": %s\n",
                       state == CMA_DATA_USABLE ? "true" : "false");
        strbuf_appendf(out, "  },\n");
    }

    /* verdict */
    strbuf_appendf(out, "  \"verdict\": {\n");
    strbuf_appendf(out, "    \"route_a_precondition\": %s,\n",
                   report->route_a_precondition ? "true" : "false");
    json_kv_str(out, "route_a_reason", report->route_a_reason, 0);
    strbuf_appendf(out, "    \"route_b_available\": %s\n",
                   report->buddy_parse_ok ? "true" : "false");
    strbuf_appendf(out, "  }\n");

    strbuf_appendf(out, "}\n");

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}

int capability_render_matrix_from_json(const char *json, struct strbuf *out)
{
    struct json_doc doc;
    const struct json_node *root;
    const struct json_node *target;
    const struct json_node *caps;
    size_t n;
    size_t i;

    if (!json || !out)
        return KM_ERR_INVALID_ARG;

    strbuf_reset(out);

    if (json_parse(&doc, json, strlen(json)) != 0) {
        /*
         * 解析失败时 json_parse 可能已分配 arena 块，必须释放。
         * 它内部会 memset(doc)，因此对失败状态调用 destroy 是安全的。
         */
        json_destroy(&doc);
        return KM_ERR_PARSE;
    }

    root = json_root(&doc);

    /*
     * 兼容两种形状：
     *   - capability.json（caps 命令原样输出）：target/capabilities 在根；
     *   - 若将来被包进 {"capability": {...}}，也能正确下钻。
     */
    {
        const struct json_node *wrapped = json_member(root, "capability");

        if (wrapped)
            root = wrapped;
    }

    target = json_get(root, "target");

    strbuf_appendf(out, "  探测时间(UTC)       : %s\n",
                   json_string(json_get(target, "probe_time"),
                               "（未记录）"));
    strbuf_appendf(out, "  内核 / 架构         : %s / %s\n",
                   json_string(json_get(target, "kernel_release"), "?"),
                   json_string(json_get(target, "arch"), "?"));

    caps = json_get(root, "capabilities");
    n = json_array_size(caps);

    for (i = 0; i < n; i++) {
        const struct json_node *c = json_array_at(caps, i);
        const char *name = json_string(json_member(c, "name"), "?");
        const char *status = json_string(json_member(c, "status"), "?");
        const char *reason = json_string(json_member(c, "reason"), "");
        const char *lim = json_string(json_member(c, "limitation"), "");

        /*
         * status 是 ASCII（AVAILABLE 等），用固定宽度对齐；
         * name/reason 可能含中文，不按字节宽度填充，避免错位。
         *
         * "-" 是采集侧表示"无内容"的占位，直接打印会读成
         * "原因就是减号"，属于噪声；这里过滤掉。
         */
        strbuf_appendf(out, "\n  [%-11s] %s\n", status, name);
        if (reason[0] && strcmp(reason, "-") != 0)
            strbuf_appendf(out, "              %s\n", reason);
        if (lim[0] && strcmp(lim, "-") != 0)
            strbuf_appendf(out, "              限制: %s\n", lim);
    }

    if (n == 0)
        strbuf_append(out, "\n  （没有能力条目）\n");

    json_destroy(&doc);
    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}
