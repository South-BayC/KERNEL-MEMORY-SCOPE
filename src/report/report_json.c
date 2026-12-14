/*
 * report_json.c - JSON 报告渲染实现
 *
 * 设计依据：设计文档 V1.1 §17.1、§18.3、§18.4、§16.4
 *
 * 实现纪律
 * ========
 * 1. 所有字符串必须经 JSON 转义（走 strbuf_append_json_escaped）
 * 2. 不使用浮点格式化产生 NaN/Inf——JSON 标准不允许，必须先判有效
 * 3. 数组最后一项不带逗号，靠显式索引判断
 * 4. 时间戳一律带单位后缀（_ns / _sec），避免歧义
 */
#include "report_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "page_fail.h"

/* 追加 JSON 键值对（字符串值），自动转义 */
static void kv_str(struct strbuf *out, int indent, const char *key,
                   const char *value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    strbuf_appendf(out, "\"%s\": \"", key);
    strbuf_append_json_escaped(out, value ? value : "");
    strbuf_appendf(out, "\"%s\n", last ? "" : ",");
}

/* 追加 JSON 键值对（无符号整数） */
static void kv_u64(struct strbuf *out, int indent, const char *key,
                   uint64_t value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    strbuf_appendf(out, "\"%s\": %llu%s\n", key,
                   (unsigned long long)value, last ? "" : ",");
}

/* 追加 JSON 键值对（有符号整数） */
static void kv_i64(struct strbuf *out, int indent, const char *key,
                   int64_t value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    strbuf_appendf(out, "\"%s\": %lld%s\n", key, (long long)value,
                   last ? "" : ",");
}

/*
 * 追加有符号整数值，无定义时输出 null。
 *
 * 为什么要单独一个函数：
 *   window_growth 的 0 是"确实没有增长"，null 是"无法计算"。
 *   两者混用会让消费者把"数据不足"读成"测到零增长"。
 */
static void kv_i64_or_null(struct strbuf *out, int indent, const char *key,
                           int64_t value, int has_value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    if (has_value)
        strbuf_appendf(out, "\"%s\": %lld%s\n", key, (long long)value,
                       last ? "" : ",");
    else
        strbuf_appendf(out, "\"%s\": null%s\n", key, last ? "" : ",");
}

/* 追加 JSON 键值对（布尔） */
static void kv_bool(struct strbuf *out, int indent, const char *key,
                    int value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    strbuf_appendf(out, "\"%s\": %s%s\n", key, value ? "true" : "false",
                   last ? "" : ",");
}

/*
 * 追加浮点值，无定义时输出 null。
 *
 * has_value 为 0 时必须输出 null 而不是 0.0：
 *   0.0 会被消费者误读为"测得零变化/零丢失"，
 *   而 null 明确表达"该量在本次会话中没有定义"。
 *
 * 另外必须处理 NaN/Inf：JSON 标准不允许这两种字面量，
 * 输出会使整个文档无法被解析器接受。
 */
static void kv_double_or_null(struct strbuf *out, int indent, const char *key,
                              double value, int has_value, int last)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");

    /* 自检 NaN：value != value 是捕获 NaN 的标准写法 */
    if (!has_value || value != value || value > 1e308 || value < -1e308)
        strbuf_appendf(out, "\"%s\": null%s\n", key, last ? "" : ",");
    else
        strbuf_appendf(out, "\"%s\": %.6f%s\n", key, value, last ? "" : ",");
}

/* 追加浮点值（必须有定义） */
static void kv_double(struct strbuf *out, int indent, const char *key,
                      double value, int last)
{
    kv_double_or_null(out, indent, key, value, 1, last);
}

/* ------------------------------------------------------------------ */

static void render_target(struct strbuf *out, const struct report_context *c)
{
    strbuf_append(out, "  \"target\": {\n");
    kv_str(out, 2, "kernel_release", c->kernel_release, 0);
    kv_str(out, 2, "arch", c->arch, 0);
    kv_str(out, 2, "hostname", c->hostname, 0);
    kv_u64(out, 2, "cpu_count", c->cpu_count, 0);
    kv_u64(out, 2, "page_size", c->page_size, 1);
    strbuf_append(out, "  },\n");
}

static void render_config(struct strbuf *out, const struct report_context *c)
{
    size_t i;

    /*
     * 记录【实际生效】的配置，而非用户意图。
     * 例如用户加了 --cache-free 但加载失败时，
     * cache_free_enabled 应为 false——否则报告会误导。
     */
    strbuf_append(out, "  \"config\": {\n");
    kv_bool(out, 2, "heap_enabled", c->heap_enabled, 0);
    kv_bool(out, 2, "buddy_enabled", c->buddy_enabled, 0);
    kv_bool(out, 2, "stacks_enabled", c->stacks_enabled, 0);
    kv_bool(out, 2, "cache_free_enabled", c->cache_free_enabled, 0);
    kv_bool(out, 2, "bulk_free_enabled", c->bulk_free_enabled, 0);
    kv_bool(out, 2, "page_fail_enabled", c->page_fail_enabled, 0);
    kv_bool(out, 2, "fingerprint_enabled", c->fingerprint_enabled, 0);
    kv_bool(out, 2, "cma_enabled", c->cma_enabled, 0);
    kv_bool(out, 2, "enable_cross_layer_rules", c->cross_layer_enabled, 0);
    kv_bool(out, 2, "loaded_from_file", c->loaded_from_file, 0);
    kv_str(out, 2, "format", c->output_format[0] ? c->output_format : "json", 0);
    kv_str(out, 2, "transport", c->transport ? c->transport : "ringbuf", 0);
    kv_u64(out, 2, "ring_buffer_bytes", c->ring_buffer_bytes, 0);
    kv_u64(out, 2, "queue_capacity", c->queue_capacity, 0);
    kv_u64(out, 2, "buddy_interval_ms", c->buddy_interval_ms, 0);
    kv_u64(out, 2, "analysis_window_ms", c->analysis_window_ms, 0);
    kv_u64(out, 2, "rule_heap_growth_min_windows",
           c->rule_heap_growth_min_windows, 0);
    kv_u64(out, 2, "rule_buddy_min_declines", c->rule_buddy_min_declines, 0);
    kv_u64(out, 2, "rule_min_observation_seconds",
           c->rule_min_observation_seconds, 0);
    kv_u64(out, 2, "rule_incomplete_loss_pct", c->rule_incomplete_loss_pct, 0);
    kv_u64(out, 2, "rule_double_emit_gap_us", c->rule_double_emit_gap_us, 0);

    strbuf_append(out, "    \"exclude_patterns\": [");
    {
        /*
         * 夹紧到数组实际容量：exclude_count 若被误设成大于 16，
         * 会越界读并输出垃圾字符串。
         */
        size_t n = c->exclude_count;
        size_t cap = sizeof(c->exclude_patterns) /
                     sizeof(c->exclude_patterns[0]);

        if (n > cap)
            n = cap;

        for (i = 0; i < n; i++) {
            strbuf_append(out, i ? ", \"" : "\"");
            strbuf_append_json_escaped(out, c->exclude_patterns[i]);
            strbuf_append(out, "\"");
        }
    }
    strbuf_append(out, "]\n");
    strbuf_append(out, "  },\n");
}

static void render_stats(struct strbuf *out, const struct report_context *c)
{
    const struct collector_stats *s = &c->stats;

    /*
     * 分层输出，不合并（§9.3）。
     * 每个计数都有明确层次，混在一起会掩盖问题来源。
     */
    strbuf_append(out, "  \"stats\": {\n");

    strbuf_append(out, "    \"kernel\": {\n");
    kv_u64(out, 3, "submit_fail", s->kernel_submit_fail, 0);
    kv_bool(out, 3, "submit_fail_readable",
            s->kernel_submit_fail_readable, 1);
    strbuf_append(out, "    },\n");

    strbuf_append(out, "    \"transport\": {\n");
    kv_u64(out, 3, "ringbuf_consumed", s->ringbuf_consumed, 0);
    kv_u64(out, 3, "event_size_mismatch", s->event_size_mismatch, 0);
    kv_u64(out, 3, "event_zero_timestamp", s->event_zero_timestamp, 0);
    kv_u64(out, 3, "malformed_event", s->malformed_event, 0);
    kv_u64(out, 3, "unknown_type", s->unknown_type, 0);
    kv_u64(out, 3, "null_addr_free", s->event_null_addr_free, 0);
    kv_u64(out, 3, "null_addr_alloc", s->event_null_addr_alloc, 0);
    kv_u64(out, 3, "free_from_kfree", s->free_from_kfree, 0);
    kv_u64(out, 3, "free_from_cache_free", s->free_from_cache_free, 0);
    kv_u64(out, 3, "free_from_bulk_free", s->free_from_bulk_free, 0);
    kv_u64(out, 3, "free_from_kfree_rcu", s->free_from_kfree_rcu, 1);
    strbuf_append(out, "    },\n");

    strbuf_append(out, "    \"userspace\": {\n");
    kv_u64(out, 3, "queue_drop", s->userspace_queue_drop, 0);
    kv_u64(out, 3, "enqueued", s->enqueued, 1);
    strbuf_append(out, "    }\n");

    strbuf_append(out, "  },\n");
}

static void render_ledger(struct strbuf *out, const struct report_context *c)
{
    const struct km_ledger_stats *l = &c->ledger;

    strbuf_append(out, "  \"ledger\": {\n");

    strbuf_append(out, "    \"counters\": {\n");
    kv_u64(out, 3, "alloc_events", l->alloc_events, 0);
    kv_u64(out, 3, "free_events", l->free_events, 0);
    kv_u64(out, 3, "active_objects", l->active_objects, 0);
    kv_u64(out, 3, "active_bytes", l->active_bytes, 0);
    kv_u64(out, 3, "total_allocated_bytes", l->total_allocated_bytes, 0);
    kv_u64(out, 3, "total_freed_bytes", l->total_freed_bytes, 0);
    kv_u64(out, 3, "peak_active_objects", l->peak_active_objects, 0);
    kv_u64(out, 3, "peak_active_bytes", l->peak_active_bytes, 1);
    strbuf_append(out, "    },\n");

    strbuf_append(out, "    \"anomalies\": {\n");
    kv_u64(out, 3, "duplicate_alloc", l->duplicate_alloc, 0);
    kv_u64(out, 3, "double_emit_dropped", l->double_emit_dropped, 0);
    kv_u64(out, 3, "unmatched_free", l->unmatched_free, 0);
    kv_u64(out, 3, "address_reuse", l->address_reuse, 0);
    kv_u64(out, 3, "invalid_events", l->invalid_events, 0);
    kv_u64(out, 3, "capacity_exceeded", l->capacity_exceeded, 0);
    kv_u64(out, 3, "zero_size_alloc", l->zero_size_alloc, 1);
    strbuf_append(out, "    },\n");

    strbuf_append(out, "    \"resources\": {\n");
    kv_u64(out, 3, "capacity", (uint64_t)l->capacity, 0);
    kv_u64(out, 3, "max_capacity", (uint64_t)l->max_capacity, 0);
    kv_u64(out, 3, "memory_bytes", (uint64_t)c->ledger_memory_bytes, 1);
    strbuf_append(out, "    },\n");

    /*
     * 自洽性自检结果。
     * 这是账本可信度的直接证据——不成立时所有账本指标都不可用。
     */
    strbuf_append(out, "    \"invariant\": {\n");
    kv_bool(out, 3, "ok", c->invariant_ok, 0);
    kv_u64(out, 3, "actual_bytes", c->invariant_actual_bytes, 0);
    kv_u64(out, 3, "expected_bytes", c->invariant_expected_bytes, 1);
    strbuf_append(out, "    }\n");

    strbuf_append(out, "  },\n");
}

static void render_windows(struct strbuf *out,
                           const struct report_context *c)
{
    size_t i;

    strbuf_append(out, "  \"windows\": {\n");
    kv_u64(out, 2, "count", (uint64_t)c->window_count, 0);
    kv_u64(out, 2, "seconds_per_window", c->window_seconds, 0);
    /*
     * 覆盖时长必须按真实时间段算，不能用 count × seconds_per_window：
     * 末窗口是"补记的不完整窗口"，按满窗口算会高估
     * （实测 8 × 5 = 40 秒 vs 账本跨度 39.1 秒）。
     *
     * 计算走 window_covered_seconds_from：与采集侧共用同一实现。
     * 这段公式曾在本文件与 cli_collect.c 各写一份、只改一处，
     * 导致同一份报告输出 9 秒与 39 秒两个值。
     */
    {
        uint64_t covered = 0;

        if (c->windows && c->window_series_count > 0) {
            /* window_seconds 是秒，转成纳秒以统一口径 */
            uint64_t dur_ns = c->window_seconds * 1000000000ULL;

            covered = window_covered_seconds_from(
                c->windows[0].end_ns,
                c->windows[c->window_series_count - 1].end_ns, dur_ns);
        }

        kv_u64(out, 2, "total_seconds", covered, 0);
    }
    /*
     * 被移出序列的早期窗口数。
     *
     * 窗口序列固定保留最近 KM_RULE_WINDOWS 个；会话更长时早期窗口
     * 会被丢弃。不输出这个数，count × seconds 会被误当成"覆盖了全程"。
     */
    kv_u64(out, 2, "skipped_earlier", c->windows_skipped, 0);

    /*
     * 时间轴上的观测空洞（§14.3）。
     *
     * 与 skipped_earlier 语义不同：后者是"记录过但没保留"，
     * 这里是"从未观测到"。报告必须分开，否则读者会把
     * "事件突发导致中间窗口没采到"误认为"窗口被容量挤掉"。
     */
    kv_u64(out, 2, "observation_gaps", c->window_gaps, 0);
    /*
     * 有空洞时，被跳过窗口内的事件计数会并入其后的窗口。
     * 这是有界近似：事件已处理完，无法回溯还原逐窗口分配。
     * 必须显式声明，否则读者会以为每个窗口的 alloc/free 精确。
     */
    kv_bool(out, 2, "gap_events_merged_into_next_window",
            c->window_gaps > 0 ? 1 : 0, 0);

    /*
     * 逐窗口数据的口径声明（§14.3）。
     *
     * `lost_cumulative` 只在最后一个窗口有值（其余为 0），因为采集侧
     * 无法在不引入数据竞争的前提下逐窗口读取采集器计数。
     * 不声明这一点，读者会把"前面窗口丢了 0 个"当成事实。
     */
    kv_bool(out, 2, "lost_cumulative_last_window_only", 1, 0);

    /*
     * 逐窗口数据（§14.3）。
     *
     * 少了这段，windows.json 只有"有几个窗口、每窗几秒"——
     * 无法回答"活动对象是从第几个窗口开始涨的"，
     * 而这是 RULE-HEAP-001 的唯一判据。
     */
    {
        size_t n = (c->windows && c->window_series_count > 0)
                       ? c->window_series_count
                       : 0;

        if (n == 0) {
            /* 空数组而非省略：区分"没有窗口"与"该版本不落盘" */
            strbuf_append(out, "    \"series\": []\n");
        } else {
            strbuf_append(out, "    \"series\": [\n");
            for (i = 0; i < n; i++) {
                const struct window_series *w = &c->windows[i];

                strbuf_append(out, "      {\n");
                kv_u64(out, 4, "end_ns", w->end_ns, 0);
                kv_u64(out, 4, "alloc", w->alloc_count, 0);
                kv_u64(out, 4, "free", w->free_count, 0);
                kv_u64(out, 4, "active_objects", w->active_objects, 0);
                kv_u64(out, 4, "active_bytes", w->active_bytes, 0);
                kv_u64(out, 4, "lost_cumulative", w->lost_cumulative, 0);
                kv_u64(out, 4, "fp_active_bytes_total",
                       w->fp_active_bytes_total, 0);
                kv_bool(out, 4, "buddy_available",
                        w->buddy_available, 0);
                kv_str(out, 4, "quality_state",
                       quality_state_name((enum quality_state)
                                              w->quality_state),
                       1);
                strbuf_appendf(out, "      }%s\n",
                               (i + 1 == n) ? "" : ",");
            }
            strbuf_append(out, "    ]\n");
        }
    }

    strbuf_append(out, "  },\n");
}

/*
 * 输出 Buddy 原始快照序列（§18.3）。
 *
 * 每帧按 Node/Zone 分开，blocks[k] = Order k 的空闲块数。
 * 只输出 0..max_order，避免把"不存在的 Order"写成 0——
 * 那会让消费者误以为该 Order 存在且为空。
 *
 * 为什么必须落盘原始序列：
 *   只保存风险汇总时，趋势算法一改，旧会话就无法复核。
 *   原始数据是"可追溯"的最低要求（§1.3 证据优先）。
 */
static void render_buddy_frames(struct strbuf *out,
                                const struct buddy_series *s)
{
    size_t i;
    int first = 1;

    if (!s || s->count == 0) {
        strbuf_append(out, "    \"frames\": []\n");
        return;
    }

    strbuf_append(out, "    \"frames\": [\n");

    for (i = 0; i < s->count; i++) {
        const struct buddy_frame *f = buddy_series_at(s, i);
        size_t z;

        if (!f)
            continue;

        if (!first)
            strbuf_append(out, ",\n");
        first = 0;

        strbuf_append(out, "      {\n");
        strbuf_appendf(out, "        \"timestamp_ns\": %llu,\n",
                       (unsigned long long)f->timestamp_ns);
        strbuf_appendf(out, "        \"page_size\": %llu,\n",
                       (unsigned long long)f->page_size);
        strbuf_appendf(out, "        \"complete\": %s,\n",
                       f->complete ? "true" : "false");
        strbuf_appendf(out, "        \"zones_dropped\": %llu,\n",
                       (unsigned long long)f->zones_dropped);
        strbuf_append(out, "        \"zones\": [");

        for (z = 0; z < f->zone_count && z < KM_BUDDY_MAX_ZONES; z++) {
            const struct buddy_zone_sample *zs = &f->zones[z];
            uint32_t k;
            uint32_t orders = zs->max_order + 1;

            /*
             * 兜底：max_order 未设置（为 0）但更高 Order 有非零块时，
             * 按实际最大非零 Order 输出，避免静默截断数据。
             */
            if (orders <= 1) {
                for (k = KM_BUDDY_MAX_ORDERS; k > 0; k--) {
                    if (zs->blocks[k - 1] != 0) {
                        orders = k;
                        break;
                    }
                }
            }
            if (orders > KM_BUDDY_MAX_ORDERS)
                orders = KM_BUDDY_MAX_ORDERS;

            strbuf_appendf(out, "%s\n          {\n", z ? "," : "");
            strbuf_append(out, "            \"node\": \"");
            strbuf_append_json_escaped(out, zs->node_name);
            strbuf_append(out, "\",\n");
            strbuf_append(out, "            \"zone\": \"");
            strbuf_append_json_escaped(out, zs->zone_name);
            strbuf_append(out, "\",\n");
            strbuf_appendf(out, "            \"max_order\": %u,\n",
                           zs->max_order);
            strbuf_appendf(out, "            \"complete\": %s,\n",
                           zs->complete ? "true" : "false");
            strbuf_append(out, "            \"blocks\": [");

            for (k = 0; k < orders; k++)
                strbuf_appendf(out, "%s%llu", k ? ", " : "",
                               (unsigned long long)zs->blocks[k]);

            strbuf_append(out, "]\n          }");
        }

        if (f->zone_count > 0)
            strbuf_append(out, "\n        ");
        strbuf_append(out, "]\n      }");
    }

    strbuf_append(out, "\n    ]\n");
}

static void append_indent(struct strbuf *out, int n)
{
    int i;

    for (i = 0; i < n; i++)
        strbuf_append(out, "  ");
}

/* 渲染一份"首帧/末帧"迁移类型汇总点 */
static void render_migrate_point(struct strbuf *out, int indent,
                                 const char *key,
                                 const struct pti_ge4_summary *s)
{
    size_t z;

    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": {\n", key);
    append_indent(out, indent + 1);
    strbuf_appendf(out, "\"timestamp_ns\": %llu,\n",
                   (unsigned long long)s->timestamp_ns);
    append_indent(out, indent + 1);
    strbuf_appendf(out, "\"complete\": %s,\n", s->complete ? "true" : "false");
    append_indent(out, indent + 1);
    strbuf_append(out, "\"zones\": [");

    for (z = 0; z < s->zone_count && z < KM_PTI_MAX_ZONES; z++) {
        const struct pti_ge4_zone *zs = &s->zones[z];
        size_t t;

        strbuf_append(out, z ? ",\n" : "\n");
        append_indent(out, indent + 2);
        strbuf_append(out, "{\n");
        append_indent(out, indent + 3);
        strbuf_append(out, "\"node\": \"");
        strbuf_append_json_escaped(out, zs->node_name);
        strbuf_append(out, "\",\n");
        append_indent(out, indent + 3);
        strbuf_append(out, "\"zone\": \"");
        strbuf_append_json_escaped(out, zs->zone_name);
        strbuf_append(out, "\",\n");
        append_indent(out, indent + 3);
        strbuf_append(out, "\"types\": [");

        for (t = 0; t < zs->type_count && t < KM_PTI_MAX_TYPES; t++) {
            const struct pti_ge4_type *zt = &zs->types[t];

            strbuf_append(out, t ? ",\n" : "\n");
            append_indent(out, indent + 4);
            strbuf_append(out, "{\"type\": \"");
            strbuf_append_json_escaped(out, zt->type_name);
            strbuf_appendf(
                out,
                "\", \"free_blocks\": %llu, \"free_pages\": %llu}",
                (unsigned long long)zt->free_blocks,
                (unsigned long long)zt->free_pages);
        }

        if (zs->type_count > 0) {
            strbuf_append(out, "\n");
            append_indent(out, indent + 3);
        }
        strbuf_append(out, "]\n");
        append_indent(out, indent + 2);
        strbuf_append(out, "}");
    }

    if (s->zone_count > 0) {
        strbuf_append(out, "\n");
        append_indent(out, indent + 1);
    }
    strbuf_append(out, "]\n");
    append_indent(out, indent);
    strbuf_append(out, "}");
}

/*
 * 迁移类型 Order>=N 的首末汇总。
 *
 * 始终输出该对象：不可用时给出 available=false 与原因，
 * 而不是省略字段——省略会让消费者无法区分"没采集"与"版本不支持"。
 */
static void render_buddy_migrate(struct strbuf *out,
                                 const struct report_context *c)
{
    int available = c->migrate_first && c->migrate_first->valid;
    const struct pti_ge4_summary *first = c->migrate_first;
    const struct pti_ge4_summary *last = c->migrate_last ? c->migrate_last
                                                         : c->migrate_first;

    append_indent(out, 2);
    strbuf_append(out, "\"migrate_types\": {\n");
    kv_bool(out, 3, "available", available, 0);
    kv_u64(out, 3, "min_order",
           available ? first->min_order : KM_PTI_TREND_MIN_ORDER, 0);
    kv_u64(out, 3, "sample_count", c->migrate_sample_count, 0);
    kv_u64(out, 3, "parse_failures", c->migrate_parse_failures, 0);
    kv_str(out, 3, "error",
           available ? "" : (c->migrate_error ? c->migrate_error : ""),
           !available);

    if (available) {
        render_migrate_point(out, 3, "first", first);
        strbuf_append(out, ",\n");
        render_migrate_point(out, 3, "last", last ? last : first);
        strbuf_append(out, "\n");
    }

    append_indent(out, 2);
    strbuf_append(out, "},\n");
}

static void render_buddy(struct strbuf *out, const struct report_context *c)
{
    const struct buddy_risk_report *r = &c->buddy_risk;

    strbuf_append(out, "  \"buddy\": {\n");
    /*
     * 是否真正启用。过去报告无条件写"已启用"，
     * 即使读取 /proc/buddyinfo 失败或配置关闭也这么写——
     * 属于误导。这里如实输出。
     */
    kv_bool(out, 2, "enabled", c->buddy_enabled, 0);
    kv_u64(out, 2, "sample_count", (uint64_t)c->buddy_sample_count, 0);
    kv_u64(out, 2, "parse_failures", (uint64_t)c->buddy_parse_failures, 0);

    strbuf_append(out, "    \"risk\": {\n");
    kv_str(out, 3, "level",
           r->level == BUDDY_RISK_SIGNAL
               ? "signal"
               : (r->level == BUDDY_RISK_INSUFFICIENT ? "insufficient"
                                                      : "none"),
           0);
    kv_str(out, 3, "node_name", r->node_name, 0);
    kv_str(out, 3, "zone_name", r->zone_name, 0);
    kv_u64(out, 3, "from_order", r->from_order, 0);
    kv_u64(out, 3, "start_blocks", r->start_blocks, 0);
    kv_u64(out, 3, "end_blocks", r->end_blocks, 0);
    kv_i64(out, 3, "delta", r->delta, 0);
    kv_bool(out, 3, "has_ratio", r->has_ratio, 0);
    kv_double_or_null(out, 3, "delta_ratio", r->delta_ratio, r->has_ratio, 0);
    kv_u64(out, 3, "split_capacity_start", r->start_split_capacity, 0);
    kv_u64(out, 3, "split_capacity_end", r->end_split_capacity, 0);
    kv_u64(out, 3, "total_pages_start", r->start_total_pages, 0);
    kv_u64(out, 3, "total_pages_end", r->end_total_pages, 0);
    kv_i64(out, 3, "total_pages_delta", r->total_pages_delta, 0);
    kv_bool(out, 3, "has_total_ratio", r->has_total_ratio, 0);
    /*
     * 明确用 _pct 后缀：这个字段已经是百分数（如 -4.5 表示 -4.5%），
     * 与上面用小数表示的 delta_ratio 口径不同。
     * 键名里带单位，消费者才不需要猜。
     */
    kv_double_or_null(out, 3, "total_ratio_pct", r->total_ratio_pct,
                      r->has_total_ratio, 0);
    /*
     * 总空闲页的趋势分类必须单独输出。
     * 它是"碎片化"与"内存被消耗"的唯一区分依据（§12.5）：
     * 只有 BUDDY_TOTAL_STABLE 时高阶块减少才算碎片化信号。
     */
    kv_str(out, 3, "total_trend",
           r->total_trend == BUDDY_TOTAL_DECREASING
               ? "decreasing"
               : (r->total_trend == BUDDY_TOTAL_INCREASING ? "increasing"
                                                           : "stable"),
           0);
    kv_u64(out, 3, "low_order_blocks", r->low_order_blocks, 0);
    kv_u64(out, 3, "low_order_pages", r->low_order_pages, 0);
    kv_u64(out, 3, "frames_compared", (uint64_t)r->frames_compared, 0);
    kv_u64(out, 3, "steps", r->steps, 0);
    kv_u64(out, 3, "decline_steps", r->decline_steps, 0);
    kv_u64(out, 3, "consecutive_declines", r->consecutive_declines, 0);
    kv_str(out, 3, "rationale", r->rationale, 0);
    kv_str(out, 3, "limitation", r->limitation, 1);
    strbuf_append(out, "    },\n");

    render_buddy_migrate(out, c);

    render_buddy_frames(out, c->buddy_series);

    strbuf_append(out, "  },\n");
}

static void render_stacks(struct strbuf *out,
                          const struct report_context *c)
{
    size_t i;
    /*
     * 防御：count > 0 但指针为 NULL（调用方漏设）会让下面的循环崩溃。
     * 报告模块不能因为调用方的一个疏漏就段错误——
     * 采集已经完成，此时崩溃会让整场会话的数据白丢。
     */
    size_t count = (c->fingerprints && c->fingerprint_count > 0)
                       ? c->fingerprint_count
                       : 0;

    strbuf_append(out, "  \"stacks\": {\n");
    kv_bool(out, 2, "enabled", c->stacks_enabled, 0);
    kv_u64(out, 2, "alloc_with_stack", c->stack_alloc_count, 0);
    kv_u64(out, 2, "alloc_without_stack", c->stack_missing_count, 0);
    kv_u64(out, 2, "fingerprint_memory_bytes",
           (uint64_t)c->fingerprint_memory_bytes, 0);
    kv_u64(out, 2, "fingerprint_total", (uint64_t)c->fingerprint_total, 0);
    /*
     * 全部指纹的合计（含未展开的部分）。
     * 只有条数没有字节合计时，消费者无法判断摘要覆盖了 99% 还是 10%。
     */
    kv_u64(out, 2, "active_objects_total",
           c->fingerprint_active_objects_total, 0);
    kv_u64(out, 2, "active_bytes_total",
           c->fingerprint_active_bytes_total, 0);
    /*
     * 0 与“没有这个字段”含义不同：0 表示统计完整覆盖了全部路径，
     * 非 0 表示有分配事件因路径数上限未能入账。消费者据此判断
     * 指纹摘要是否可信，因此该字段必须始终输出。
     */
    kv_u64(out, 2, "overflow_alloc_events", c->fingerprint_overflow, 0);

    if (count == 0) {
        /* 空集合输出 []，避免 "[\n    ]" 这种读起来像有内容的写法 */
        strbuf_append(out, "    \"fingerprints\": []\n");
    } else {
        strbuf_append(out, "    \"fingerprints\": [\n");
        for (i = 0; i < count; i++) {
            const struct report_fingerprint_entry *f = &c->fingerprints[i];
            int last = (i + 1 == count);

            strbuf_append(out, "      {\n");
            kv_i64(out, 4, "stack_id", (int64_t)f->stack_id, 0);
            kv_u64(out, 4, "active_objects", f->active_object_count, 0);
            kv_u64(out, 4, "active_bytes", f->active_bytes, 0);
            kv_u64(out, 4, "alloc_count", f->alloc_count, 0);
            kv_u64(out, 4, "free_count", f->free_count, 0);
            kv_u64(out, 4, "max_object_size", f->max_object_size, 0);

            /* §11.4 的其余字段：缺了它们，指纹统计就不完整 */
            kv_u64(out, 4, "total_allocated_bytes", f->total_allocated_bytes,
                   0);
            kv_u64(out, 4, "total_freed_bytes", f->total_freed_bytes, 0);
            kv_u64(out, 4, "first_seen_ns", f->first_seen_ns, 0);
            kv_u64(out, 4, "last_seen_ns", f->last_seen_ns, 0);

            /*
             * window_growth 与 symbolization_rate 在无定义时输出 null。
             * 用 0 代替会被读成"测得没有增长 / 解析率为 0%"，两者都是错误结论。
             */
            kv_bool(out, 4, "has_window_growth", f->has_window_growth, 0);
            kv_i64_or_null(out, 4, "window_growth", f->window_growth,
                           f->has_window_growth, 0);
            kv_bool(out, 4, "has_symbolization_rate",
                    f->has_symbolization_rate, 0);
            kv_double_or_null(out, 4, "symbolization_rate",
                              f->symbolization_rate,
                              f->has_symbolization_rate, 0);

            kv_bool(out, 4, "excluded", f->excluded, 0);
            kv_str(out, 4, "stack", f->stack_text, 1);
            strbuf_appendf(out, "      }%s\n", last ? "" : ",");
        }
        strbuf_append(out, "    ]\n");
    }

    strbuf_append(out, "  },\n");
}

static void render_quality(struct strbuf *out,
                           const struct report_context *c)
{
    size_t i;
    /*
     * 理由数组固定 8 项。count 超出时截断，否则会读到结构体外的内存。
     * 截断会造成"少报一条降级理由"，因此这里不静默——
     * 达到上限时补一条明确的提示。
     */
    size_t n = c->quality.reason_count;
    size_t reason_cap = sizeof(c->quality.reasons) /
                        sizeof(c->quality.reasons[0]);
    int truncated = 0;

    if (n > reason_cap) {
        n = reason_cap;
        truncated = 1;
    }

    strbuf_append(out, "  \"quality\": {\n");
    kv_str(out, 2, "state", quality_state_name(c->quality.state), 0);
    kv_bool(out, 2, "has_loss_ratio", c->quality.has_loss_ratio, 0);
    kv_double_or_null(out, 2, "loss_ratio", c->quality.loss_ratio,
                      c->quality.has_loss_ratio, 0);
    /*
     * 时间对齐与运行连续性（§16.2）：未评估时输出 null，
     * 不输出 0 —— "没检查"与"检查后为 0"必须可区分。
     */
    kv_bool(out, 2, "alignment_measured", c->quality.alignment_measured, 0);
    kv_double_or_null(out, 2, "alignment_max_jitter_ms",
                      (double)c->quality.alignment_max_jitter_ns / 1000000.0,
                      c->quality.alignment_measured, 0);
    kv_double_or_null(out, 2, "alignment_interval_ms",
                      (double)c->quality.alignment_interval_ns / 1000000.0,
                      c->quality.alignment_measured, 0);
    kv_bool(out, 2, "continuity_measured", c->quality.continuity_measured, 0);
    kv_double_or_null(out, 2, "continuity_max_gap_ms",
                      (double)c->quality.continuity_max_gap_ns / 1000000.0,
                      c->quality.continuity_measured, 0);
    kv_i64_or_null(out, 2, "continuity_missed_ticks",
                   (int64_t)c->quality.continuity_missed_ticks,
                   c->quality.continuity_measured, 0);
    kv_bool(out, 2, "stack_acquisition_measured",
            c->quality.stack_acquisition_measured, 0);
    kv_double_or_null(out, 2, "stack_acquisition_rate",
                      c->quality.stack_acquisition_rate,
                      c->quality.stack_acquisition_measured, 0);

    strbuf_append(out, "    \"reasons\": [");
    for (i = 0; i < n; i++) {
        strbuf_append(out, i ? ", \"" : "\"");
        strbuf_append_json_escaped(out, c->quality.reasons[i]);
        strbuf_append(out, "\"");
    }
    if (truncated) {
        if (n > 0)
            strbuf_append(out, ", ");
        strbuf_append(out, "\"（理由过多已截断）\"");
    }
    strbuf_append(out, "]\n");
    strbuf_append(out, "  },\n");
}

static void render_rules(struct strbuf *out, const struct report_context *c)
{
    size_t i;
    /*
     * 栈上结构体的数组长度是编译期上限，运行期的 count 若超出就是
     * 越界读。这里统一夹紧到各数组真实容量，而不是相信调用方。
     */
    size_t count = c->rules.count;
    size_t max_findings = sizeof(c->rules.findings) /
                          sizeof(c->rules.findings[0]);

    if (count > max_findings)
        count = max_findings;

    strbuf_append(out, "  \"rules\": {\n");
    kv_u64(out, 2, "count", (uint64_t)c->rules.count, 0);
    kv_u64(out, 2, "suppressed", (uint64_t)c->rules.suppressed, 0);

    strbuf_append(out, "    \"findings\": [\n");
    for (i = 0; i < count; i++) {
        const struct rule_finding *f = &c->rules.findings[i];
        size_t j;
        int last = (i + 1 == count);
        size_t n_ev = f->evidence_count;
        size_t n_lim = f->limit_count;
        size_t n_sug = f->suggest_count;

        if (n_ev > KM_RULE_MAX_EVIDENCE)
            n_ev = KM_RULE_MAX_EVIDENCE;
        if (n_lim > KM_RULE_MAX_LIMITS)
            n_lim = KM_RULE_MAX_LIMITS;
        if (n_sug > KM_RULE_MAX_SUGGEST)
            n_sug = KM_RULE_MAX_SUGGEST;

        strbuf_append(out, "      {\n");
        kv_str(out, 4, "rule_id", f->rule_id, 0);
        kv_str(out, 4, "rule_name", f->rule_name, 0);
        kv_str(out, 4, "severity", rule_severity_name(f->severity), 0);
        kv_str(out, 4, "quality", quality_state_name(f->quality), 0);
        kv_str(out, 4, "summary", f->summary, 0);

        strbuf_append(out, "        \"evidence\": [");
        for (j = 0; j < n_ev; j++) {
            strbuf_append(out, j ? ", \"" : "\"");
            strbuf_append_json_escaped(out, f->evidence[j]);
            strbuf_append(out, "\"");
        }
        strbuf_append(out, "],\n");

        strbuf_append(out, "        \"limitations\": [");
        for (j = 0; j < n_lim; j++) {
            strbuf_append(out, j ? ", \"" : "\"");
            strbuf_append_json_escaped(out, f->limitations[j]);
            strbuf_append(out, "\"");
        }
        strbuf_append(out, "],\n");

        strbuf_append(out, "        \"suggested_checks\": [");
        for (j = 0; j < n_sug; j++) {
            strbuf_append(out, j ? ", \"" : "\"");
            strbuf_append_json_escaped(out, f->suggested_checks[j]);
            strbuf_append(out, "\"");
        }
        strbuf_append(out, "]\n");

        strbuf_appendf(out, "      }%s\n", last ? "" : ",");
    }
    strbuf_append(out, "    ]\n");

    strbuf_append(out, "  },\n");
}

static void render_perf(struct strbuf *out, const struct report_context *c)
{
    strbuf_append(out, "  \"performance\": {\n");

    if (c->cpu_valid) {
        strbuf_append(out, "    \"cpu_seconds\": {\n");
        kv_double(out, 3, "user", c->cpu.user_sec, 0);
        kv_double(out, 3, "sys", c->cpu.sys_sec, 0);
        kv_double(out, 3, "total", c->cpu.total_sec, 1);
        strbuf_append(out, "    },\n");
    } else {
        strbuf_append(out, "    \"cpu_seconds\": null,\n");
    }

    kv_double(out, 2, "wall_seconds", c->wall_seconds, 0);

    if (c->cpu_valid && c->wall_seconds > 0.0)
        kv_double(out, 2, "cpu_ratio",
                  c->cpu.total_sec / c->wall_seconds, 0);
    else
        /* 墙钟为 0 或 CPU 读不到时比值无定义，输出 null */
        kv_double_or_null(out, 2, "cpu_ratio", 0.0, 0, 0);

    if (c->mem_valid) {
        strbuf_append(out, "    \"memory_bytes\": {\n");
        kv_u64(out, 3, "rss", c->mem.rss_bytes, 0);
        kv_u64(out, 3, "peak_rss", c->mem.peak_bytes, 1);
        strbuf_append(out, "    },\n");
    } else {
        strbuf_append(out, "    \"memory_bytes\": null,\n");
    }

    strbuf_append(out, "    \"latency_ns\": {\n");
    kv_u64(out, 3, "samples", c->latency.samples, 0);
    kv_u64(out, 3, "avg", perf_latency_avg_ns(&c->latency), 0);
    kv_u64(out, 3, "min", c->latency.min_ns, 0);
    kv_u64(out, 3, "max", c->latency.max_ns, 0);

    strbuf_append(out, "      \"buckets\": {");
    {
        int b;
        int first = 1;

        for (b = 0; b < 6; b++) {
            if (c->latency.buckets[b] == 0)
                continue;
            strbuf_appendf(out, "%s\"%s\": %llu", first ? "" : ", ",
                           perf_latency_bucket_name(b),
                           (unsigned long long)c->latency.buckets[b]);
            first = 0;
        }
    }
    strbuf_append(out, "}\n");
    strbuf_append(out, "    }\n");

    strbuf_append(out, "  }\n");
}

const char *report_section_filename(enum report_section sec)
{
    switch (sec) {
    case REPORT_SECTION_CONFIG:
        return "config.json";
    case REPORT_SECTION_STATS:
        return "stats.json";
    case REPORT_SECTION_LEDGER:
        return "ledger.json";
    case REPORT_SECTION_WINDOWS:
        return "windows.json";
    case REPORT_SECTION_BUDDY:
        return "buddy.json";
    case REPORT_SECTION_STACKS:
        return "stacks.json";
    case REPORT_SECTION_QUALITY:
        return "quality.json";
    case REPORT_SECTION_RULES:
        return "rules.json";
    case REPORT_SECTION_PERF:
        return "perf.json";
    case REPORT_SECTION_PAGE_FAIL:
        /*
         * 文件名必须与渲染出的成员键名一致（page_fail），
         * 因为 report_render_section 会用"文件名去掉 .json"作为 section 名，
         * 而 cli_report 的 JSON 合并也用同一规则生成外层键。
         * 取名 page-fail 会造成 section="page-fail" 而 body 键为 "page_fail"，
         * 两套口径分裂后必有一处取不到数据。
         */
        return "page_fail.json";
    default:
        return "unknown.json";
    }
}

/*
 * 各节渲染函数输出的是 "  \"key\": {...},\n" 形式（以 "," 结尾）。
 * 独立落盘时必须去掉尾部逗号，否则单个文件不是合法 JSON。
 *
 * 这里统一处理：渲染到临时缓冲，然后裁掉末尾的逗号与换行。
 */
int report_render_section(const struct report_context *c,
                          enum report_section sec, struct strbuf *out)
{
    struct strbuf tmp;
    size_t len;
    const char *body;
    int rc = 0;

    if (!c || !out)
        return -1;

    strbuf_reset(out);

    strbuf_init(&tmp);
    switch (sec) {
    case REPORT_SECTION_CONFIG:
        render_config(&tmp, c);
        break;
    case REPORT_SECTION_STATS:
        render_stats(&tmp, c);
        break;
    case REPORT_SECTION_LEDGER:
        render_ledger(&tmp, c);
        break;
    case REPORT_SECTION_WINDOWS:
        render_windows(&tmp, c);
        break;
    case REPORT_SECTION_BUDDY:
        render_buddy(&tmp, c);
        break;
    case REPORT_SECTION_STACKS:
        render_stacks(&tmp, c);
        break;
    case REPORT_SECTION_QUALITY:
        render_quality(&tmp, c);
        break;
    case REPORT_SECTION_RULES:
        render_rules(&tmp, c);
        break;
    case REPORT_SECTION_PERF:
        render_perf(&tmp, c);
        break;
    case REPORT_SECTION_PAGE_FAIL:
        if (page_fail_render_json_body(&tmp, 2, &c->page_fail) != 0)
            rc = -1;
        break;
    default:
        rc = -1;
        break;
    }

    if (rc != 0) {
        strbuf_free(&tmp);
        return -1;
    }

    if (strbuf_failed(&tmp)) {
        strbuf_free(&tmp);
        return -1;
    }

    body = strbuf_cstr(&tmp);
    len = strbuf_len(&tmp);

    /*
     * 各节渲染函数输出的最后是 "...},\n" 或 "...}\n"。
     * 逐字符从尾部剥离空白与逗号，得到干净的 "...}"。
     */
    while (len > 0) {
        char last = body[len - 1];

        if (last == '\n' || last == '\r' || last == ' ' || last == '\t' ||
            last == ',')
            len--;
        else
            break;
    }

    /*
     * 包装成完整的 JSON 文档：
     *   {
     *     "schema_version": 1,
     *     "section": "<name>",
     *     "<原键名>": { ... }
     *   }
     *
     * 为什么保留原键名而不是直接放内容：
     *   会话文件与报告的结构保持同构，消费者可以用同一套代码解析。
     */
    strbuf_append(out, "{\n");
    strbuf_appendf(out, "  \"schema_version\": %d,\n",
                   KMSCOPE_SCHEMA_VERSION);
    strbuf_append(out, "  \"section\": \"");
    {
        const char *fname = report_section_filename(sec);
        char name[64];
        size_t i;

        km_strlcpy(name, fname, sizeof(name));
        /* 去掉 .json 后缀作为节名 */
        for (i = 0; name[i]; i++) {
            if (name[i] == '.') {
                name[i] = '\0';
                break;
            }
        }
        strbuf_append_json_escaped(out, name);
    }
    strbuf_append(out, "\",\n");

    /* 原内容：批量追加，不逐字符（逐字符会让 strbuf 反复检查容量） */
    {
        char *piece = malloc(len + 1);

        if (!piece) {
            strbuf_free(&tmp);
            return -1;
        }
        memcpy(piece, body, len);
        piece[len] = '\0';
        strbuf_append(out, piece);
        free(piece);
    }

    strbuf_append(out, "\n}\n");

    strbuf_free(&tmp);

    return strbuf_failed(out) ? -1 : 0;
}

int report_render_json(const struct report_context *c, struct strbuf *out)
{
    if (!c || !out)
        return -1;

    strbuf_reset(out);

    strbuf_append(out, "{\n");
    strbuf_appendf(out, "  \"schema_version\": %d,\n", KMSCOPE_SCHEMA_VERSION);
    strbuf_append(out, "  \"tool\": \"kmscope\",\n");
    strbuf_append(out, "  \"tool_version\": \"");
    strbuf_append(out, KMSCOPE_VERSION);
    strbuf_append(out, "\",\n");

    /*
     * 时间戳必须标明时钟来源（§17.1）。
     * 本工具所有相对时间用 CLOCK_MONOTONIC，
     * 因此这里只给出 UTC 的生成时刻，不作为时间基准。
     */
    {
        char ts[32];

        km_utc_now_iso8601(ts, sizeof(ts));
        kv_str(out, 1, "generated_at_utc", ts, 0);
    }
    kv_str(out, 1, "clock_source", "CLOCK_MONOTONIC (all durations)", 0);

    render_target(out, c);
    render_config(out, c);
    render_stats(out, c);
    render_ledger(out, c);
    render_windows(out, c);
    render_buddy(out, c);
    render_stacks(out, c);
    render_quality(out, c);
    render_rules(out, c);
    if (page_fail_render_json_body(out, 2, &c->page_fail) != 0)
        strbuf_append(out, "  \"page_fail\": {},\n");

    render_perf(out, c);

    strbuf_append(out, "}\n");

    return strbuf_failed(out) ? -1 : 0;
}

int report_write_json_file(const struct report_context *c, const char *path)
{
    struct strbuf sb;
    FILE *fp;
    int rc;

    if (!c || !path)
        return -1;

    strbuf_init(&sb);

    rc = report_render_json(c, &sb);
    if (rc != 0) {
        strbuf_free(&sb);
        return -2; /* 渲染失败（内存不足或内部错误） */
    }

    fp = fopen(path, "w");
    if (!fp) {
        strbuf_free(&sb);
        return -3; /* 打不开文件：权限或目录不存在 */
    }

    if (fputs(strbuf_cstr(&sb), fp) == EOF) {
        fclose(fp);
        strbuf_free(&sb);
        return -4; /* 写入失败 */
    }

    /*
     * fclose 必须检查：磁盘满（ENOSPC）这类错误往往在 flush 时才暴露，
     * 只检查 fputs 会得到一个"写成功"的假象，而文件实际是截断的。
     * 这与"JSON 必须能被解析"的要求直接冲突，不能忽略。
     */
    if (fclose(fp) != 0) {
        strbuf_free(&sb);
        return -5; /* 刷新/关闭失败（如磁盘满） */
    }

    strbuf_free(&sb);
    return 0;
}
