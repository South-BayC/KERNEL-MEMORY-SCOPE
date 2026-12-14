/*
 * test_phase8.c - 阶段 8 单元测试：JSON 报告
 *
 * 设计依据：设计文档 V1.1 §17.1（数据模型原则）、§18.3、§18.4、§16.4
 *
 * 为什么 JSON 也要测
 * ================
 * JSON 是给程序消费的格式。一个字段拼错、一个逗号多余，
 * 都会让整个文档无法解析——而文本报告看不出问题。
 *
 * 因此必须验证：
 *   1. 结构完整（所有必需字段存在）
 *   2. 转义正确（引号、反斜杠、控制字符）
 *   3. 无非法字面量（NaN/Inf 必须输出 null）
 *   4. 数组/对象逗号正确（不能被解析器拒绝）
 *
 * 本测试不引入 JSON 库，用文本断言验证关键结构；
 * 端到端验证由 `python3 -m json.tool` 完成。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "buddy_analyzer.h"
#include "common.h"
#include "json.h"
#include "page_fail.h"
#include "report_json.h"
#include "strbuf.h"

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

/* 构造一个字段齐全的上下文 */
static void fill_context(struct report_context *c)
{
    memset(c, 0, sizeof(*c));

    km_strlcpy(c->kernel_release, "7.0.0-43-generic",
               sizeof(c->kernel_release));
    km_strlcpy(c->arch, "x86_64", sizeof(c->arch));
    km_strlcpy(c->hostname, "testhost", sizeof(c->hostname));
    c->cpu_count = 6;
    c->page_size = 4096;

    c->heap_enabled = 1;
    c->buddy_enabled = 1;
    c->stacks_enabled = 1;
    c->cache_free_enabled = 0;
    c->ring_buffer_bytes = 16777216u;
    c->queue_capacity = 65536;
    c->buddy_interval_ms = 1000;
    /*
     * 规则阈值（§15.3）。测试必须显式填空，否则报告会输出 0，
     * 读者会误以为门槛被设成 0（任何增长都触发）。
     */
    c->rule_heap_growth_min_windows = 3;
    c->rule_buddy_min_declines = 2;
    c->rule_min_observation_seconds = 10;
    c->rule_incomplete_loss_pct = 5;
    c->exclude_count = 2;
    km_strlcpy(c->exclude_patterns[0], "vmwgfx",
               sizeof(c->exclude_patterns[0]));
    km_strlcpy(c->exclude_patterns[1], "ttm", sizeof(c->exclude_patterns[1]));

    c->stats.ringbuf_consumed = 82864;
    c->stats.kernel_submit_fail = 0;
    c->stats.kernel_submit_fail_readable = 1;
    c->stats.event_null_addr_free = 50739;
    c->stats.userspace_queue_drop = 0;
    c->stats.free_from_kfree = 16344;
    c->stats.enqueued = 32125;

    c->ledger.alloc_events = 15781;
    c->ledger.free_events = 16344;
    c->ledger.active_objects = 773;
    c->ledger.active_bytes = 106028;
    c->ledger.duplicate_alloc = 249;
    c->ledger.unmatched_free = 1585;
    c->ledger.capacity = 131072;
    c->ledger.max_capacity = 4194304;
    c->ledger_memory_bytes = 7471312;

    c->invariant_ok = 1;
    c->invariant_actual_bytes = 106028;
    c->invariant_expected_bytes = 106028;

    c->window_count = 2;
    c->window_seconds = 5;

    c->buddy_risk.level = BUDDY_RISK_NONE;
    km_strlcpy(c->buddy_risk.node_name, "0",
               sizeof(c->buddy_risk.node_name));
    km_strlcpy(c->buddy_risk.zone_name, "Normal",
               sizeof(c->buddy_risk.zone_name));
    c->buddy_risk.from_order = 4;
    c->buddy_risk.has_ratio = 1;
    c->buddy_risk.delta_ratio = -0.036;
    km_strlcpy(c->buddy_risk.rationale, "测试依据",
               sizeof(c->buddy_risk.rationale));
    km_strlcpy(c->buddy_risk.limitation, "测试限制",
               sizeof(c->buddy_risk.limitation));
    c->buddy_sample_count = 14;
    c->buddy_parse_failures = 0;

    c->stack_alloc_count = 14351;
    c->stack_missing_count = 598;
    c->fingerprint_memory_bytes = 20480;

    c->quality.state = QUALITY_DEGRADED;
    c->quality.has_loss_ratio = 1;
    c->quality.loss_ratio = 0.0;
    c->quality.reason_count = 1;
    km_strlcpy(c->quality.reasons[0], "重复分配 249 次",
               sizeof(c->quality.reasons[0]));

    c->rules.count = 1;
    c->rules.suppressed = 0;
    km_strlcpy(c->rules.findings[0].rule_id, "RULE-QUALITY-001",
               sizeof(c->rules.findings[0].rule_id));
    km_strlcpy(c->rules.findings[0].rule_name, "观测数据不完整",
               sizeof(c->rules.findings[0].rule_name));
    c->rules.findings[0].severity = RULE_SEVERITY_WARNING;
    c->rules.findings[0].quality = QUALITY_DEGRADED;
    km_strlcpy(c->rules.findings[0].summary, "数据质量为 DEGRADED",
               sizeof(c->rules.findings[0].summary));
    c->rules.findings[0].evidence_count = 1;
    km_strlcpy(c->rules.findings[0].evidence[0], "证据一",
               sizeof(c->rules.findings[0].evidence[0]));
    c->rules.findings[0].limit_count = 1;
    km_strlcpy(c->rules.findings[0].limitations[0], "限制一",
               sizeof(c->rules.findings[0].limitations[0]));
    c->rules.findings[0].suggest_count = 1;
    km_strlcpy(c->rules.findings[0].suggested_checks[0], "建议一",
               sizeof(c->rules.findings[0].suggested_checks[0]));

    c->cpu_valid = 1;
    c->cpu.user_sec = 0.058;
    c->cpu.sys_sec = 0.127;
    c->cpu.total_sec = 0.185;
    c->mem_valid = 1;
    c->mem.rss_bytes = 12960000;
    c->mem.peak_bytes = 29237248;
    c->wall_seconds = 14.351;
    c->latency.samples = 32125;
    c->latency.min_ns = 20;
    c->latency.max_ns = 151740;
    c->latency.total_ns = 32125 * 590;
    c->latency.buckets[0] = 30070;
    c->latency.buckets[1] = 1767;
}

/* ------------------------------------------------------------------ */

static void test_structure_complete(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：必需顶层结构齐全\n");

    fill_context(&c);
    strbuf_init(&sb);

    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");
    CHECK(!strbuf_failed(&sb), "strbuf 未失败");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"schema_version\"") != NULL, "含 schema_version");
        CHECK(strstr(j, "\"tool\"") != NULL, "含 tool");
        CHECK(strstr(j, "\"target\"") != NULL, "含 target");
        CHECK(strstr(j, "\"config\"") != NULL, "含 config");
        CHECK(strstr(j, "\"stats\"") != NULL, "含 stats");
        CHECK(strstr(j, "\"ledger\"") != NULL, "含 ledger");
        CHECK(strstr(j, "\"windows\"") != NULL, "含 windows");
        CHECK(strstr(j, "\"buddy\"") != NULL, "含 buddy");
        CHECK(strstr(j, "\"stacks\"") != NULL, "含 stacks");
        CHECK(strstr(j, "\"quality\"") != NULL, "含 quality");
        CHECK(strstr(j, "\"rules\"") != NULL, "含 rules");
        CHECK(strstr(j, "\"performance\"") != NULL, "含 performance");

        /* 分层统计必须分开（§9.3） */
        CHECK(strstr(j, "\"kernel\"") != NULL, "stats 含 kernel 层");
        CHECK(strstr(j, "\"transport\"") != NULL, "stats 含 transport 层");
        CHECK(strstr(j, "\"userspace\"") != NULL, "stats 含 userspace 层");

        /*
         * 阈值必须进报告（§15.3）：同一份事件在不同门槛下结论不同，
         * 不写门槛的报告无法复核"为什么没触发"。
         */
        CHECK(strstr(j, "\"rule_heap_growth_min_windows\"") != NULL,
              "config 含增长窗口阈值");
        CHECK(strstr(j, "\"rule_buddy_min_declines\"") != NULL,
              "config 含下降次数阈值");
        CHECK(strstr(j, "\"rule_min_observation_seconds\"") != NULL,
              "config 含最短观测时长");
        CHECK(strstr(j, "\"rule_incomplete_loss_pct\"") != NULL,
              "config 含丢失率门槛");
        /*
         * 窗口长度与跨层开关必须能复核：
         * 阈值按"窗口数"表达，不知道窗口长度就不知道"3 个窗口"是多久；
         * 跨层规则被关闭时"没有共现结论"不能被误读成"未触发"。
         */
        CHECK(strstr(j, "\"analysis_window_ms\"") != NULL,
              "config 含分析窗口长度");
        CHECK(strstr(j, "\"enable_cross_layer_rules\"") != NULL,
              "config 含跨层规则开关");
        /*
         * 会话 config.json 与报告 config 段共用平坦结构：
         * loaded_from_file/format 决定 report 是否沿用配置里的输出格式。
         */
        CHECK(strstr(j, "\"loaded_from_file\"") != NULL,
              "config 含配置来源标记");
        CHECK(strstr(j, "\"format\"") != NULL,
              "config 含输出格式偏好");
        CHECK(strstr(j, "\"transport\"") != NULL,
              "config 含传输通道");

        /*
         * 时间对齐与采集连续性（§16.2）必须出现在报告里：
         * 只输出降级理由时，COMPLETE 会话无法证明这两个维度被评估过。
         */
        CHECK(strstr(j, "\"alignment_measured\"") != NULL,
              "quality 含时间对齐度量标记");
        CHECK(strstr(j, "\"alignment_max_jitter_ms\"") != NULL,
              "quality 含时间对齐抖动");
        CHECK(strstr(j, "\"continuity_measured\"") != NULL,
              "quality 含连续性度量标记");
        CHECK(strstr(j, "\"continuity_missed_ticks\"") != NULL,
              "quality 含漏采次数");
        CHECK(strstr(j, "\"stack_acquisition_measured\"") != NULL,
              "quality 含栈获取率度量标记");

        /* 账本异常与正常指标分开（§17.1） */
        CHECK(strstr(j, "\"counters\"") != NULL, "ledger 含 counters");
        CHECK(strstr(j, "\"anomalies\"") != NULL, "ledger 含 anomalies");

        /* 自洽性自检必须存在 */
        CHECK(strstr(j, "\"invariant\"") != NULL, "含自洽性自检");
        CHECK(strstr(j, "\"actual_bytes\"") != NULL, "含实际值");
        CHECK(strstr(j, "\"expected_bytes\"") != NULL, "含期望值");
    }

    strbuf_free(&sb);
}

static void test_json_escaping(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：字符串转义\n");

    fill_context(&c);
    /* 名称中包含引号、反斜杠、换行 —— 必须被正确转义 */
    km_strlcpy(c.hostname, "host\"with\\quotes\nand newline",
               sizeof(c.hostname));

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\\\"with\\\\quotes\\nand") != NULL,
              "引号、反斜杠、换行均被转义");
        /* 绝不能出现裸的换行在字符串值内 */
        /*
         * 负向断言必须能区分"已转义"与"未转义"：
         *   转义后 : host\"with   （t 与 " 之间有一个反斜杠）
         *   未转义 : host"with
         * 所以搜 host"with 在转义正确时不应命中；
         * 若误写成搜 "with，则两种情形都命中，断言形同虚设。
         */
        CHECK(strstr(j, "host\\\"with") != NULL, "host 后的引号带反斜杠");
        CHECK(strstr(j, "host\"with") == NULL, "不存在未转义的引号");
    }

    strbuf_free(&sb);
}

static void test_no_nan_inf(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：NaN/Inf 必须转为 null\n");

    fill_context(&c);
    /*
     * 构造 0/0 产生 NaN、1/0 产生 Inf。
     * JSON 标准不允许这两种字面量，输出 null 是唯一安全做法。
     */
    c.latency.samples = 0;
    c.latency.total_ns = 0;
    c.wall_seconds = 0.0;
    c.buddy_risk.has_ratio = 0;

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        /*
         * 断言必须落在"值的位置"而不是全文搜索：
         * 全文搜 "inf" 会被 "fingerprint" 这类键名干扰，
         * 那种断言即使真的输出了 inf 也可能被无关命中盖住。
         */
        CHECK(strstr(j, ": nan") == NULL && strstr(j, ": -nan") == NULL,
              "值位置不含 nan");
        CHECK(strstr(j, ": inf") == NULL && strstr(j, ": -inf") == NULL,
              "值位置不含 inf");

        /* 无定义的比例必须显式为 null，而不是 0 */
        CHECK(strstr(j, "\"delta_ratio\": null") != NULL,
              "无定义的 delta_ratio 输出 null");
        /* 墙钟为 0 时 cpu_ratio 也无定义 */
        CHECK(strstr(j, "\"cpu_ratio\": null") != NULL,
              "墙钟为 0 时 cpu_ratio 输出 null");
    }

    strbuf_free(&sb);
}

static void test_undefined_vs_zero(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：无定义与零必须可区分\n");

    fill_context(&c);

    /*
     * 两者语义完全不同：
     *   loss_ratio = 0.0 且 has_loss_ratio = 1 → 测得零丢失
     *   has_loss_ratio = 0                     → 无样本，损失率无定义
     * 若两者都输出 0，消费者无法区分"很干净"和"没数据"。
     */
    c.quality.has_loss_ratio = 0;
    c.quality.loss_ratio = 0.0;

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"loss_ratio\": null") != NULL,
              "无样本时 loss_ratio 为 null");
        CHECK(strstr(j, "\"has_loss_ratio\": false") != NULL,
              "has_loss_ratio 标记为 false");
    }

    strbuf_free(&sb);

    /* 反向：有样本且为 0 时必须输出数字 0 */
    fill_context(&c);
    c.quality.has_loss_ratio = 1;
    c.quality.loss_ratio = 0.0;

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功（第二个上下文）");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"loss_ratio\": 0.000000") != NULL,
              "有样本且为 0 时输出数字 0");
        CHECK(strstr(j, "\"has_loss_ratio\": true") != NULL,
              "has_loss_ratio 标记为 true");
    }

    strbuf_free(&sb);
}

static void test_fingerprint_total(void)
{
    struct report_context c;
    struct report_fingerprint_entry entries[2];
    struct strbuf sb;

    printf("JSON：指纹总数与输出条数分开\n");

    fill_context(&c);

    memset(entries, 0, sizeof(entries));
    entries[0].stack_id = 1;
    entries[0].active_bytes = 100;
    entries[1].stack_id = 2;
    entries[1].active_bytes = 50;

    /* §11.4 的其余字段：有定义 / 无定义各一条，验证 null 语义 */
    entries[0].total_allocated_bytes = 4096;
    entries[0].total_freed_bytes = 1024;
    entries[0].first_seen_ns = 1000;
    entries[0].last_seen_ns = 9000;
    entries[0].has_window_growth = 1;
    entries[0].window_growth = -256; /* 回落：必须能表达负数 */
    entries[0].has_symbolization_rate = 1;
    entries[0].symbolization_rate = 75.0;

    entries[1].total_allocated_bytes = 50;
    entries[1].has_window_growth = 0;        /* 单窗口：无定义 */
    entries[1].has_symbolization_rate = 0;   /* 无栈：无定义 */

    c.fingerprints = entries;
    /* 会话中共有 37 个指纹，只输出前 2 个 */
    c.fingerprint_count = 2;
    c.fingerprint_total = 37;
    c.fingerprint_active_objects_total = 500;
    c.fingerprint_active_bytes_total = 100000;
    c.fingerprint_overflow = 42;

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        /*
         * 只报输出条数会让消费者以为"系统只有 2 条分配路径"。
         * 必须同时给出总量，才能判断摘要是否被截断。
         */
        CHECK(strstr(j, "\"fingerprint_total\": 37") != NULL,
              "输出指纹总数 37");
        /*
         * 只有条数没有字节合计时，消费者无法判断这份摘要
         * 覆盖了 99% 还是只覆盖 10%。
         */
        CHECK(strstr(j, "\"active_bytes_total\": 100000") != NULL,
              "输出全部指纹的活动字节合计");
        CHECK(strstr(j, "\"active_objects_total\": 500") != NULL,
              "输出全部指纹的活动对象合计");
        CHECK(strstr(j, "\"stack_id\": 1") != NULL, "第 1 条指纹");
        CHECK(strstr(j, "\"stack_id\": 2") != NULL, "第 2 条指纹");
        /*
         * 非 0 表示有分配因路径数上限未入账，摘要已被截断。
         * 必须输出，否则消费者无法发现统计不完整。
         */
        CHECK(strstr(j, "\"overflow_alloc_events\": 42") != NULL,
              "输出因路径上限未入账的分配事件数");

        /* §11.4：这些字段缺一个，指纹统计就不完整 */
        CHECK(strstr(j, "\"total_allocated_bytes\": 4096") != NULL,
              "输出累计分配字节");
        CHECK(strstr(j, "\"total_freed_bytes\": 1024") != NULL,
              "输出累计释放字节");
        CHECK(strstr(j, "\"first_seen_ns\": 1000") != NULL, "输出首次出现时间");
        CHECK(strstr(j, "\"last_seen_ns\": 9000") != NULL, "输出最后出现时间");

        /*
         * window_growth 必须能输出负数。
         * 若误用无符号格式化，-256 会变成 18446744073709551360。
         */
        CHECK(strstr(j, "\"window_growth\": -256") != NULL,
              "window_growth 可为负");
        CHECK(strstr(j, "18446744073709551360") == NULL,
              "不发生无符号回绕");

        /* 有定义时输出数值，无定义时输出 null——两者必须可区分 */
        CHECK(strstr(j, "\"symbolization_rate\": 75.000000") != NULL,
              "输出符号解析率（保留 6 位小数）");
        CHECK(strstr(j, "\"has_window_growth\": false") != NULL,
              "无定义时标记 has=false");
        CHECK(strstr(j, "\"has_symbolization_rate\": false") != NULL,
              "无解析帧时标记 has=false");
        CHECK(strstr(j, "\"window_growth\": null") != NULL,
              "无定义时输出 null 而不是 0");
        CHECK(strstr(j, "\"symbolization_rate\": null") != NULL,
              "无解析帧时输出 null 而不是 0");
    }

    strbuf_free(&sb);
}

static void test_null_fingerprint_pointer(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：指纹指针为空时不崩溃\n");

    fill_context(&c);
    c.fingerprints = NULL;
    c.fingerprint_count = 5; /* 调用方误设：count>0 但指针为 NULL */

    strbuf_init(&sb);

    /*
     * 采集已经完成，此时若因调用方疏漏而段错误，
     * 整场会话的数据就白丢了。报告模块必须能容忍这种不一致。
     */
    CHECK(report_render_json(&c, &sb) == 0, "不崩溃且返回成功");
    CHECK(strstr(strbuf_cstr(&sb), "\"fingerprints\": []") != NULL,
          "输出空数组而不是崩溃");
    /*
     * 0 与“字段缺失”含义不同：0 表示统计完整，字段必须在。
     */
    CHECK(strstr(strbuf_cstr(&sb), "\"overflow_alloc_events\": 0") != NULL,
          "无溢出时输出 0 而不是省略字段");

    strbuf_free(&sb);
}

static void test_excluded_fingerprints(void)
{
    struct report_context c;
    struct report_fingerprint_entry entries[2];
    struct strbuf sb;

    printf("JSON：指纹的过滤标记\n");

    fill_context(&c);

    memset(entries, 0, sizeof(entries));
    entries[0].stack_id = 5931;
    entries[0].active_object_count = 104;
    entries[0].active_bytes = 7488;
    entries[0].excluded = 0;
    km_strlcpy(entries[0].stack_text, "kernfs_fop_open+0x34d",
               sizeof(entries[0].stack_text));

    entries[1].stack_id = 2075;
    entries[1].active_object_count = 229;
    entries[1].active_bytes = 34808;
    entries[1].excluded = 1;
    km_strlcpy(entries[1].stack_text, "vmw_execbuf_process [vmwgfx]",
               sizeof(entries[1].stack_text));

    c.fingerprints = entries;
    c.fingerprint_count = 2;

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"excluded\": false") != NULL, "未过滤项标记 false");
        CHECK(strstr(j, "\"excluded\": true") != NULL, "过滤项标记 true");
        CHECK(strstr(j, "kernfs_fop_open") != NULL, "栈文本已输出");
    }

    strbuf_free(&sb);
}

static void test_rules_arrays(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：规则的三类列表\n");

    fill_context(&c);

    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        /* §16.4 要求诊断输出必须含这三项 */
        CHECK(strstr(j, "\"evidence\"") != NULL, "含 evidence");
        CHECK(strstr(j, "\"limitations\"") != NULL, "含 limitations");
        CHECK(strstr(j, "\"suggested_checks\"") != NULL,
              "含 suggested_checks");
        CHECK(strstr(j, "证据一") != NULL, "证据内容已输出");
        CHECK(strstr(j, "限制一") != NULL, "限制内容已输出");
    }

    strbuf_free(&sb);
}

static void test_brace_balance(void)
{
    struct report_context c;
    struct strbuf sb;
    const char *p;
    int depth = 0;
    int in_string = 0;
    int escaped = 0;

    printf("JSON：花括号平衡（结构完整性）\n");

    fill_context(&c);
    strbuf_init(&sb);
    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    /*
     * 简单扫描：跳过字符串内容，统计 { } 与 [ ] 的配对。
     * 这不是完整 JSON 解析器，但能捕获漏闭合的结构错误。
     */
    for (p = strbuf_cstr(&sb); *p; p++) {
        if (in_string) {
            if (escaped)
                escaped = 0;
            else if (*p == '\\')
                escaped = 1;
            else if (*p == '"')
                in_string = 0;
            continue;
        }

        if (*p == '"') {
            in_string = 1;
            continue;
        }

        if (*p == '{' || *p == '[')
            depth++;
        else if (*p == '}' || *p == ']')
            depth--;
    }

    CHECK(depth == 0, "花括号与方括号完全配对");
    CHECK(!in_string, "字符串已全部闭合");

    strbuf_free(&sb);
}

static void test_null_context(void)
{
    struct strbuf sb;

    printf("JSON：空指针防御\n");

    strbuf_init(&sb);
    CHECK(report_render_json(NULL, &sb) != 0, "ctx=NULL 返回失败");
    CHECK(report_write_json_file(NULL, "/tmp/x.json") != 0,
          "write(NULL) 返回失败");
    strbuf_free(&sb);
}

static void test_write_failure_reason(void)
{
    struct report_context c;
    char path[512];
    int rc;

    printf("JSON：写文件失败必须返回可区分的原因码\n");

    fill_context(&c);

    /*
     * 父目录不存在时必须返回 -3（打不开文件），而不是笼统的 -1。
     * 否则调用方无法告诉使用者"是权限问题还是路径写错了"。
     */
    snprintf(path, sizeof(path),
             "/nonexistent_dir_kmscope_test/%d/out.json", (int)getpid());
    rc = report_write_json_file(&c, path);
    CHECK(rc == -3, "父目录不存在时返回 -3");

    /* 空参数返回 -1，与文件错误区分 */
    CHECK(report_write_json_file(&c, NULL) == -1, "path=NULL 返回 -1");
    CHECK(report_write_json_file(NULL, path) == -1, "ctx=NULL 返回 -1");
}

static void test_section_render(void)
{
    struct report_context c;
    struct strbuf sb;
    static const enum report_section secs[] = {
        REPORT_SECTION_CONFIG,  REPORT_SECTION_STATS,
        REPORT_SECTION_LEDGER,  REPORT_SECTION_WINDOWS,
        REPORT_SECTION_BUDDY,   REPORT_SECTION_STACKS,
        REPORT_SECTION_QUALITY, REPORT_SECTION_RULES,
        REPORT_SECTION_PERF,    REPORT_SECTION_PAGE_FAIL,
    };
    size_t i;

    printf("JSON：按节渲染（会话文件用）\n");

    fill_context(&c);
    strbuf_init(&sb);

    for (i = 0; i < sizeof(secs) / sizeof(secs[0]); i++) {
        const char *j;
        int depth = 0;
        int in_string = 0;
        int escaped = 0;
        const char *p;

        CHECK(report_render_section(&c, secs[i], &sb) == 0, "按节渲染成功");

        j = strbuf_cstr(&sb);

        /* 必须是完整 JSON 对象 */
        CHECK(j[0] == '{', "以 { 开头");

        /* 不得残留尾部逗号（那会让单文件非法） */
        {
            size_t len = strlen(j);

            while (len > 0 && (j[len - 1] == '\n' || j[len - 1] == '\r'))
                len--;
            CHECK(len >= 2 && j[len - 1] == '}', "以 } 结尾（无尾逗号）");
        }

        /* 必须含 schema_version 与 section 字段 */
        CHECK(strstr(j, "\"schema_version\"") != NULL, "含 schema_version");
        CHECK(strstr(j, "\"section\"") != NULL, "含 section 字段");

        /* 括号配对 */
        for (p = j; *p; p++) {
            if (in_string) {
                if (escaped)
                    escaped = 0;
                else if (*p == '\\')
                    escaped = 1;
                else if (*p == '"')
                    in_string = 0;
                continue;
            }
            if (*p == '"') {
                in_string = 1;
                continue;
            }
            if (*p == '{' || *p == '[')
                depth++;
            else if (*p == '}' || *p == ']')
                depth--;
        }
        CHECK(depth == 0, "花括号配对");

        /* 文件名必须非空且以 .json 结尾 */
        {
            const char *fn = report_section_filename(secs[i]);
            size_t fl = strlen(fn);

            CHECK(fl > 5, "文件名非空");
            CHECK(fl >= 5 && strcmp(fn + fl - 5, ".json") == 0,
                  "文件名以 .json 结尾");
        }
    }

    /* 空指针防御 */
    CHECK(report_render_section(NULL, REPORT_SECTION_STATS, &sb) != 0,
          "ctx=NULL 返回失败");
    CHECK(report_render_section(&c, REPORT_SECTION_STATS, NULL) != 0,
          "out=NULL 返回失败");

    strbuf_free(&sb);
}

/*
 * Buddy 原始快照序列落盘（§18.3）。
 *
 * 为什么这条必须测：
 *   只输出风险汇总时，任何人都无法用会话文件复核趋势判定，
 *   "证据优先"（§1.3）就落空了。这里验证 frames 真的被渲染出来，
 *   且在没有数据时输出空数组而不是省略字段。
 */
static void test_buddy_frames(void)
{
    struct report_context c;
    /*
     * buddy_series 含 512 帧 × 16 Zone × 16 Order，约 1.6 MB，
     * 放静态区避免撑爆测试线程的栈。
     */
    static struct buddy_series s;
    struct buddy_frame f;
    struct strbuf sb;
    struct json_doc doc;

    printf("JSON：Buddy 原始快照序列\n");

    fill_context(&c);
    buddy_series_init(&s);

    memset(&f, 0, sizeof(f));
    f.timestamp_ns = 1000000000ULL;
    f.page_size = 4096;
    f.complete = 1;
    f.zone_count = 1;
    km_strlcpy(f.zones[0].node_name, "0", sizeof(f.zones[0].node_name));
    km_strlcpy(f.zones[0].zone_name, "Normal",
               sizeof(f.zones[0].zone_name));
    f.zones[0].max_order = 5;
    f.zones[0].blocks[0] = 11;
    f.zones[0].blocks[5] = 3;
    f.zones[0].complete = 1;
    CHECK(buddy_series_append(&s, &f) == 0, "追加帧");

    f.timestamp_ns = 2000000000ULL;
    CHECK(buddy_series_append(&s, &f) == 0, "追加第二帧");

    c.buddy_series = &s;
    strbuf_init(&sb);
    CHECK(report_render_section(&c, REPORT_SECTION_BUDDY, &sb) == 0,
          "按节渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"enabled\"") != NULL, "含 enabled 标志");
        CHECK(strstr(j, "\"frames\"") != NULL, "含 frames 数组");
        CHECK(strstr(j, "\"zones\"") != NULL, "含 zones 数组");
        CHECK(strstr(j, "\"blocks\"") != NULL, "含 blocks 数组");

        /* 单文件必须是可解析的完整 JSON */
        memset(&doc, 0, sizeof(doc));
        CHECK(json_parse(&doc, j, strbuf_len(&sb)) == 0,
              "buddy.json 可被解析");
        if (json_root(&doc)) {
            const struct json_node *frames = json_get(
                json_get(json_root(&doc), "buddy"), "frames");

            CHECK(json_array_size(frames) == 2, "帧数与序列一致");
        }
        json_destroy(&doc);
    }

    /*
     * 无数据时必须输出空数组。
     * 省略该字段会让消费者无法区分"没有帧"与"该版本不支持落盘"。
     */
    c.buddy_series = NULL;
    CHECK(report_render_section(&c, REPORT_SECTION_BUDDY, &sb) == 0,
          "无序列时仍渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "\"frames\": []") != NULL,
          "无序列时输出空数组");

    {
        struct json_doc d2;

        memset(&d2, 0, sizeof(d2));
        CHECK(json_parse(&d2, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
              "空序列仍是合法 JSON");
        json_destroy(&d2);
    }
    strbuf_free(&sb);
}

/*
 * 迁移类型首末汇总落盘（§12.1 可选数据源）。
 *
 * 为什么必须测：
 *   报告文本是从 buddy.json 的 migrate_types 重新渲染的。
 *   如果这里的字段名或逗号出错，整个会话文件都将无法解析，
 *   而文本报告仍会显示"不可用"——错误会被伪装成数据缺失。
 */
static void test_buddy_migrate_json(void)
{
    struct report_context c;
    static struct pti_ge4_summary mf;
    static struct pti_ge4_summary ml;
    struct strbuf sb;
    struct json_doc doc;

    printf("JSON：迁移类型首末汇总\n");

    fill_context(&c);

    memset(&mf, 0, sizeof(mf));
    mf.valid = 1;
    mf.min_order = 4;
    mf.complete = 1;
    mf.timestamp_ns = 1000000000ULL;
    mf.zone_count = 1;
    km_strlcpy(mf.zones[0].node_name, "0", sizeof(mf.zones[0].node_name));
    km_strlcpy(mf.zones[0].zone_name, "Normal",
               sizeof(mf.zones[0].zone_name));
    mf.zones[0].type_count = 2;
    km_strlcpy(mf.zones[0].types[0].type_name, "Unmovable",
               sizeof(mf.zones[0].types[0].type_name));
    mf.zones[0].types[0].free_blocks = 25;
    mf.zones[0].types[0].free_pages = 4624;
    km_strlcpy(mf.zones[0].types[1].type_name, "Movable",
               sizeof(mf.zones[0].types[1].type_name));
    mf.zones[0].types[1].free_blocks = 210;
    mf.zones[0].types[1].free_pages = 9072;

    ml = mf;
    ml.timestamp_ns = 2000000000ULL;
    ml.zones[0].types[0].free_blocks = 5;
    ml.zones[0].types[0].free_pages = 1024;
    ml.zones[0].types[1].free_blocks = 145;
    ml.zones[0].types[1].free_pages = 6250;

    c.migrate_first = &mf;
    c.migrate_last = &ml;
    c.migrate_sample_count = 2;

    strbuf_init(&sb);
    CHECK(report_render_section(&c, REPORT_SECTION_BUDDY, &sb) == 0,
          "含迁移类型时按节渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"migrate_types\"") != NULL, "含 migrate_types 对象");
        CHECK(strstr(j, "\"available\": true") != NULL, "available=true");
        CHECK(strstr(j, "\"type\": \"Movable\"") != NULL, "含类型名");
        CHECK(strstr(j, "\"free_blocks\": 210") != NULL, "首帧块数落盘");
        CHECK(strstr(j, "\"free_blocks\": 145") != NULL, "末帧块数落盘");

        memset(&doc, 0, sizeof(doc));
        CHECK(json_parse(&doc, j, strbuf_len(&sb)) == 0,
              "含迁移类型的 buddy.json 可被解析");
        if (json_root(&doc)) {
            const struct json_node *m = json_get(
                json_get(json_root(&doc), "buddy"), "migrate_types");
            const struct json_node *fz;
            const struct json_node *lz;

            CHECK(json_bool_lenient(json_member(m, "available"), 0) == 1,
                  "available 为 true");
            CHECK(json_uint(json_member(m, "min_order"), 0) == 4,
                  "min_order 落盘");
            fz = json_get(json_member(m, "first"), "zones");
            lz = json_get(json_member(m, "last"), "zones");
            CHECK(json_array_size(fz) == 1, "首帧 1 个 Zone");
            CHECK(json_array_size(lz) == 1, "末帧 1 个 Zone");
            if (json_array_size(fz) == 1 && json_array_size(lz) == 1) {
                const struct json_node *ft = json_get(
                    json_array_at(fz, 0), "types");
                const struct json_node *lt = json_get(
                    json_array_at(lz, 0), "types");

                CHECK(json_uint(
                          json_member(json_array_at(ft, 1), "free_blocks"),
                          0) == 210,
                      "首帧 Movable 块数 = 210");
                CHECK(json_uint(
                          json_member(json_array_at(lt, 1), "free_blocks"),
                          0) == 145,
                      "末帧 Movable 块数 = 145");
            }
        }
        json_destroy(&doc);
    }

    /* 不可用路径必须给出 available=false + 原因，且仍是合法 JSON */
    c.migrate_first = NULL;
    c.migrate_last = NULL;
    c.migrate_sample_count = 0;
    c.migrate_parse_failures = 1;
    c.migrate_error = "无读权限（errno=13）";

    CHECK(report_render_section(&c, REPORT_SECTION_BUDDY, &sb) == 0,
          "不可用时仍渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "\"available\": false") != NULL,
          "不可用时 available=false");
    CHECK(strstr(strbuf_cstr(&sb), "errno=13") != NULL, "保留失败原因");

    {
        struct json_doc d2;

        memset(&d2, 0, sizeof(d2));
        CHECK(json_parse(&d2, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
              "不可用时仍是合法 JSON");
        json_destroy(&d2);
    }
    strbuf_free(&sb);
}

/*
 * 逐窗口序列落盘（§14.3）。
 *
 * 为什么这条必须测：
 *   windows.json 若只有"有几个窗口、每窗几秒"，就无法回答
 *   "活动对象从第几个窗口开始涨"——而那是 RULE-HEAP-001 的唯一判据。
 *   同时要验证空序列输出 []，避免"没有窗口"与"该版本不落盘"混淆。
 */
static void test_window_series(void)
{
    struct report_context c;
    struct window_series ws[3];
    struct strbuf sb;
    struct json_doc doc;

    printf("JSON：逐窗口序列（§14.3）\n");

    fill_context(&c);

    memset(ws, 0, sizeof(ws));
    ws[0].end_ns = 5000000000ULL;
    ws[0].alloc_count = 100;
    ws[0].free_count = 90;
    ws[0].active_objects = 10;
    ws[0].active_bytes = 4096;
    ws[0].fp_active_bytes_total = 2048;
    ws[0].quality_state = QUALITY_COMPLETE;
    ws[0].buddy_available = 1;

    ws[1].end_ns = 10000000000ULL;
    ws[1].alloc_count = 200;
    ws[1].free_count = 150;
    ws[1].active_objects = 60;
    ws[1].active_bytes = 8192;
    ws[1].lost_cumulative = 3;
    ws[1].fp_active_bytes_total = 5000;
    ws[1].quality_state = QUALITY_DEGRADED;
    ws[1].buddy_available = 1;

    c.windows = ws;
    c.window_series_count = 2;
    c.window_count = 2;

    strbuf_init(&sb);
    CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
          "按节渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"series\"") != NULL, "含 series 数组");
        CHECK(strstr(j, "\"active_objects\": 10") != NULL, "第 1 窗活动对象");
        CHECK(strstr(j, "\"active_objects\": 60") != NULL, "第 2 窗活动对象");
        CHECK(strstr(j, "\"lost_cumulative\": 3") != NULL, "含丢失计数");
        CHECK(strstr(j, "\"fp_active_bytes_total\"") != NULL,
              "含指纹活动字节");
        CHECK(strstr(j, "\"quality_state\": \"COMPLETE\"") != NULL,
              "第 1 窗质量状态为文本");
        CHECK(strstr(j, "\"quality_state\": \"DEGRADED\"") != NULL,
              "第 2 窗质量状态为文本");
        CHECK(strstr(j, "lost_cumulative_last_window_only") != NULL,
              "声明丢失计数只在末窗口有效");

        memset(&doc, 0, sizeof(doc));
        CHECK(json_parse(&doc, j, strbuf_len(&sb)) == 0,
              "windows.json 可被解析");
        if (json_root(&doc)) {
            const struct json_node *body =
                json_get(json_root(&doc), "windows");
            const struct json_node *series =
                json_member(body, "series");

            CHECK(json_array_size(series) == 2, "窗口数与序列一致");
            if (json_array_size(series) == 2) {
                const struct json_node *w0 = json_array_at(series, 0);

                CHECK(json_uint(json_member(w0, "alloc"), 0) == 100,
                      "第 1 窗 alloc 正确");
                CHECK(json_uint(json_member(w0, "end_ns"), 0) ==
                          5000000000ULL,
                      "第 1 窗时间戳正确");
            }
        }
        json_destroy(&doc);
    }

    /* 无序列时必须输出 []，不能省略字段 */
    c.windows = NULL;
    c.window_series_count = 0;
    CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
          "无序列时仍渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "\"series\": []") != NULL,
          "无序列时输出空数组");

    /*
     * 回归：count > 0 但 series 为空（旧版本采集）。
     *
     * windows.json 必须让读者能区分"有窗口但没落盘序列"与
     * "真的没有窗口"。早期实现用 skipped_earlier 判断，
     * 会把这 17 个窗口的旧会话误报成"观测时长不足一个窗口"。
     */
    c.window_count = 17;
    c.windows_skipped = 0;
    CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
          "旧会话（有窗口无序列）渲染成功");
    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"count\": 17") != NULL, "count 保留真实窗口数");
        CHECK(strstr(j, "\"series\": []") != NULL, "series 为空数组");
    }

    /*
     * 观测空洞必须与"容量丢弃"可区分。
     *
     * 事件时间戳跳跃会让中间窗口从未被观测——这与"窗口记录过但被
     * 序列容量挤掉"是完全不同的数据质量问题，混在一起报告会让
     * 读者把"没采样"读成"被丢弃"。
     */
    {
        struct window_series one[1];

        memset(one, 0, sizeof(one));
        one[0].end_ns = 5000000000ULL;
        one[0].active_objects = 10;
        one[0].alloc_count = 5;
        one[0].quality_state = QUALITY_COMPLETE;

        c.windows = one;
        c.window_series_count = 1;
        c.window_count = 1;
        c.windows_skipped = 3;   /* 容量丢弃 */
        c.window_gaps = 7;       /* 从未观测 */

        CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
              "有空洞时渲染成功");
        {
            const char *j = strbuf_cstr(&sb);

            CHECK(strstr(j, "\"skipped_earlier\": 3") != NULL,
                  "容量丢弃单独计数");
            CHECK(strstr(j, "\"observation_gaps\": 7") != NULL,
                  "观测空洞单独计数");
            CHECK(strstr(j, "gap_events_merged_into_next_window\": true")
                      != NULL,
                  "声明空洞内事件已并入下一窗口");
        }
        c.window_gaps = 0;
    }

    strbuf_free(&sb);
}

static void test_write_success(void)
{
    struct report_context c;
    char path[512];
    FILE *fp;
    char buf[4096];
    long sz;
    size_t n;

    printf("JSON：成功写出且内容完整\n");

    fill_context(&c);

    snprintf(path, sizeof(path), "/tmp/kmscope_json_test_%d.json",
             (int)getpid());

    CHECK(report_write_json_file(&c, path) == 0, "写出成功");

    fp = fopen(path, "r");
    CHECK(fp != NULL, "文件可打开");

    if (fp) {
        /*
         * 报告长度随字段增加而增长，过去用固定的 4096 字节缓冲"读全文件"，
         * 一旦总长超过该值，末字符就不是文件真正的末字符——
         * migrate_types 上线时这条检查因此假失败。
         * 这里改为按文件长度定位末字节，不再假设报告总长；
         * 文件头部分仍读入缓冲，用于核对 schema_version。
         */
        CHECK(fseek(fp, 0, SEEK_END) == 0, "可定位到文件末尾");
        sz = ftell(fp);
        CHECK(sz > 0, "文件非空");

        rewind(fp);
        n = fread(buf, 1, sizeof(buf) - 1, fp);
        buf[n] = '\0';

        /* 首字符必须是 {，末字符必须是换行（写文件时显式补 \n） */
        CHECK(n > 0 && buf[0] == '{', "以 { 开头");
        CHECK(strstr(buf, "\"schema_version\"") != NULL, "含 schema_version");
        CHECK(fseek(fp, -1, SEEK_END) == 0 && fgetc(fp) == '\n',
              "以换行结尾");

        fclose(fp);
    }

    unlink(path);
}

/*
 * 回归：旧会话缺少 §11.4 后加字段时，不得把"未记录"渲染成 0。
 *
 * 这不是理论问题。真实旧会话（2026-11-26）的输出曾经是：
 *     活动 240 对象 / 66544 字节
 *     分配 240 次 / 释放 0 次，累计分配 0 字节
 * "分配 240 次"与"累计分配 0 字节"不可能同时成立——
 * 根因是老会话没有 total_allocated_bytes，而 json_uint(node, 0)
 * 在 node 为 NULL 时返回 0，于是"缺失"被显示成"零"。
 *
 * 同类错误在 series / count / window_growth 上各复发过一次，
 * 共 4 次。本用例锁住"报告渲染路径"这一侧；
 * 数据源的键名覆盖由 scripts/check_session_compat.py 负责。
 */
static void test_missing_field_not_zero(void)
{
    struct report_context c;
    struct strbuf sb;

    printf("JSON：缺失字段不得渲染成 0\n");

    fill_context(&c);

    strbuf_init(&sb);

    /*
     * has_window_growth=0 且 window_growth=0（清零后的默认值）
     * 必须输出 null，而不是 0：0 会被读成"测得零增长"。
     */
    c.fingerprints = NULL;
    c.fingerprint_count = 0;

    CHECK(report_render_json(&c, &sb) == 0, "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        /* 空指纹列表必须是 []，不是含一条全 0 记录 */
        CHECK(strstr(j, "\"fingerprints\": []") != NULL,
              "无指纹时输出空数组");
        CHECK(strstr(j, "\"active_object_count\": 0") == NULL,
              "不输出伪造的全 0 指纹记录");
    }

    strbuf_free(&sb);
}

/*
 * 回归：逐窗口序列里的可选字段缺失时，表格显示「—」而不是 0。
 */
static void test_window_missing_fields(void)
{
    struct report_context c;
    struct window_series ws[2];
    struct strbuf sb;

    printf("JSON：窗口字段缺失时保留可区分性\n");

    fill_context(&c);

    memset(ws, 0, sizeof(ws));
    ws[0].end_ns = 5000000000ULL;
    ws[0].active_objects = 10;
    ws[0].quality_state = QUALITY_COMPLETE;
    /* alloc/free/fp_active_bytes_total 保持 0 —— 渲染侧无法区分"缺失"，
     * 那由 check_session_compat.py 在读取侧保证；这里只验证
     * 有值时不误解读。 */

    c.windows = ws;
    c.window_series_count = 1;
    c.window_count = 1;

    strbuf_init(&sb);
    CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
          "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        CHECK(strstr(j, "\"active_objects\": 10") != NULL,
              "有值字段正常输出");
        CHECK(strstr(j, "\"quality_state\": \"COMPLETE\"") != NULL,
              "质量状态为文本");
    }

    strbuf_free(&sb);
}

/*
 * 回归：窗口覆盖时长不得用 count × seconds_per_window。
 *
 * 实际踩到的矛盾（40 秒采集）：
 *   账本观测跨度 39.009 秒
 *   窗口聚合显示 8 个窗口 × 5 秒 = 40 秒
 * 末窗口是"补记的不完整窗口"，按满窗口算会高估 2.54%。
 * 同一份报告里两个数字互相矛盾，对"结论可复核"是硬伤。
 */
static void test_window_total_seconds(void)
{
    struct report_context c;
    struct window_series ws[3];
    struct strbuf sb;

    printf("JSON：窗口覆盖时长按真实时间段计算\n");

    fill_context(&c);

    memset(ws, 0, sizeof(ws));
    /* 3 个窗口：前两个完整 5 秒，末窗只覆盖 4 秒 */
    ws[0].end_ns = 5ULL * 1000000000ULL;
    ws[1].end_ns = 10ULL * 1000000000ULL;
    ws[2].end_ns = 14ULL * 1000000000ULL;

    c.windows = ws;
    c.window_series_count = 3;
    c.window_count = 3;
    c.window_seconds = 5;

    strbuf_init(&sb);
    CHECK(report_render_section(&c, REPORT_SECTION_WINDOWS, &sb) == 0,
          "渲染成功");

    {
        const char *j = strbuf_cstr(&sb);

        /* 正确值：5 + (14 - 5) = 14 秒，而不是 3 × 5 = 15 */
        CHECK(strstr(j, "\"total_seconds\": 14") != NULL,
              "覆盖时长按实际时间段 = 14 秒");
        CHECK(strstr(j, "\"total_seconds\": 15") == NULL,
              "不得用 count × 窗口长度");
        CHECK(strstr(j, "\"count\": 3") != NULL, "窗口数仍为 3");
    }

    strbuf_free(&sb);
}

/*
 * 页面分配失败事件（§4.3 P2）。
 *
 * 核心契约：
 *   measured=0 时不得输出"失败 0 次"的语义（计数为 0 但必须可区分"未采集"）；
 *   measured=1 时 total / 直方图 / 样本 / 时间序列都必须存在。
 */
static void test_page_fail_json(void)
{
    struct report_context c;
    struct strbuf sb;
    const char *j;

    printf("JSON：页面分配失败事件（§4.3 P2）\n");

    fill_context(&c);
    strbuf_init(&sb);

    /* 情形 1：未采集 —— measured=false，计数全 0 但必须显式标记 */
    page_fail_stats_init(&c.page_fail);
    CHECK(report_render_section(&c, REPORT_SECTION_PAGE_FAIL, &sb) == 0,
          "未采集时按节渲染成功");
    j = strbuf_cstr(&sb);
    CHECK(strstr(j, "\"measured\": false") != NULL, "未采集时 measured=false");
    CHECK(strstr(j, "\"total\": 0") != NULL, "未采集时计数为 0");
    CHECK(strstr(j, "page_fail") != NULL, "节名为 page_fail");

    /* 文件名必须是 page_fail.json（与渲染出的成员键名一致） */
    CHECK(strcmp(report_section_filename(REPORT_SECTION_PAGE_FAIL),
                 "page_fail.json") == 0,
          "节文件名 page_fail.json");

    /* 情形 2：采集到失败事件 */
    page_fail_stats_init(&c.page_fail);
    c.page_fail.measured = 1;
    c.page_fail.attach_ok = 1;
    c.page_fail.symbol_kind = KM_PAGE_FAIL_SYMBOL_NOPROF;
    {
        struct km_page_fail_event ev;
        size_t i;

        for (i = 0; i < 3; i++) {
            memset(&ev, 0, sizeof(ev));
            ev.timestamp_ns = 1000000000ULL + i * 500000000ULL;
            ev.order = (uint32_t)(i == 0 ? 0 : 2);
            ev.gfp_flags = 0x400cc0ULL; /* GFP_KERNEL|__GFP_NORETRY */
            ev.preferred_nid = -1;
            ev.pid = 1000;
            ev.tid = 1001 + (uint32_t)i;
            if (i == 0)
                ev.stack_id = 42;
            page_fail_stats_on_event(&c.page_fail, &ev);
        }
    }
    /*
     * 模拟采集端已符号化的失败栈：验证 JSON 同时输出 stack_id 与 stack 文本。
     * 真实路径由 cli_collect 在会话落盘前填充。
     */
    c.page_fail.sample_stacks = calloc(KM_PAGE_FAIL_SAMPLE_CAPACITY,
                                       KM_PAGE_FAIL_STACK_TEXT);
    CHECK(c.page_fail.sample_stacks != NULL, "分配失败栈文本数组");
    if (c.page_fail.sample_stacks)
        snprintf(c.page_fail.sample_stacks[0],
                 KM_PAGE_FAIL_STACK_TEXT, "func_a <- func_b");
    CHECK(report_render_section(&c, REPORT_SECTION_PAGE_FAIL, &sb) == 0,
          "采集后按节渲染成功");
    j = strbuf_cstr(&sb);
    CHECK(strstr(j, "\"measured\": true") != NULL, "采集后 measured=true");
    CHECK(strstr(j, "\"stack_min_order\": 4") != NULL,
          "记录失败栈的 Order 门槛");
    CHECK(strstr(j, "\"stack_id\": 42") != NULL, "样本含 stack_id");
    CHECK(strstr(j, "\"stack\": \"func_a <- func_b\"") != NULL,
          "样本含符号化调用栈");
    CHECK(strstr(j, "\"total\": 3") != NULL, "失败总次数精确为 3");
    CHECK(strstr(j, "\"symbol\": \"__alloc_pages_noprof\"") != NULL,
          "记录实际探测到的符号");

    /*
     * 合成注入标记必须始终存在且默认为 false：
     * 缺了它，消费者无法区分真实失败与仪器验证用的伪造事件。
     */
    CHECK(strstr(j, "\"synthetic\": false") != NULL, "默认非合成模式");
    CHECK(strstr(j, "\"synthetic_injected\": 0") != NULL, "默认无合成注入");

    /*
     * 符号名映射必须锁定：6.16+ 内核的热路径在
     * __alloc_frozen_pages_noprof，探针若仍报旧名字，
     * 会让人误以为采集覆盖了全部分配路径。
     */
    CHECK(strcmp(page_fail_symbol_name(KM_PAGE_FAIL_SYMBOL_FROZEN),
                 "__alloc_frozen_pages_noprof") == 0,
          "6.16+ 核心符号名映射正确");
    CHECK(strcmp(page_fail_symbol_name(KM_PAGE_FAIL_SYMBOL_ALLOC_PAGES),
                 "__alloc_pages") == 0,
          "旧内核符号名映射正确");
    CHECK(strstr(j, "\"order_histogram\"") != NULL, "含 Order 直方图");
    CHECK(strstr(j, "\"0\": 1") != NULL, "Order 0 计数为 1");
    CHECK(strstr(j, "\"2\": 2") != NULL, "Order 2 计数为 2");
    CHECK(strstr(j, "\"samples_kept\": 3") != NULL, "样本保留 3 条");
    CHECK(strstr(j, "\"samples_dropped\": 0") != NULL, "无样本被覆盖");
    CHECK(strstr(j, "\"timeline\"") != NULL, "含 1 秒时间序列");
    CHECK(strstr(j, "\"bucket_seconds\": 1") != NULL, "时间序列槽宽 1 秒");

    /*
     * 新增的归因计数必须出现在 JSON 里：
     * 它们是把 entry_missed 解释清楚的关键，缺了就只能笼统说"嵌套"。
     */
    CHECK(strstr(j, "\"entry_update_fail\"") != NULL, "含暂存创建失败计数");
    CHECK(strstr(j, "\"stack_overflow\"") != NULL, "含嵌套溢出计数");

    /*
     * stat_readable 必须存在：缺了它，读不到 map 时的全 0 计数
     * 会被误读成"探针没有触发"，这是排查方向性错误。
     */
    CHECK(strstr(j, "\"stat_readable\"") != NULL, "含诊断计数可读标志");

    /*
     * 三重自证字段：附加成功 != 探针在册 != 程序被执行。
     * 缺了任意一项，"失败 0 次"就无法验收。
     */
    CHECK(strstr(j, "\"rodata_enabled\"") != NULL, "含 rodata 开关回读");
    CHECK(strstr(j, "\"kprobe_listed\"") != NULL, "含内核探针表条数");
    CHECK(strstr(j, "\"kprobe_expected\"") != NULL, "含探针表期望条数");
    CHECK(strstr(j, "\"selftest_entry\"") != NULL, "含启动自检入口计数");
    CHECK(strstr(j, "\"selftest_exit\"") != NULL, "含启动自检返回计数");

    /*
     * 最关键的一条：渲染结果必须能被真正的 JSON 解析器接受。
     * 文本断言可以全部通过而文档仍然非法（多成员缺逗号、
     * 数组后漏逗号这类问题就是这样漏过去的）。
     */
    {
        struct json_doc doc;
        int prc = json_parse(&doc, j, strlen(j));

        CHECK(prc == 0, "整节是合法 JSON");
        if (prc == 0) {
            const struct json_node *root = json_root(&doc);
            const struct json_node *h =
                json_member(json_member(root, "page_fail"),
                            "order_histogram");

            CHECK(json_object_size(h) == 2,
                  "直方图仅含两个非零成员（Order 0 与 Order 2）");
            CHECK(json_uint(json_member(h, "0"), 0) == 1, "直方图 Order 0 = 1");
            CHECK(json_uint(json_member(h, "2"), 0) == 2, "直方图 Order 2 = 2");
            json_destroy(&doc);
        }
    }

    /* 情形 3：样本环满 —— 必须如实报告覆盖了多少条 */
    page_fail_stats_free_stacks(&c.page_fail);
    page_fail_stats_init(&c.page_fail);
    c.page_fail.measured = 1;
    c.page_fail.attach_ok = 1;
    {
        struct km_page_fail_event ev;
        size_t i;

        memset(&ev, 0, sizeof(ev));
        ev.gfp_flags = 1;
        ev.pid = 1;
        ev.tid = 1;
        for (i = 0; i < KM_PAGE_FAIL_SAMPLE_CAPACITY + 7; i++) {
            ev.timestamp_ns = 1000000000ULL + i * 1000ULL;
            ev.order = 1;
            page_fail_stats_on_event(&c.page_fail, &ev);
        }
    }
    CHECK(c.page_fail.total == KM_PAGE_FAIL_SAMPLE_CAPACITY + 7,
          "总次数不因样本环满而丢");
    CHECK(c.page_fail.samples_kept == KM_PAGE_FAIL_SAMPLE_CAPACITY,
          "样本保留数等于容量");
    CHECK(c.page_fail.samples_dropped == 7, "覆盖 7 条被如实计数");

    /* 情形 4：时间戳为 0 的记录不得计入 total */
    page_fail_stats_init(&c.page_fail);
    c.page_fail.measured = 1;
    {
        struct km_page_fail_event ev;

        memset(&ev, 0, sizeof(ev));
        ev.timestamp_ns = 0;
        page_fail_stats_on_event(&c.page_fail, &ev);
    }
    CHECK(c.page_fail.total == 0, "零时间戳不计入失败总数");
    CHECK(c.page_fail.error[0] != '\0', "零时间戳记录异常原因");

    /*
     * 情形 5：未核对（负值）必须渲染成 null，不能渲染成 0。
     *
     * 0 是确定结论（"开关关着" / "自检每条都没触发"），
     * 未核对时渲染成 0 会把"不知道"伪装成"确定没有"，
     * 排查方向会被直接带偏。
     */
    {
        struct strbuf s5;

        strbuf_init(&s5);
        page_fail_stats_init(&c.page_fail);
        c.page_fail.measured = 1;
        c.page_fail.attach_ok = 1;
        /* init 已把自证字段置为 -1，这里显式重申被测语义 */
        c.page_fail.rodata_enabled = -1;
        c.page_fail.kprobe_listed = -1;
        c.page_fail.selftest_entry = -1;
        c.page_fail.selftest_exit = -1;
        CHECK(report_render_section(&c, REPORT_SECTION_PAGE_FAIL, &s5) == 0,
              "未核对时按节渲染成功");
        j = strbuf_cstr(&s5);
        CHECK(strstr(j, "\"rodata_enabled\": null") != NULL,
              "未核对 rodata 渲染为 null");
        CHECK(strstr(j, "\"kprobe_listed\": null") != NULL,
              "未核对探针表渲染为 null");
        CHECK(strstr(j, "\"selftest_entry\": null") != NULL,
              "未核对自检入口渲染为 null");
        CHECK(strstr(j, "\"selftest_exit\": null") != NULL,
              "未核对自检返回渲染为 null");
        strbuf_free(&s5);
    }

    /*
     * 情形 6：参数不可知（哨兵 Order）的失败。
     *
     * 失败次数不能因为拿不到请求参数就整条丢掉——那样失败总数会
     * 系统性偏小（真机重负载实测 65% 的入口帧被栈溢出丢弃）。
     * 但哨兵也不能进直方图，否则会凭空造出一个 Order 分布。
     */
    {
        struct strbuf s6;

        strbuf_init(&s6);
        page_fail_stats_init(&c.page_fail);
        c.page_fail.measured = 1;
        c.page_fail.attach_ok = 1;
        {
            struct km_page_fail_event ev;

            memset(&ev, 0, sizeof(ev));
            ev.timestamp_ns = 1000000000ULL;
            ev.order = KM_PAGE_FAIL_ORDER_UNKNOWN;
            ev.preferred_nid = -1;
            ev.pid = 7;
            ev.tid = 8;
            page_fail_stats_on_event(&c.page_fail, &ev);
        }
        CHECK(c.page_fail.total == 1, "参数不可知的失败仍计入总数");
        CHECK(c.page_fail.unattributed == 1, "参数不可知的失败单独计数");
        CHECK(c.page_fail.samples_kept == 0, "参数不可知的失败不进样本环");

        CHECK(report_render_section(&c, REPORT_SECTION_PAGE_FAIL, &s6) == 0,
              "参数不可知时按节渲染成功");
        j = strbuf_cstr(&s6);
        CHECK(strstr(j, "\"total\": 1") != NULL,
              "总数含参数不可知的失败");
        CHECK(strstr(j, "\"unattributed_failures\": 1") != NULL,
              "参数缺失次数显式给出");
        CHECK(strstr(j, "\"empty\": true") != NULL,
              "参数不可知的失败不污染 Order 直方图");
        {
            char expect[40];

            snprintf(expect, sizeof(expect), "\"stack_depth\": %d",
                     KM_PAGE_FAIL_DEPTH);
            CHECK(strstr(j, expect) != NULL,
                  "诊断里给出栈深，与 BPF 侧同一常量");
        }
        strbuf_free(&s6);
    }

    /*
     * 情形 7：合成注入模式。
     *
     * 开发机无法制造真实 Order 9 失败，只能靠探针内伪造来验证上报链路。
     * 三个要求：
     *   1. synthetic 标记为 true，且出现在 JSON 顶层；
     *   2. synthetic_injected 与 total 的关系可核对（差额 = 真实失败数）；
     *   3. 伪造事件仍然走完整的直方图/样本路径，否则"链路验证"名不副实。
     */
    {
        struct strbuf s7;

        strbuf_init(&s7);
        page_fail_stats_init(&c.page_fail);
        c.page_fail.measured = 1;
        c.page_fail.attach_ok = 1;
        c.page_fail.synthetic_mode = 1;
        {
            struct km_page_fail_event ev;

            memset(&ev, 0, sizeof(ev));
            ev.timestamp_ns = 1000000000ULL;
            ev.order = 9;
            ev.gfp_flags = 0x24200caULL;
            ev.preferred_nid = 0;
            ev.pid = 42;
            ev.tid = 43;
            page_fail_stats_on_event(&c.page_fail, &ev);
        }
        c.page_fail.synthetic_injected = 1;

        CHECK(report_render_section(&c, REPORT_SECTION_PAGE_FAIL, &s7) == 0,
              "合成模式按节渲染成功");
        j = strbuf_cstr(&s7);
        CHECK(strstr(j, "\"synthetic\": true") != NULL,
              "顶层显式标记 synthetic=true");
        CHECK(strstr(j, "\"synthetic_injected\": 1") != NULL,
              "合成注入次数可见");
        CHECK(strstr(j, "\"total\": 1") != NULL, "合成事件计入总数");
        CHECK(strstr(j, "\"9\": 1") != NULL, "合成事件进入 Order 9 直方图");
        CHECK(strstr(j, "\"samples_kept\": 1") != NULL,
              "合成事件进入样本环（验证的是完整链路）");
        CHECK(c.page_fail.total - c.page_fail.synthetic_injected == 0,
              "total 与 synthetic_injected 的差额即真实失败数");
        strbuf_free(&s7);
    }

    strbuf_free(&sb);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 8 单元测试（JSON 报告）\n");
    printf("=================================================\n\n");

    test_structure_complete();
    test_json_escaping();
    test_no_nan_inf();
    test_undefined_vs_zero();
    test_fingerprint_total();
    test_null_fingerprint_pointer();
    test_excluded_fingerprints();
    test_rules_arrays();
    test_brace_balance();
    test_null_context();
    test_write_failure_reason();
    test_write_success();
    test_section_render();
    test_buddy_frames();
    test_buddy_migrate_json();
    test_window_series();
    test_missing_field_not_zero();
    test_window_missing_fields();
    test_window_total_seconds();
    test_page_fail_json();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
