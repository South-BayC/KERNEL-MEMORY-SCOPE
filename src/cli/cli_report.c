/*
 * cli_report.c - report / analyze 子命令（从会话文件生成报告）
 *
 * 设计依据：设计文档 V1.1 §18.1（CLI 建议）、§18.4（报告结构）、
 *           §18.3（会话内容）
 *
 * 设计要点
 * ========
 * 这两个命令不触碰内核，只读会话文件。因此：
 *   - 不需要 root
 *   - 可以在任何机器上分析从目标设备拷来的会话
 *   这正是会话持久化的核心价值：采集与分析解耦。
 *
 * report 与 analyze 的分工
 * ======================
 *   report  : 忠实重放会话内容，按 §18.4 的 12 段结构输出。
 *             不做新的判断，只呈现已保存的结论。
 *   analyze : 对会话数据做进一步解读，输出可操作的判读与下一步建议。
 *
 * 为什么必须分开：
 *   report 的输出要能作为"原始记录"被引用（比如贴到 issue 里），
 *   所以它不能掺入事后的新推断——那会让记录失去客观性。
 *   analyze 则明确是"我的解读"，允许加入基于会话数据的推理。
 */
#include "cli.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "capability.h"
#include "fsutil.h"
#include "json.h"
#include "json_scan.h"
#include "page_fail.h"
#include "session.h"
#include "session_diff.h"
#include "strbuf.h"

/*
 * 会话目录下各文件的固定名字（与 report_section_filename 保持一致）。
 *
 * 顺序即 files[] 的下标，因此下面用枚举给出每个文件的具名位置：
 * 硬编码 files[6]/files[10] 这类下标一旦漏改就会越界，
 * 编译器只能给警告而不是错误（实测已发生过一次 files[10] 越界）。
 */
static const char *const k_session_files[] = {
    "config.json", "stats.json",  "ledger.json", "windows.json",
    "buddy.json",  "stacks.json", "quality.json", "rules.json",
    "perf.json",   "capability.json", "page_fail.json",
};

/* 文件数与 files[] 容量共用同一个常量，禁止各处各写一遍 */
#define KM_SESSION_FILE_COUNT \
    (sizeof(k_session_files) / sizeof(k_session_files[0]))

/* 具名下标。顺序必须与 k_session_files[] 严格一致，由编译期断言保证。 */
enum session_file_index {
    SF_CONFIG = 0,
    SF_STATS,
    SF_LEDGER,
    SF_WINDOWS,
    SF_BUDDY,
    SF_STACKS,
    SF_QUALITY,
    SF_RULES,
    SF_PERF,
    SF_CAPABILITY,
    SF_PAGE_FAIL
};

/*
 * 编译期断言：具名下标必须与 k_session_files 的实际长度一致。
 * 少写一个枚举值或多加一个文件都会在这里报错，而不是运行期越界。
 */
typedef char km_assert_session_file_count[
    (KM_SESSION_FILE_COUNT == (SF_PAGE_FAIL + 1)) ? 1 : -1];

static void usage_report(void)
{
    fprintf(stderr,
            "用法:\n"
            "  kmscope report --session <会话目录> [--format text|json]\n"
            "  kmscope analyze --session <会话目录>\n"
            "  kmscope diff --a <会话目录A> --b <会话目录B>\n"
            "               [--format text|json] [--out <路径>]\n"
            "\n"
            "说明:\n"
            "  这些命令都只读取会话文件，不需要 root，也不接触内核。\n"
            "  --format text  按设计文档 §18.4 的 12 段结构输出（默认）\n"
            "  --format json  输出合并后的完整 JSON\n"
            "  diff 对比两次会话的账本与指纹指标，A 为基线、B 为对照。\n"
            "  diff 只做数值对比，不做因果判断。\n"
            "\n"
            "会话目录通常形如 sessions/20261122-153045-1234-5678\n"
            "用 kmscope start 采集后会在结尾提示路径。\n");
}

/* ------------------------------------------------------------------ */
/* 值提取辅助                                                          */
/* ------------------------------------------------------------------ */

/*
 * 会话文件的键名固定、结构扁平，用 json_scan 的扫描器即可。
 * 这里保留薄封装，是因为本文件里调用点很多，改名会放大 diff，
 * 而真正的解析逻辑已经收敛到 src/util/json_scan.c 一处。
 *
 * 需要遍历数组（如 quality.reasons、rules.findings）时仍用 json.h 解析器。
 */
static int lookup_u64(const char *json, const char *key, uint64_t *out)
{
    return json_scan_u64(json, key, out);
}

static int lookup_str(const char *json, const char *key, char *out,
                      size_t outlen)
{
    return json_scan_str(json, key, out, outlen);
}

/* 读取会话目录下的一个文件；不存在返回 NULL */
static char *load_file(const struct km_session_reader *r, const char *name)
{
    return session_reader_read_file(r, name, NULL);
}

/* ------------------------------------------------------------------ */
/* report --format text                                                */
/* ------------------------------------------------------------------ */

static void print_separator(void)
{
    printf("==================================================\n");
}

/* 前置声明：定义在 report_overview 之后 */
static void report_target_sources(uint32_t sources);

/* §18.4 第 1-4 段：概览 / 目标系统 / 能力 / 数据源 */
static void report_overview(const struct km_session_reader *r)
{
    const struct session_meta *m = session_reader_meta(r);

    printf("\n会话概览\n");
    print_separator();
    if (!m) {
        printf("  （元数据不可用）\n");
        return;
    }

    printf("  会话 ID             : %s\n", m->session_id);
    printf("  创建时间 (UTC)      : %s\n", m->created_at_utc);
    printf("  结束时间 (UTC)      : %s\n",
           m->finished_at_utc[0] ? m->finished_at_utc : "（未正常结束）");
    printf("  工具版本            : %s (schema %d)\n", m->tool_version,
           m->schema_version);
    /*
     * 三个时长必须分开显示：
     *   - 只写"观测时长"会让用户以为 --duration=30 就该显示 30；
     *   - 实际进程时长还包含启动（探测/加载/attach）与收尾。
     */
    printf("  运行时长 / 采集 / 事件跨度: %.2f / %.2f / %.2f 秒\n",
           m->wall_seconds, m->collect_seconds, m->event_span_seconds);

    printf("\n目标系统\n");
    print_separator();
    printf("  内核版本            : %s\n", m->kernel_release);
    printf("  架构                : %s\n", m->arch);
    printf("  主机名              : %s\n", m->hostname);
    printf("  CPU 数 / 页大小     : %llu / %llu\n",
           (unsigned long long)m->cpu_count,
           (unsigned long long)m->page_size);
}

/* 打印实际启用的数据源，并提示能力边界 */
static void report_target_sources(uint32_t sources)
{
    char names[128];

    session_sources_text(sources, names, sizeof(names));

    printf("\n实际启用的数据源\n");
    print_separator();
    printf("  %s\n", names);

    if (!(sources & KM_SESSION_SRC_HEAP)) {
        printf("  ! 未启用 Heap 采集：本会话不具备对象级生命周期观测能力，\n");
        printf("    不能对「内存泄漏」「分配热点」下任何结论。\n");
    }
    if (!(sources & KM_SESSION_SRC_BUDDY)) {
        printf("  ! 未启用 Buddy 采集：本会话没有页面级碎片化数据。\n");
    }
    if (!(sources & KM_SESSION_SRC_STACKS)) {
        printf("  - 未采集调用栈：无法按分配路径定位内存来源。\n");
    }
    if (sources == 0) {
        printf("  ! 没有任何数据源被启用——本会话无有效观测数据。\n");
    }
}

/*
 * §18.4 第 3 段：能力矩阵。
 *
 * 为什么从 capability.json 再渲染，而不是重新探测：
 *   report 只读会话文件，不接触内核。会话里的 capability.json
 *   就是"采集启动时这台机器支持什么"的快照，必须原样呈现。
 */
static void report_capability(const char *json)
{
    struct strbuf sb;

    printf("\n能力矩阵（采集启动时的探测结果）\n");
    print_separator();

    if (!json) {
        printf("  （capability.json 缺失：本会话未保存能力探测结果）\n");
        printf("  提示：只有 kmscope start 采集的会话才包含该文件。\n");
        return;
    }

    strbuf_init(&sb);
    if (capability_render_matrix_from_json(json, &sb) != KM_OK) {
        printf("  （capability.json 解析失败，无法展示）\n");
        strbuf_free(&sb);
        return;
    }

    fputs(strbuf_cstr(&sb), stdout);
    strbuf_free(&sb);
}

static void report_stats(const char *json, int heap_on)
{
    uint64_t v;
    char src[64];

    printf("\n采集统计（分层，不可合并解读）\n");
    print_separator();

    if (!json) {
        printf("  （stats.json 缺失）\n");
        return;
    }

    /*
     * 路线 B：Heap 未启用时全 0 的计数是「未采集」，不是「采集到空数据」。
     * 继续逐项打印会被误读为一次干净的空会话。
     */
    if (!heap_on) {
        printf("  Heap 采集未启用：以下 Heap 计数不适用（不是采集到了空数据），\n");
        printf("  页面级观测请见 Buddy 段。\n");
        return;
    }

    printf("内核侧\n");
    if (lookup_u64(json, "submit_fail", &v) == 0)
        printf("  kernel_submit_fail_count   : %llu\n",
               (unsigned long long)v);
    lookup_str(json, "submit_fail_readable", src, sizeof(src));

    printf("传输层\n");
    if (lookup_u64(json, "ringbuf_consumed", &v) == 0)
        printf("  ringbuf_consumer_event     : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "malformed_event", &v) == 0)
        printf("  malformed_event_count      : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "unknown_type", &v) == 0)
        printf("  unknown_type_count         : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "null_addr_free", &v) == 0)
        printf("  null_addr_free (kfree(NULL)): %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "free_from_kfree", &v) == 0)
        printf("  free_from_kfree            : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "free_from_cache_free", &v) == 0)
        printf("  free_from_cache_free       : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "free_from_bulk_free", &v) == 0)
        printf("  free_from_bulk_free        : %llu\n",
               (unsigned long long)v);
    /*
     * 旧会话没有这个字段：lookup 失败就跳过，不报 0，
     * 避免把"当时没采集"显示成"采集到了 0 条"。
     */
    if (lookup_u64(json, "free_from_kfree_rcu", &v) == 0)
        printf("  free_from_kfree_rcu        : %llu\n",
               (unsigned long long)v);

    printf("用户态\n");
    if (lookup_u64(json, "queue_drop", &v) == 0)
        printf("  userspace_queue_drop_count : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "enqueued", &v) == 0)
        printf("  enqueued                   : %llu\n",
               (unsigned long long)v);

    /*
     * 丢弃与 duplicate_alloc 的因果链必须写明。
     * free 事件被丢弃后，地址复用无法配对，就会被计入 duplicate_alloc；
     * 不说明的话，使用者会把"环境缓冲不足"误读成"账本逻辑缺陷"，
     * 进而用这一轮的 duplicate 数去质疑去重逻辑。
     */
    {
        uint64_t submit_fail = 0;
        uint64_t queue_drop = 0;
        int have_sf = lookup_u64(json, "submit_fail", &submit_fail) == 0;
        int have_qd = lookup_u64(json, "queue_drop", &queue_drop) == 0;

        if ((have_sf && submit_fail > 0) || (have_qd && queue_drop > 0))
            printf("\n  ! 本轮存在事件丢弃（内核提交失败 %llu / 队列丢弃 %llu）\n"
                   "    free 事件缺失会使地址复用无法配对，duplicate_alloc 可能被高估；\n"
                   "    该轮数据不宜用于判定泄漏。建议加大 --ring-buffer 与 --queue 重跑。\n",
                   (unsigned long long)submit_fail,
                   (unsigned long long)queue_drop);
    }
}

static void report_ledger(const char *json, int heap_on)
{
    uint64_t v;
    uint64_t actual = 0;
    uint64_t expected = 0;
    int has_invariant = 0;

    printf("\nObject Ledger 账本统计\n");
    print_separator();

    if (!json) {
        printf("  （ledger.json 缺失）\n");
        return;
    }

    if (!heap_on) {
        printf("  Heap 采集未启用：本会话没有对象级账本数据（§4.4 路线 B）。\n");
        return;
    }

    printf("账本基础\n");
    if (lookup_u64(json, "alloc_events", &v) == 0)
        printf("  事件计数 alloc / free      : %llu", (unsigned long long)v);
    if (lookup_u64(json, "free_events", &v) == 0)
        printf(" / %llu", (unsigned long long)v);
    printf("\n");

    if (lookup_u64(json, "active_objects", &v) == 0)
        printf("  活动对象（会话结束时）     : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "active_bytes", &v) == 0)
        printf("  活动字节（会话结束时）     : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "peak_active_objects", &v) == 0)
        printf("  峰值活动对象               : %llu\n",
               (unsigned long long)v);

    printf("\n账本异常（全部必须向外报告，不得隐藏）\n");
    if (lookup_u64(json, "duplicate_alloc", &v) == 0)
        printf("  duplicate_alloc（重复分配）: %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "double_emit_dropped", &v) == 0 && v > 0)
        printf("  double_emit_dropped（大对象重投递去重）: %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "unmatched_free", &v) == 0)
        printf("  unmatched_free（未匹配释放）: %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "address_reuse", &v) == 0)
        printf("  address_reuse（地址复用）  : %llu\n",
               (unsigned long long)v);
    if (lookup_u64(json, "capacity_exceeded", &v) == 0)
        printf("  capacity_exceeded（超容量）: %llu\n",
               (unsigned long long)v);

    /* 自洽性自检：会话保存时已算好，这里只呈现 */
    if (lookup_u64(json, "actual_bytes", &actual) == 0 &&
        lookup_u64(json, "expected_bytes", &expected) == 0)
        has_invariant = 1;

    if (has_invariant) {
        printf("\n自洽性自检\n");
        printf("  不变式: 活动字节 == 累计分配 - 累计释放\n");
        printf("    实际活动字节      : %llu\n", (unsigned long long)actual);
        printf("    累计分配 - 释放   : %llu\n",
               (unsigned long long)expected);
        if (actual == expected)
            printf("  ✓ 不变式成立，字节账目自洽\n");
        else
            printf("  ✗ 不变式不成立！差额 %lld —— 账本内部错误，"
                   "相关结论均不可信\n",
                   (long long)actual - (long long)expected);
    }
}

/*
 * 会话文件是 {"schema_version","section","<节名>": {...}} 的包装结构，
 * 真正的内容在 <节名> 对象里。报告段要遍历数组时必须先取出它，
 * 否则在文档根上找 "frames"/"fingerprints" 永远找不到——
 * 那会静默退化成"没有数据"，比报错更难发现。
 *
 * 若文件不是包装结构（例如有人手工放了裸对象），退回根节点。
 */
static const struct json_node *section_body(const struct json_node *root,
                                           const char *name)
{
    const struct json_node *body = json_member(root, name);

    return body ? body : root;
}

/*
 * 把 JSON 无符号值格式化为字符串；字段缺失（或为 null）时填入 "—"。
 *
 * 为什么需要它：报告里大量使用 json_uint(node, 0) 读字段。
 * 当 node 为 NULL（旧会话没有该字段）时返回 0，于是"未记录"被渲染成"0"——
 * 这与"测得 0"是两回事，在趋势表里会造成误读。
 *
 * 返回 1 表示有值，0 表示缺失（已写入 "—"）。
 */
static int fmt_u64_or_dash(const struct json_node *n, char *out, size_t outlen)
{
    if (!out || outlen == 0)
        return 0;

    if (!n || n->type != JSON_NUMBER) {
        snprintf(out, outlen, "—");
        return 0;
    }

    snprintf(out, outlen, "%llu", (unsigned long long)json_uint(n, 0));
    return 1;
}

/*
 * §18.4 第 6 段补充：逐窗口趋势（§14.3）。
 *
 * 为什么单独成段而不是塞进 Heap 统计：
 *   窗口趋势回答的是"怎么变的"，统计段回答的是"一共多少"。
 *   混在一起，读者容易把末窗口值当成全程代表。
 */
static void report_windows(const char *json, int heap_on)
{
    struct json_doc doc;
    const struct json_node *root;
    const struct json_node *series;
    size_t n;
    size_t i;
    uint64_t skipped = 0;
    uint64_t count = 0;
    uint64_t gaps = 0;

    printf("\n逐窗口趋势\n");
    print_separator();

    if (!json) {
        printf("  （windows.json 缺失）\n");
        return;
    }

    if (json_parse(&doc, json, strlen(json)) != 0) {
        printf("  （windows.json 解析失败）\n");
        return;
    }

    root = section_body(json_root(&doc), "windows");
    series = json_member(root, "series");
    n = json_array_size(series);
    lookup_u64(json, "skipped_earlier", &skipped);
    lookup_u64(json, "count", &count);
    lookup_u64(json, "observation_gaps", &gaps);

    if (skipped > 0)
        printf("  注意: 已丢弃最早 %llu 个窗口，下表只覆盖最近的窗口\n",
               (unsigned long long)skipped);

    /*
     * 观测空洞必须显式说明。它表示"这段时间没有任何窗口记录"，
     * 原因是事件时间戳跳跃（突发/消费滞后），不是"窗口被挤掉"。
     * 不说清的话，读者会把 count 当成"全程覆盖"，把增长趋势
     * 读成连续观测的结果——而中间其实有从未采样的时间段。
     */
    if (gaps > 0) {
        printf("  注意: 有 %llu 个窗口未被逐窗口观测（事件时间戳跳跃），\n"
               "        这些窗口内的事件计数已并入其后一个窗口。\n",
               (unsigned long long)gaps);
    }

    if (n == 0) {
        /*
         * 三种情况必须分开说，不能混成一句"没有窗口数据"：
         *   1. 会话确实有窗口，但旧版本没保存序列 -> 数据在，只是没落盘
         *   2. 会话有窗口且全部被丢弃   -> 只有计数，序列为空
         *   3. 会话真的没有窗口         -> 观测时长不足一个窗口
         * 用 skipped 判断会错：旧会话 skipped=0 但 count=17，
         * 会被误报成"观测时长不足一个窗口"，这是对一份正常会话的错误结论。
         */
        if (count > 0)
            printf("  （该会话记录了 %llu 个窗口，但未保存逐窗口序列："
                   "旧版本采集）\n",
                   (unsigned long long)count);
        else if (skipped > 0)
            printf("  （窗口序列已全部被丢弃，只剩计数）\n");
        else if (!heap_on)
            printf("  （Heap 采集未启用，本会话不产生逐窗口数据）\n");
        else
            printf("  （没有窗口数据：观测时长不足一个窗口）\n");
        json_destroy(&doc);
        return;
    }

    {
        uint64_t spw = 0;

        lookup_u64(json, "seconds_per_window", &spw);

        if (n >= 2 && spw > 0) {
            uint64_t prev_end =
                json_uint(json_member(json_array_at(series, n - 2),
                                      "end_ns"),
                          0);
            uint64_t last_end =
                json_uint(json_member(json_array_at(series, n - 1),
                                      "end_ns"),
                          0);
            uint64_t first_end =
                json_uint(json_member(json_array_at(series, 0), "end_ns"),
                          0);
            uint64_t tail_ns = (last_end > prev_end) ? last_end - prev_end : 0;
            uint64_t full_ns = spw * 1000000000ULL;
            uint64_t covered = spw;

            if (last_end > first_end)
                covered = spw + (last_end - first_end) / 1000000000ULL;

            printf("  共 %zu 个窗口，覆盖约 %llu 秒", n,
                   (unsigned long long)covered);
            /*
             * 末窗口是"补记的不完整窗口"，其跨度小于一个完整窗口。
             * 必须标注，否则读者会把"8 个窗口"直接读成 40 秒，
             * 与账本记录的观测跨度（如 39.0 秒）矛盾。
             */
            if (tail_ns > 0 && tail_ns + full_ns / 100 < full_ns)
                printf("（末窗口不完整）");
            printf("\n");
        } else if (n == 1) {
            printf("  共 1 个窗口\n");
        }
    }

    printf("  %-4s %-14s %-10s %-10s %-12s %-10s %s\n",
           "#", "活动对象", "本窗 alloc", "本窗 free", "活动字节",
           "指纹字节", "质量");
    printf("  ------------------------------------------------------------"
           "----------------\n");

    for (i = 0; i < n; i++) {
        const struct json_node *w = json_array_at(series, i);
        const char *q =
            json_string(json_member(w, "quality_state"), "?");
        /*
         * 序列里的字段可能来自不同版本：旧版本没有 series，
         * 而 series 内部字段也在演进（alloc/free 是后加的）。
         * 用 0 兜底会把"未记录"显示成"本窗分配 0 次"，
         * 与相邻窗口的 nonzero 值放在一起会误导读者以为是空窗。
         *
         * 统一做法：缺失字段显示 "—"，且不参与首末对比计算。
         */
        char alloc_s[24];
        char free_s[24];
        char fp_s[24];

        /*
         * fmt_u64_or_dash 在缺失时写入 "—"，有值时写入数字。
         * 不要清空它的输出：清成空串会让"这一列缺失"变成"这一列空白"，
         * 读者无法判断是格式化失败还是数据没有。
         */
        (void)fmt_u64_or_dash(json_member(w, "alloc"), alloc_s,
                              sizeof(alloc_s));
        (void)fmt_u64_or_dash(json_member(w, "free"), free_s,
                              sizeof(free_s));
        (void)fmt_u64_or_dash(json_member(w, "fp_active_bytes_total"), fp_s,
                              sizeof(fp_s));

        printf("  %-4zu %-14llu %-10s %-10s %-12llu %-10s %s\n",
               i + 1,
               (unsigned long long)json_uint(
                   json_member(w, "active_objects"), 0),
               alloc_s, free_s,
               (unsigned long long)json_uint(
                   json_member(w, "active_bytes"), 0),
               fp_s, q);
    }

    /*
     * 首末对比与"是否持续增长"的提示。
     *
     * 这里只陈述事实（首末差、增长窗口数），不给"泄漏"结论——
     * 那是规则引擎的职责，且需要质量门槛（§16.3）。
     */
    {
        uint64_t first =
            json_uint(json_member(json_array_at(series, 0),
                                  "active_objects"),
                      0);
        uint64_t last =
            json_uint(json_member(json_array_at(series, n - 1),
                                  "active_objects"),
                      0);
        size_t grow_steps = 0;

        for (i = 1; i < n; i++) {
            uint64_t prev = json_uint(
                json_member(json_array_at(series, i - 1),
                            "active_objects"),
                0);
            uint64_t cur = json_uint(
                json_member(json_array_at(series, i), "active_objects"),
                0);

            if (cur > prev)
                grow_steps++;
        }

        if (last >= first)
            printf("\n  活动对象: 首窗 %llu → 末窗 %llu（+%llu）\n",
                   (unsigned long long)first, (unsigned long long)last,
                   (unsigned long long)(last - first));
        else
            printf("\n  活动对象: 首窗 %llu → 末窗 %llu（-%llu）\n",
                   (unsigned long long)first, (unsigned long long)last,
                   (unsigned long long)(first - last));
        printf("  其中 %zu / %zu 个相邻窗口对为增长\n", grow_steps,
               n - 1);
        printf("  说明: 增长不等于泄漏；判定需工作负载结束后不回落 + "
               "数据质量足够（§10.7）\n");
    }

    json_destroy(&doc);
}

/*
 * §18.4 第 7 段：分配路径热点。
 *
 * 只呈现会话里已保存的前 N 条指纹，不做重新排序——
 * 排序口径在采集时就固定了（按活动字节降序），报告必须与之一致。
 */
static void report_stacks(const char *json)
{
    struct json_doc doc;
    const struct json_node *root;

    printf("\n分配路径热点\n");
    print_separator();

    if (!json) {
        printf("  （stacks.json 缺失：本会话未启用调用栈采集）\n");
        return;
    }

    if (json_parse(&doc, json, strlen(json)) != 0) {
        printf("  （stacks.json 解析失败）\n");
        return;
    }

    root = section_body(json_root(&doc), "stacks");

    {
        int enabled = 1; /* 字段缺失时按"已启用"处理，兼容旧会话 */
        uint64_t total = 0;
        uint64_t listed = 0;
        uint64_t obj_total = 0;
        uint64_t byte_total = 0;
        uint64_t overflow = 0;

        /*
         * enabled 默认 1：旧会话没有该字段，此时不能当成 false——
         * 那会把"有数据但没写标志"误报成"未启用栈采集"。
         * json_scan_bool 只在成功时写入，失败时保持默认值。
         */
        (void)json_scan_bool(json, "enabled", &enabled);
        lookup_u64(json, "fingerprint_total", &total);
        lookup_u64(json, "active_objects_total", &obj_total);
        lookup_u64(json, "active_bytes_total", &byte_total);
        lookup_u64(json, "overflow_alloc_events", &overflow);

        if (!enabled) {
            printf("  未启用调用栈采集（--stacks），无法按分配路径定位。\n");
            printf("  ! 这限制了「分配热点」「泄漏来源」类结论的适用范围。\n");
            json_destroy(&doc);
            return;
        }

        printf("  分配路径总数        : %llu\n", (unsigned long long)total);
        printf("  活动对象 / 字节合计 : %llu / %llu\n",
               (unsigned long long)obj_total,
               (unsigned long long)byte_total);
        if (overflow > 0) {
            printf("  ! 有 %llu 个分配事件因路径数达上限未入账，"
                   "以下摘要不覆盖这部分对象\n",
                   (unsigned long long)overflow);
        }

        {
            const struct json_node *fps =
                json_member(root, "fingerprints");
            size_t nfps = json_array_size(fps);

            if (nfps == 0) {
                /*
                 * total > 0 但摘要为空：说明采集时确实有指纹，
                 * 只是没有写进这个摘要（旧版本，或全部被上限截断）。
                 * 报"无指纹记录"会与上面的"分配路径总数 82"直接矛盾。
                 */
                if (total > 0)
                    printf("  （该会话记录了 %llu 条分配路径，"
                           "但摘要为空：可能为旧版本采集）\n",
                           (unsigned long long)total);
                else
                    printf("  （无指纹记录：所有分配都未取到调用栈）\n");
            } else {
                size_t fi;

                printf("\n  按活动字节降序（前 %zu 条）\n", nfps);
                for (fi = 0; fi < nfps; fi++) {
                    const struct json_node *f = json_array_at(fps, fi);
                    const char *stack =
                        json_string(json_member(f, "stack"), "");
                    uint64_t objs =
                        json_uint(json_member(f, "active_objects"), 0);
                    uint64_t bytes =
                        json_uint(json_member(f, "active_bytes"), 0);
                    const struct json_node *acn =
                        json_member(f, "alloc_count");
                    const struct json_node *fcn =
                        json_member(f, "free_count");
                    int has_counts = (acn != NULL && fcn != NULL);
                    uint64_t alloc_cnt = json_uint(acn, 0);
                    uint64_t free_cnt = json_uint(fcn, 0);
                    /*
                     * 累计分配字节必须区分"没有这个字段"与"值就是 0"。
                     *
                     * 旧会话没有 total_allocated_bytes；若用 json_uint(...,0)
                     * 就会打印"分配 240 次，累计分配 0 字节"——
                     * 两个数字互相矛盾，读者会以为统计坏了。
                     * 这是"缺失被伪装成 0"的第 4 次复发，必须根治。
                     */
                    const struct json_node *ab_node =
                        json_member(f, "total_allocated_bytes");
                    int has_alloc_bytes = (ab_node != NULL);
                    uint64_t alloc_bytes =
                        json_uint(ab_node, 0);
                    const struct json_node *ex =
                        json_member(f, "excluded");
                    int excluded = ex ? json_bool_lenient(ex, 0) : 0;

                    printf("\n  #%zu  活动 %llu 对象 / %llu 字节%s\n",
                           fi + 1, (unsigned long long)objs,
                           (unsigned long long)bytes,
                           excluded ? "  [已被 --exclude 过滤]" : "");

                    /*
                     * 生命周期与解析质量必须逐条给出：
                     * 只看"活动字节"无法区分"数量少但单个大"与
                     * "数量多但单个小"，也无法判断这条路径的栈是否可信。
                     */
                    /*
                     * 分配/释放次数与累计字节都要区分"没有这个字段"与"值就是 0"。
                     * 旧会话缺少字段时若按 0 打印，会出现"分配 0 次 / 释放 0 次，
                     * 活动 240 对象"这种自相矛盾的输出（check_session_compat
                     * 专门盯这一类问题）。
                     */
                    if (has_counts)
                        printf("      分配 %llu 次 / 释放 %llu 次",
                               (unsigned long long)alloc_cnt,
                               (unsigned long long)free_cnt);
                    else
                        printf("      分配/释放次数 未记录（旧版本会话）");

                    if (has_alloc_bytes)
                        printf("，累计分配 %llu 字节\n",
                               (unsigned long long)alloc_bytes);
                    else
                        printf("，累计分配 未记录（旧版本会话）\n");

                    {
                        const struct json_node *wg =
                            json_member(f, "window_growth");
                        const struct json_node *sr =
                            json_member(f, "symbolization_rate");

                        /*
                         * 三种"没有数值"的原因必须分开：
                         *   字段不存在      -> 旧版本会话，根本没记录过
                         *   值为 null       -> 记录了，但本次无定义
                         *   有数值          -> 正常
                         * 把"字段不存在"说成"只在单窗口内出现"是编造原因。
                         */
                        if (!wg)
                            printf("      窗口增长 未记录"
                                   "（旧版本会话，无此字段）\n");
                        else if (wg->type == JSON_NUMBER)
                            printf("      窗口增长 %lld 字节\n",
                                   (long long)json_int(wg, 0));
                        else
                            printf("      窗口增长 无定义"
                                   "（只观测到一个窗口，无法计算变化）\n");

                        if (!sr)
                            printf("      符号解析率 未记录"
                                   "（旧版本会话，无此字段）\n");
                        else if (sr->type == JSON_NUMBER)
                            printf("      符号解析率 %.1f%%\n",
                                   json_number(sr, 0.0));
                        else
                            printf("      符号解析率 无定义"
                                   "（无可用栈帧或符号表未加载）\n");
                    }

                    if (stack[0])
                        printf("      %s\n", stack);
                    else
                        printf("      （无调用栈：该分配未取到栈）\n");
                }
                listed = (uint64_t)nfps;
            }
        }

        /*
         * 覆盖率必须显式给出：只列前 10 条而不说覆盖多少，
         * 会让读者以为这就是全部。
         */
        if (total > listed && byte_total > 0) {
            printf("\n  说明: 摘要列出 %llu / %llu 条路径；"
                   "未列出的路径仍计入上面的字节合计。\n",
                   (unsigned long long)listed, (unsigned long long)total);
        }
    }

    json_destroy(&doc);
}

/*
 * §18.4 第 8 段：Buddy 趋势。
 *
 * 从会话里的原始 frames 重算首末帧对比，而不是复述 risk 段——
 * 这样报告中的数字可以被任何人用 buddy.json 独立验证。
 */
/* 在 zones 数组中按 Node/Zone 名查找 */
static const struct json_node *find_zone_node(const struct json_node *zones,
                                              const char *node,
                                              const char *zone)
{
    size_t i;

    for (i = 0; i < json_array_size(zones); i++) {
        const struct json_node *z = json_array_at(zones, i);

        if (strcmp(json_string(json_member(z, "node"), ""), node) == 0 &&
            strcmp(json_string(json_member(z, "zone"), ""), zone) == 0)
            return z;
    }
    return NULL;
}

/* 在 types 数组中按名称查找 */
static const struct json_node *find_type_node(const struct json_node *zone,
                                              const char *type)
{
    const struct json_node *types = json_member(zone, "types");
    size_t i;

    for (i = 0; i < json_array_size(types); i++) {
        const struct json_node *t = json_array_at(types, i);

        if (strcmp(json_string(json_member(t, "type"), ""), type) == 0)
            return t;
    }
    return NULL;
}

/*
 * 迁移类型 Order>=N 的首末对比（§12.5）。
 *
 * 回答 buddyinfo 回答不了的问题：高阶块减少时，是哪种迁移类型在减少。
 * 例如 Movable 大块充足但 Unmovable 持续减少，说明碎片化与分配类型
 * 不匹配，而不是"整个系统没有大块"。
 *
 * 只做首末对比，原因与逐 Order 表相同：中间帧抖动无法用一张表表达。
 */
static void report_buddy_migrate(const struct json_node *root)
{
    const struct json_node *m = json_member(root, "migrate_types");
    const struct json_node *first;
    const struct json_node *last;
    const struct json_node *zones;
    uint64_t samples;
    int available;

    printf("\n  迁移类型 Order>=4\n");

    if (!m) {
        printf("    （该会话未记录迁移类型汇总；"
               "旧版本采集或 Buddy 未启用）\n");
        return;
    }

    available = json_bool_lenient(json_member(m, "available"), 0);
    samples = json_uint(json_member(m, "sample_count"), 0);

    if (!available) {
        const char *err = json_string(json_member(m, "error"), "");

        printf("    不可用（%s）\n",
               err[0] ? err : "未知原因（未记录错误详情）");
        printf("    说明: 迁移类型分布需读取 /proc/pagetypeinfo，"
               "该文件通常仅 root 可读。\n");
        return;
    }

    printf("    采样次数: %llu\n", (unsigned long long)samples);
    printf("    口径    : Order >= %llu 的块数；等效页 = Σ N_k × 2^k\n",
           (unsigned long long)json_uint(json_member(m, "min_order"), 4));

    first = json_member(m, "first");
    last = json_member(m, "last");
    if (!first || !last) {
        printf("    （缺少首帧/末帧数据）\n");
        return;
    }

    if (!json_bool_lenient(json_member(first, "complete"), 0) ||
        !json_bool_lenient(json_member(last, "complete"), 0))
        printf("    ! 源 /proc/pagetypeinfo 不完整（可疑行或列数不符），"
               "数值可能缺失\n");

    if (samples < 2)
        printf("    单次采样：仅显示当前值，无法形成趋势。\n");
    else
        printf("    对比    : 首帧 → 末帧（共 %llu 次采样）\n",
               (unsigned long long)samples);

    zones = json_member(first, "zones");

    {
        size_t z;

        for (z = 0; z < json_array_size(zones); z++) {
            const struct json_node *zf = json_array_at(zones, z);
            const char *node = json_string(json_member(zf, "node"), "?");
            const char *zone = json_string(json_member(zf, "zone"), "?");
            const struct json_node *zl =
                find_zone_node(json_member(last, "zones"), node, zone);
            const struct json_node *types = json_member(zf, "types");
            char label[80];
            size_t t;

            snprintf(label, sizeof(label), "%s/%s", node, zone);

            if (!zl) {
                printf("    %-16s 末帧缺少该 Zone，不计算变化\n", label);
                continue;
            }

            for (t = 0; t < json_array_size(types); t++) {
                const struct json_node *tf = json_array_at(types, t);
                const char *type =
                    json_string(json_member(tf, "type"), "?");
                const struct json_node *tl = find_type_node(zl, type);
                const struct json_node *bfn =
                    json_member(tf, "free_blocks");
                const struct json_node *pfn =
                    json_member(tf, "free_pages");

                if (!tl) {
                    printf("    %-16s %-12s 末帧缺少该类型，不计算变化\n",
                           label, type);
                    continue;
                }

                {
                    const struct json_node *bln =
                        json_member(tl, "free_blocks");
                    const struct json_node *pln =
                        json_member(tl, "free_pages");
                    uint64_t bf;
                    uint64_t pf;
                    uint64_t bl;
                    uint64_t pl;

                    /*
                     * 旧会话（本功能上线前）没有 migrate_types，
                     * 理论上走不到这里；但字段级缺失仍要显式说明，
                     * 不能用 0 兜底把"未记录"渲染成"归零"。
                     */
                    if (!bfn || !pfn || !bln || !pln) {
                        printf("    %-16s %-12s 字段未记录（旧版本会话），"
                               "不计算变化\n", label, type);
                        continue;
                    }

                    bf = json_uint(bfn, 0);
                    pf = json_uint(pfn, 0);
                    bl = json_uint(bln, 0);
                    pl = json_uint(pln, 0);

                    printf("    %-16s %-12s 块 %llu → %llu (%+lld)"
                           "   页 %llu → %llu (%+lld)\n",
                           label, type, (unsigned long long)bf,
                           (unsigned long long)bl,
                           (long long)bl - (long long)bf,
                           (unsigned long long)pf,
                           (unsigned long long)pl,
                           (long long)pl - (long long)pf);
                }
            }
        }
    }

    printf("    判读边界: 迁移类型是分配策略分类，不是物理属性；\n"
           "              Movable 的空闲块不能被 Unmovable 请求直接使用（§12.5）。\n");
}

static void report_buddy(const char *json)
{
    struct json_doc doc;
    const struct json_node *root;
    const struct json_node *frames;
    size_t nf;
    int enabled = 1;
    uint64_t samples = 0;

    printf("\nBuddy 页面趋势\n");
    print_separator();

    if (!json) {
        printf("  （buddy.json 缺失）\n");
        return;
    }

    if (json_parse(&doc, json, strlen(json)) != 0) {
        printf("  （buddy.json 解析失败）\n");
        return;
    }

    root = section_body(json_root(&doc), "buddy");
    /* 字段缺失时保持默认 1，原因同 report_stacks */
    (void)json_scan_bool(json, "enabled", &enabled);
    lookup_u64(json, "sample_count", &samples);
    frames = json_member(root, "frames");
    nf = json_array_size(frames);

    if (!enabled) {
        printf("  本次采集未启用 Buddy 快照（collector.enable_buddy=false）。\n");
        json_destroy(&doc);
        return;
    }

    printf("  采样帧数            : %llu（已落盘 %zu 帧）\n",
           (unsigned long long)samples, nf);

    /* 迁移类型汇总不依赖 frames 数量，先独立输出（§12.5） */
    report_buddy_migrate(root);

    if (nf == 0) {
        /*
         * 有采样计数但没有帧数据：这是旧版本采集的会话
         * （当时 buddy.json 只存聚合结论）。
         * 必须明确说出来，否则读者会把"没有帧"误解为"没有采到"。
         */
        if (samples > 0)
            printf("  该会话未保存原始快照序列（旧版本采集，仅存聚合结论），\n"
                   "  因此无法用本命令重算趋势。\n");
        else
            printf("  本次采集没有产生任何帧（可能是 /proc/buddyinfo 不可读）。\n");

        /* 聚合结论仍可呈现，它是当时算好的 */
        {
            const struct json_node *risk = json_member(root, "risk");

            if (risk) {
                const char *level =
                    json_string(json_member(risk, "level"), "");

                printf("  当时的高阶页判定    : %s\n",
                       level[0] ? level : "（无）");
                printf("  注意: 这是聚合结论，无法用原始帧复核。\n");
            }
        }
        json_destroy(&doc);
        return;
    }

    if (nf < 2) {
        printf("  帧数不足 2，无法形成趋势；只能给出单帧状态。\n");
        json_destroy(&doc);
        return;
    }

    /*
     * 首末帧对比：按 Node/Zone 匹配，逐 Order 输出变化。
     *
     * 只比较两帧是刻意的：中间帧的抖动无法用一张表表达，
     * 而完整的逐帧数据已在 buddy.json 里，需要时可自行分析。
     */
    {
        const struct json_node *first = json_array_at(frames, 0);
        const struct json_node *last = json_array_at(frames, nf - 1);
        const struct json_node *zones;
        size_t nz;
        size_t z;

        printf("  对比区间            : 首帧 → 末帧（共 %zu 帧）\n", nf);
        printf("  说明                : 完整逐帧数据见 buddy.json 的 frames 数组\n");

        zones = json_member(first, "zones");
        nz = json_array_size(zones);

        for (z = 0; z < nz; z++) {
            const struct json_node *zf = json_array_at(zones, z);
            const char *node = json_string(json_member(zf, "node"), "?");
            const char *zone = json_string(json_member(zf, "zone"), "?");
            const struct json_node *bf = json_member(zf, "blocks");
            const struct json_node *blast = NULL;
            size_t bl;
            size_t k;

            /*
             * 在末帧里找同名 Zone。找不到时明确说明，
             * 而不是把差异当成 0（那会伪造"没有变化"）。
             */
            {
                const struct json_node *lz = json_member(last, "zones");
                size_t j;

                for (j = 0; j < json_array_size(lz); j++) {
                    const struct json_node *c = json_array_at(lz, j);

                    if (strcmp(json_string(json_member(c, "node"), ""),
                               node) == 0 &&
                        strcmp(json_string(json_member(c, "zone"), ""),
                               zone) == 0) {
                        blast = json_member(c, "blocks");
                        break;
                    }
                }
            }

            printf("\n  Node %s / Zone %s\n", node, zone);
            if (!blast) {
                printf("    末帧缺少该 Zone（可能被热插拔或解析失败），"
                       "不计算变化\n");
                continue;
            }

            bl = json_array_size(bf);

            /*
             * 末帧的 Order 数可能因内核配置或解析结果而少于首帧。
             * 越界的那部分不能当成 0——那会伪造"该 Order 已归零"。
             * 只比较两帧共有的 Order，并显式说明截断。
             */
            {
                size_t bll = json_array_size(blast);

                if (bll < bl) {
                    printf("    注意: 末帧只有 %zu 个 Order（首帧 %zu），"
                           "仅比较前 %zu 个\n", bll, bl, bll);
                    bl = bll;
                }
            }

            if (bl == 0) {
                printf("    （没有可比较的 Order 数据）\n");
                continue;
            }

            printf("    Order ");
            for (k = 0; k < bl; k++)
                printf("%4d", (int)k);
            printf("\n    首帧  ");
            for (k = 0; k < bl; k++)
                printf("%4llu",
                       (unsigned long long)json_uint(json_array_at(bf, k), 0));
            printf("\n    末帧  ");
            for (k = 0; k < bl; k++)
                printf("%4llu",
                       (unsigned long long)json_uint(
                           json_array_at(blast, k), 0));
            printf("\n    差值  ");
            for (k = 0; k < bl; k++) {
                long long a = (long long)json_uint(
                    json_array_at(bf, k), 0);
                long long b = (long long)json_uint(
                    json_array_at(blast, k), 0);

                printf("%+4lld", b - a);
            }
            printf("\n");
        }
    }

    /* 风险判定的结论与限制原样转述，不重新判定 */
    {
        const struct json_node *risk = json_member(root, "risk");
        const char *level = json_string(json_member(risk, "level"), "");
        const char *rationale =
            json_string(json_member(risk, "rationale"), "");
        const char *limitation =
            json_string(json_member(risk, "limitation"), "");

        printf("\n  高阶页风险判定      : %s\n", level[0] ? level : "（无）");
        if (rationale[0])
            printf("    依据: %s\n", rationale);
        if (limitation[0])
            printf("    限制: %s\n", limitation);
        printf("    说明: 这是统计趋势信号，不等于「分配失败已被证实」。\n");
    }

    json_destroy(&doc);
}

/*
 * §18.4 第 9 段：CMA 状态（若可用）。
 *
 * CMA 专项分析属 P2，本命令只转述会话里保存的探测结果，
 * 不推断 CMA 是否造成任何现象。
 */
static void report_page_fail(const char *json)
{
    struct json_doc doc;
    const struct json_node *root;

    printf("\n页面分配失败事件\n");
    print_separator();

    if (!json) {
        printf("  （page_fail.json 缺失）\n");
        return;
    }

    if (json_parse(&doc, json, strlen(json)) != 0) {
        printf("  （page_fail.json 解析失败）\n");
        return;
    }

    /*
     * 会话文件是 {schema_version, section, page_fail:{...}} 包装结构。
     * 节名与成员键名都是 page_fail（见 report_section_filename 的说明）。
     */
    root = section_body(json_root(&doc), "page_fail");

    {
        int measured = json_bool_lenient(json_member(root, "measured"), 0);
        int attach_ok = json_bool_lenient(json_member(root, "attach_ok"), 0);
        const char *symbol = json_string(json_member(root, "symbol"), "unknown");
        const struct json_node *diag = json_member(root, "diagnostics");
        const char *err = diag ? json_string(json_member(diag, "error"), "") : "";

        if (!measured) {
            /*
             * 未采集与"采集到 0 次"必须区分开（§16.3 同一原则）。
             * 这里绝不打印"失败 0 次"。
             */
            printf("  本次会话未采集页面分配失败事件。\n");
            if (err && err[0])
                printf("  原因: %s\n", err);
            else
                printf("  原因: 未启用 --page-fail"
                       "（collector.enable_page_fail=false）。\n");
            printf("  影响: 无法确认某个高阶/低阶分配是否真的失败，\n"
                   "        高阶页风险结论只能停留在「风险信号」（§12.5）。\n");
            json_destroy(&doc);
            return;
        }

        if (!attach_ok) {
            printf("  已配置采集，但探针未能附加。\n");
            if (err && err[0])
                printf("  原因: %s\n", err);
            json_destroy(&doc);
            return;
        }

        /*
         * 合成注入警告必须出现在任何数字之前：
         * 一旦读者先看到"失败 N 次"，再看到警告，很容易把 N 记住而忽略警告。
         */
        if (json_bool_lenient(json_member(root, "synthetic"), 0)) {
            const struct json_node *n_inj = NULL;

            if (diag)
                n_inj = json_member(diag, "synthetic_injected");

            printf("  ! 本次会话启用了合成失败注入（--inject-synthetic）。\n");
            printf("    这些失败由探针在观测侧伪造，内核中的分配实际是成功的。\n");
            printf("    结论只能用于证明\"记录与上报链路正确\"，\n");
            printf("    不能作为真实内核失败或碎片化因果的证据（§12.5）。\n");

            /*
             * 账目一致性：合成注入次数不可能大于失败总数。
             * 每条合成事件都会提交一条失败记录，所以注入数只能等于或小于
             * 失败总数；前者更大说明有记录在停止时没有落盘，
             * 差额不是"同期真实失败"，不能参与任何结论。
             *
             * 旧会话若缺该字段，不得按 0 解释：有 synthetic 标记却没有
             * 计数，说明会话本身不完整，应显式说明而不是输出一个数字。
             */
            if (!n_inj) {
                printf("  ! 会话缺少 synthetic_injected，"
                       "无法核对账目一致性。\n");
            } else {
                double total = json_number(json_member(root, "total"), 0);
                double inj = json_number(n_inj, 0);

                if (inj > total) {
                    printf("  ! 账目异常：合成注入 %.0f > 失败总数 %.0f，"
                           "差额 %.0f 条记录未落盘。\n",
                           inj, total, inj - total);
                    printf("    差额不是真实失败；本次结果不可用于判定。\n");
                }
            }
        }

        {
            /*
             * 这些字段都是随本功能新增的，历史会话里不存在。
             * 全部先取节点再判空：缺失时输出「未记录」而不是 0，
             * 否则"旧会话没有该字段"会被渲染成"测得 0 次失败"。
             */
            const struct json_node *n_total = json_member(root, "total");
            const struct json_node *n_cov =
                json_member(root, "covered_seconds");
            const struct json_node *n_kept =
                json_member(root, "samples_kept");
            const struct json_node *n_drop =
                json_member(root, "samples_dropped");
            const struct json_node *n_entry =
                diag ? json_member(diag, "entry_seen") : NULL;
            const struct json_node *n_exit =
                diag ? json_member(diag, "exit_seen") : NULL;
            const struct json_node *n_missed =
                diag ? json_member(diag, "entry_missed") : NULL;
            const struct json_node *n_sdrop =
                diag ? json_member(diag, "submit_fail") : NULL;
            const struct json_node *n_update_fail =
                diag ? json_member(diag, "entry_update_fail") : NULL;
            const struct json_node *n_overflow =
                diag ? json_member(diag, "stack_overflow") : NULL;
            uint64_t total = n_total ? json_uint(n_total, 0) : 0;
            const struct json_node *hist =
                json_member(root, "order_histogram");

            printf("  探测符号            : %s\n", symbol);
            if (!n_total)
                printf("  失败次数            : 未记录（旧版本会话）\n");
            else
                printf("  失败次数            : %llu\n",
                       (unsigned long long)total);

            /*
             * 直方图之和 = total - 参数缺失。
             * 不单独说明的话，"直方图加起来少于总数"会被读成丢数据。
             */
            {
                const struct json_node *n_unattr =
                    json_member(root, "unattributed_failures");

                if (n_unattr && total > 0) {
                    uint64_t u = json_uint(n_unattr, 0);

                    if (u > 0)
                        printf("  其中参数缺失        : %llu 次"
                               "（只计入失败总数，未进入 Order 分布）\n",
                               (unsigned long long)u);
                }
            }

            {
                char buf[32];

                fmt_u64_or_dash(n_cov, buf, sizeof(buf));
                printf("  观测跨度            : %s 秒\n", buf);
            }

            {
                char b1[32];
                char b2[32];

                fmt_u64_or_dash(n_entry, b1, sizeof(b1));
                fmt_u64_or_dash(n_exit, b2, sizeof(b2));
                printf("  入口/返回探针触发   : %s / %s 次（含成功分配）\n",
                       b1, b2);
            }

            {
                /*
                 * 三重自证：附加成功 ≠ 探针在册 ≠ 程序被执行。
                 * 三项都正常时，才谈得上"失败 0 次"这个结论。
                 */
                const struct json_node *n_rodata =
                    diag ? json_member(diag, "rodata_enabled") : NULL;
                const struct json_node *n_klist =
                    diag ? json_member(diag, "kprobe_listed") : NULL;
                const struct json_node *n_expected =
                    diag ? json_member(diag, "kprobe_expected") : NULL;
                const struct json_node *n_st_entry =
                    diag ? json_member(diag, "selftest_entry") : NULL;

                if (n_rodata && n_klist) {
                    char rd[16];
                    char kl[64];

                    if (json_is_null(n_rodata))
                        snprintf(rd, sizeof(rd), "未核对");
                    else
                        snprintf(rd, sizeof(rd), "%s",
                                 json_uint(n_rodata, 0) ? "已打开" : "未打开");

                    if (json_is_null(n_klist))
                        snprintf(kl, sizeof(kl), "未核对");
                    else if (n_expected)
                        snprintf(kl, sizeof(kl), "%llu 条（期望 ≥ %llu）",
                                 (unsigned long long)json_uint(n_klist, 0),
                                 (unsigned long long)json_uint(n_expected, 0));
                    else
                        snprintf(kl, sizeof(kl), "%llu 条",
                                 (unsigned long long)json_uint(n_klist, 0));

                    printf("  探针自证            : rodata 开关 %s，"
                           "内核探针表 %s\n",
                           rd, kl);

                    if (n_st_entry) {
                        char b[32];

                        fmt_u64_or_dash(n_st_entry, b, sizeof(b));
                        printf("  启动自检触发        : %s 次"
                               "（主动制造页分配，验证探针真的会执行）\n",
                               b);
                    }
                }
            }

            {
                char b1[32];
                char b2[32];

                fmt_u64_or_dash(n_kept, b1, sizeof(b1));
                fmt_u64_or_dash(n_drop, b2, sizeof(b2));
                printf("  逐事件样本          : 保留 %s 条，因环满覆盖 %s 条\n",
                       b1, b2);
            }

            if (hist) {
                const struct json_member *m;
                int any = 0;

                printf("  按 Order 分布       :");
                for (m = json_object_first(hist); m; m = m->next) {
                    uint64_t c = json_uint(m->value, 0);

                    if (!m->key || c == 0 || strcmp(m->key, "empty") == 0)
                        continue;
                    printf(" order_%s=%llu", m->key,
                           (unsigned long long)c);
                    any = 1;
                }
                if (!any)
                    printf(" （无）");
                printf("\n");
            }

            /*
             * 失败调用栈：只在 Order >= stack_min_order 时采集。
             * 没有样本时明确写“未采集”，不能显示为空栈或伪造路径。
             */
            if (n_total && total > 0) {
                const struct json_node *samples =
                    json_member(root, "samples");
                const struct json_node *n_min =
                    json_member(root, "stack_min_order");
                uint64_t min_order =
                    n_min ? json_uint(n_min, 0)
                          : (uint64_t)KM_PAGE_FAIL_STACK_MIN_ORDER;
                size_t sn = json_array_size(samples);
                size_t si;
                size_t shown = 0;

                for (si = 0; si < sn; si++) {
                    const struct json_node *s =
                        json_array_at(samples, si);
                    const char *st = json_string(json_member(s, "stack"), "");

                    if (!st[0])
                        continue;
                    if (shown == 0)
                        printf("  失败调用栈（最近样本）:\n");
                    if (shown < 3)
                        printf("    Order %llu / pid %llu: %.220s\n",
                               (unsigned long long)json_uint(
                                   json_member(s, "order"), 0),
                               (unsigned long long)json_uint(
                                   json_member(s, "pid"), 0),
                               st);
                    shown++;
                }
                if (shown == 0)
                    printf("  失败调用栈          : 未采集"
                           "（仅 Order>=%llu 采集；或栈获取失败）\n",
                           (unsigned long long)min_order);
                else if (shown > 3)
                    printf("    …… 另有 %zu 条带栈样本，见 page_fail.json\n",
                           shown - 3);
            }

            if (n_total && total == 0 && n_entry) {
                /*
                 * 关键区分：探针在工作（entry_seen > 0）却 0 次失败，
                 * 说明观察期内确实没有分配失败；
                 * 若 v_entry == 0，则探针可能根本没挂上，或统计读不到。
                 */
                uint64_t v_entry = json_uint(n_entry, 0);
                int readable = diag
                                   ? json_bool_lenient(
                                         json_member(diag, "stat_readable"), 0)
                                   : 1;

                if (!readable)
                    printf("  ! 诊断计数不可读（page_fail_stat map 缺失或"
                           "lookup 失败）：「0 次」不代表没有失败，\n"
                           "    而是本次没有读到任何计数，结论不可用。\n");
                else if (v_entry == 0)
                    printf("  ! 入口探针未触发任何一次：探针可能未生效，"
                           "本次「0 次失败」不可信。\n");
                else
                    printf("  注: 探针已生效（入口触发 %llu 次）"
                           "且未观察到失败。\n",
                           (unsigned long long)v_entry);
            }

            if (n_missed) {
                uint64_t v = json_uint(n_missed, 0);
                uint64_t upd = n_update_fail
                                    ? json_uint(n_update_fail, 0)
                                    : 0;
                uint64_t ovf = n_overflow ? json_uint(n_overflow, 0) : 0;

                if (v > 0) {
                    /*
                     * 不能笼统说"嵌套导致"：
                     * 失配可能来自嵌套、暂存条目创建失败或栈溢出，
                     * 处置方式完全不同，必须把已知原因一并列出。
                     */
                    printf("  ! 入口暂存失配 %llu 次", (unsigned long long)v);
                    if (upd > 0)
                        printf("（其中暂存创建失败 %llu 次）",
                               (unsigned long long)upd);
                    if (ovf > 0)
                        printf("（其中嵌套超深 %llu 次）",
                               (unsigned long long)ovf);
                    if (upd == 0 && ovf == 0)
                        printf("（无暂存创建失败/溢出，"
                               "可能来自该线程未经过入口探针）");
                    printf("。\n");

                    /*
                     * 无法归因的残差必须自己算出来并说明来源，
                     * 否则"失配"会被误读成工具的缺陷。
                     *
                     * 归因上界 = 暂存创建失败 + 栈深 × 溢出次数；
                     * 残差来自内核的 BPF 递归保护：同一 CPU 上已有
                     * BPF 程序执行时，本次 kprobe 会被静默跳过
                     * （kernel/trace/bpf_trace.c 的 bpf_prog_active 判断），
                     * 而对应的返回探针未必处于同样状态。
                     */
                    {
                        const struct json_node *n_depth =
                            diag ? json_member(diag, "stack_depth") : NULL;
                        uint64_t depth = n_depth
                                             ? json_uint(n_depth, 0)
                                             : (uint64_t)KM_PAGE_FAIL_DEPTH;
                        uint64_t attributed = upd + depth * ovf;

                        if (depth > 0 && v > attributed) {
                            uint64_t resid = v - attributed;
                            uint64_t exits = n_exit
                                                 ? json_uint(n_exit, 0)
                                                 : 0;

                            printf("    其中 %llu 次无法归因",
                                   (unsigned long long)resid);
                            if (exits > 0)
                                printf("（占返回探针 %.2f%%）",
                                       100.0 * (double)resid /
                                           (double)exits);
                            printf("：同 CPU 已有 BPF 程序执行时"
                                   "内核会跳过本次 kprobe，BPF 侧无法计数。\n");
                        }
                    }
                    printf("    影响: 这些分配缺少请求参数，"
                           "失败仍计入总数（见「参数缺失」）。\n");
                }
            }
            if (n_sdrop) {
                uint64_t v = json_uint(n_sdrop, 0);

                if (v > 0)
                    printf("  ! 失败事件提交失败 %llu 次"
                           "（Ring Buffer 压力），失败次数可能被低估。\n",
                           (unsigned long long)v);
            }
        }

        /* 逐事件样本（最多展示前 10 条） */
        {
            const struct json_node *samples = json_member(root, "samples");
            size_t ns = json_array_size(samples);

            if (ns > 0) {
                size_t i;
                size_t show = ns > 10 ? 10 : ns;

                printf("  最近失败样本（最多展示 10 条，共 %zu 条）：\n", ns);
                for (i = 0; i < show; i++) {
                    const struct json_node *e = json_array_at(samples, i);
                    char b_order[32];
                    char b_nid[32];
                    char b_pid[32];
                    char b_tid[32];
                    char b_ts[32];

                    fmt_u64_or_dash(json_member(e, "order"), b_order,
                                    sizeof(b_order));
                    fmt_u64_or_dash(json_member(e, "preferred_nid"), b_nid,
                                    sizeof(b_nid));
                    fmt_u64_or_dash(json_member(e, "pid"), b_pid,
                                    sizeof(b_pid));
                    fmt_u64_or_dash(json_member(e, "tid"), b_tid,
                                    sizeof(b_tid));
                    fmt_u64_or_dash(json_member(e, "timestamp_ns"), b_ts,
                                    sizeof(b_ts));

                    /*
                     * preferred_nid 是有符号字段（负数表示未指定），
                     * 用 json_int 单独渲染，不能用 fmt_u64_or_dash。
                     */
                    {
                        const struct json_node *nn =
                            json_member(e, "preferred_nid");

                        if (nn && nn->type == JSON_NUMBER)
                            snprintf(b_nid, sizeof(b_nid), "%lld",
                                     (long long)json_int(nn, 0));
                        else
                            snprintf(b_nid, sizeof(b_nid), "—");
                    }

                    printf("    order=%s gfp=%s nid=%s "
                           "pid=%s tid=%s ts=%s\n",
                           b_order,
                           json_string(json_member(e, "gfp_flags"), "?"),
                           b_nid, b_pid, b_tid, b_ts);
                }
            }

            /* 时间序列：与 Buddy 帧并排，但不是逐帧因果配对 */
            {
                const struct json_node *tl = json_member(root, "timeline");
                const struct json_node *buckets =
                    tl ? json_member(tl, "buckets") : NULL;
                size_t nb = json_array_size(buckets);

                if (nb > 0) {
                    size_t i;
                    size_t show = nb > 20 ? 20 : nb;

                    printf("  每秒失败计数（首 %zu / %zu 槽位）：", show, nb);
                    for (i = 0; i < show; i++)
                        printf(" %llu",
                               (unsigned long long)json_uint(
                                   json_array_at(buckets, i), 0));
                    printf("\n");
                }
            }
        }

        printf("  边界: 失败时分配器返回 NULL，没有 page 指针，\n"
               "        因此无法记录最终 Zone / 迁移类型；本段只给请求侧参数，\n"
               "        不做因果结论（§12.5）。\n");
    }

    json_destroy(&doc);
}

static void report_cma(const char *cap_json)
{
    struct json_doc doc;
    const struct json_node *cma;

    printf("\nCMA 状态\n");
    print_separator();

    if (!cap_json) {
        printf("  （capability.json 缺失，无法判断 CMA 是否存在）\n");
        return;
    }

    if (json_parse(&doc, cap_json, strlen(cap_json)) != 0) {
        printf("  （capability.json 解析失败）\n");
        return;
    }

    cma = json_get(json_root(&doc), "cma");

    /*
     * 兼容两种形状：caps 原样输出（cma 在根）与将来被包进
     * {"capability": {...}} 的情形。缺字段时给出明确说明，
     * 不要静默显示"全部不可用"——那会被误读成"确实没有 CMA"。
     */
    if (!cma) {
        const struct json_node *wrapped =
            json_member(json_root(&doc), "capability");

        if (wrapped)
            cma = json_member(wrapped, "cma");
    }

    if (!cma) {
        printf("  （该会话未记录 CMA 字段）\n");
        json_destroy(&doc);
        return;
    }

    {
        const char *state = json_string(json_member(cma, "data_state"), "?");
        int has_total = json_bool_lenient(json_member(cma, "has_cma_total"), 0);
        uint64_t total_kb =
            json_uint(json_member(cma, "cma_total_kb"), 0);
        int has_free = json_bool_lenient(json_member(cma, "has_cma_free"), 0);
        uint64_t free_kb = json_uint(json_member(cma, "cma_free_kb"), 0);
        int usable = json_bool_lenient(
            json_member(cma, "usable_for_analysis"), 0);

        printf("  数据状态            : %s\n", state);
        if (has_total)
            printf("  CMA 总量            : %llu KB\n",
                   (unsigned long long)total_kb);
        else
            printf("  CMA 总量            : 不可用\n");
        if (has_free)
            printf("  CMA 空闲            : %llu KB\n",
                   (unsigned long long)free_kb);
        else
            printf("  CMA 空闲            : 不可用\n");

        if (!usable)
            printf("  ! 本次会话不具备 CMA 分析条件；"
                   "上方数字仅说明存在性。\n");
        else
            printf("  注: CMA 专项分析属 P2，本版本只报告状态，"
                   "不做归因。\n");
    }

    json_destroy(&doc);
}

/*
 * §18.4 第 5 段：数据质量。
 *
 * 单独成段而不是与规则合并：质量是"这份数据能不能用来下结论"的前提，
 * 必须在看到任何结论之前先读到。混在规则段后面会被读者跳过。
 */
static void report_quality(const char *qjson)
{
    char state[64];

    printf("\n数据质量\n");
    print_separator();

    if (!qjson) {
        printf("  （quality.json 缺失）\n");
        return;
    }

    if (lookup_str(qjson, "state", state, sizeof(state)) == 0)
        printf("  质量状态            : %s\n", state);

    printf("\n  质量判定依据（为什么是这个状态）\n");
    /*
     * reasons 是数组。用解析器取，而不是字符串搜索——
     * 数组可能有 0~8 项，字符串搜索无法可靠切分。
     */
    {
        struct json_doc doc;

        if (json_parse(&doc, qjson, strlen(qjson)) == 0) {
            const struct json_node *reasons = json_member(
                section_body(json_root(&doc), "quality"), "reasons");
            size_t n = json_array_size(reasons);
            size_t i;

            if (n == 0) {
                printf("    （未发现已知关键数据质量问题）\n");
            } else {
                for (i = 0; i < n; i++) {
                    const char *s =
                        json_string(json_array_at(reasons, i), NULL);

                    if (s)
                        printf("    - %s\n", s);
                }
            }

            /*
             * 时间对齐与采集连续性（§16.2）。
             *
             * 旧会话没有这两个字段：输出"未记录"，不补 0 ——
             * 否则会把"当时没检查"渲染成"检查结果为 0"。
             */
            {
                const struct json_node *qbody =
                    section_body(json_root(&doc), "quality");
                const struct json_node *al =
                    json_member(qbody, "alignment_measured");
                const struct json_node *ct =
                    json_member(qbody, "continuity_measured");
                const struct json_node *jit =
                    json_member(qbody, "alignment_max_jitter_ms");
                const struct json_node *itv =
                    json_member(qbody, "alignment_interval_ms");
                const struct json_node *gap =
                    json_member(qbody, "continuity_max_gap_ms");
                const struct json_node *mis =
                    json_member(qbody, "continuity_missed_ticks");

                printf("\n  时间对齐与采集连续性（§16.2）\n");
                if (!al && !ct) {
                    printf("    （未记录：旧版本会话没有这两个维度）\n");
                } else {
                    if (json_bool_lenient(al, 0))
                        printf("    时间对齐            : 已评估"
                               "（最大抖动 %.2f ms / 标称 %.1f ms）\n",
                               json_number(jit, 0.0),
                               json_number(itv, 0.0));
                    else
                        printf("    时间对齐            : 未评估"
                               "（快照少于 2 帧或未采集）\n");

                    if (json_bool_lenient(ct, 0))
                        printf("    采集连续性          : 已评估"
                               "（漏采 %lld 次 / 最大间隔 %.2f ms）\n",
                               (long long)json_int(mis, 0),
                               json_number(gap, 0.0));
                    else
                        printf("    采集连续性          : 未评估"
                               "（快照少于 2 帧或未采集）\n");

                    {
                        const struct json_node *sa = json_member(
                            qbody, "stack_acquisition_measured");
                        const struct json_node *sr = json_member(
                            qbody, "stack_acquisition_rate");

                        if (json_bool_lenient(sa, 0))
                            printf("    调用栈获取成功率    : 已评估"
                                   "（%.1f%%）\n",
                                   json_number(sr, 0.0) * 100.0);
                        else
                            printf("    调用栈获取成功率    : 未评估"
                                   "（未启用 --stacks）\n");
                    }
                }
            }
            json_destroy(&doc);
        } else {
            printf("    （quality.json 解析失败）\n");
        }
    }
}

/*
 * §18.4 第 10–12 段：规则诊断结果、证据与限制、建议检查方向。
 *
 * 三段放在同一函数里，是因为它们来自同一份 findings：
 * 拆成三个函数后每个都要重新定位 JSON 根，徒增出错面。
 * 但输出标题严格分三段，保证与设计书条目一一对应。
 */
static void report_rules(const char *rjson)
{
    struct json_doc doc;
    const struct json_node *findings;
    size_t n;
    size_t i;

    printf("\n规则诊断结果（证据 / 限制 / 建议检查方向）\n");
    print_separator();

    if (!rjson) {
        printf("  （rules.json 缺失）\n");
        return;
    }

    if (json_parse(&doc, rjson, strlen(rjson)) != 0) {
        printf("  （rules.json 解析失败）\n");
        return;
    }

    findings = json_member(section_body(json_root(&doc), "rules"),
                           "findings");
    n = json_array_size(findings);

    /*
     * 数量为 0 与"解析不到字段"是两件事，必须区分：
     *   前者是"确实没有触发规则"（好消息，但也可能是数据不足）；
     *   后者是文件结构异常（坏消息，报告不可信）。
     */
    if (!findings) {
        printf("  ! rules.json 中找不到 findings 数组，"
               "无法判断是否触发过规则\n");
        json_destroy(&doc);
        return;
    }

    if (n == 0) {
        printf("  未触发任何诊断规则\n");
        printf("  说明: 这不等于「系统健康」，只表示在本次观测范围内\n"
               "        四条规则的触发条件都未满足（也可能是观测时长不足）。\n");
        json_destroy(&doc);
        return;
    }

    for (i = 0; i < n; i++) {
        const struct json_node *f = json_array_at(findings, i);
        const char *id = json_string(json_member(f, "rule_id"), "");
        const char *name = json_string(json_member(f, "rule_name"), "");
        const char *sev = json_string(json_member(f, "severity"), "");
        const char *summary = json_string(json_member(f, "summary"), "");
        const struct json_node *ev = json_member(f, "evidence");
        const struct json_node *lim = json_member(f, "limitations");
        const struct json_node *sug = json_member(f, "suggested_checks");
        size_t j;

        printf("\n  [%s] %s\n", id, name);
        printf("    严重度: %s\n", sev);
        printf("    摘要  : %s\n", summary);

        if (json_array_size(ev) > 0) {
            printf("    证据:\n");
            for (j = 0; j < json_array_size(ev); j++)
                printf("      - %s\n",
                       json_string(json_array_at(ev, j), ""));
        }
        if (json_array_size(lim) > 0) {
            printf("    限制:\n");
            for (j = 0; j < json_array_size(lim); j++)
                printf("      - %s\n",
                       json_string(json_array_at(lim, j), ""));
        }
        if (json_array_size(sug) > 0) {
            printf("    建议检查方向:\n");
            for (j = 0; j < json_array_size(sug); j++)
                printf("      - %s\n",
                       json_string(json_array_at(sug, j), ""));
        }
    }

    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* report 子命令入口                                                   */
/* ------------------------------------------------------------------ */

static int cmd_report(int argc, char **argv)
{
    const char *session_dir = NULL;
    const char *format = "text";
    int format_given = 0;
    char format_buf[16];
    struct km_session_reader *r = NULL;
    char err[512];
    /*
     * 容量由 k_session_files 自动推导，不再写死。
     * 写死 10 而实际 11 个文件时，files[10] 会越界；
     * gcc 只报 -Warray-bounds 警告，程序仍"编译成功"——
     * 这类问题必须由类型系统消灭，而不是靠人记住同步。
     */
    char *files[KM_SESSION_FILE_COUNT] = { 0 };
    size_t i;
    int rc;

    for (i = 0; i < (size_t)argc; i++) {
        if (strcmp(argv[i], "--session") == 0) {
            if (i + 1 >= (size_t)argc) {
                fprintf(stderr, "错误: --session 缺少参数\n");
                return 2;
            }
            session_dir = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0) {
            if (i + 1 >= (size_t)argc) {
                fprintf(stderr, "错误: --format 缺少参数\n");
                return 2;
            }
            format = argv[++i];
            format_given = 1;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage_report();
            return 0;
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }

    if (!session_dir) {
        fprintf(stderr, "错误: 必须指定 --session <会话目录>\n\n");
        usage_report();
        return 2;
    }

    if (strcmp(format, "text") != 0 && strcmp(format, "json") != 0) {
        fprintf(stderr, "错误: --format 只支持 text 或 json\n");
        return 2;
    }

    err[0] = '\0';
    rc = session_reader_open(session_dir, &r, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "错误: %s\n",
                err[0] ? err : "无法打开会话目录");
        return 1;
    }

    /* 载入全部文件（缺失的保持 NULL，各段自行说明） */
    for (i = 0; i < KM_SESSION_FILE_COUNT; i++)
        files[i] = load_file(r, k_session_files[i]);

    /*
     * 未显式指定 --format 时，采用会话里保存的 output.format（§18.2）。
     *
     * 只在"该会话确实加载过配置文件"（loaded_from_file=true）时采用：
     * 没有配置文件时 config.json 里的 format 只是代码默认值，
     * 用它覆盖命令行默认行为会让"没配过"的会话也变成 JSON 输出，
     * 与使用者的直觉不符。
     *
     * 只接受 text/json 两个合法值；配置文件在采集阶段已校验过，
     * 这里做防御性检查，非法值退回默认 text。
     */
    if (!format_given && files[SF_CONFIG]) {
        int from_file = 0;

        if (json_scan_bool(files[SF_CONFIG], "loaded_from_file", &from_file) ==
                0 &&
            from_file &&
            lookup_str(files[SF_CONFIG], "format", format_buf,
                       sizeof(format_buf)) == 0 &&
            (strcmp(format_buf, "text") == 0 ||
             strcmp(format_buf, "json") == 0)) {
            format = format_buf;
        }
    }

    if (strcmp(format, "json") == 0) {
        /*
         * JSON 格式：把各文件内容合并成一个文档。
         *
         * 这里不做深度解析重组——各文件已是完整 JSON 对象，
         * 直接按节名嵌入即可。这样 report 不会改变数据，
         * 符合"忠实重放"的定位。
         */
        struct strbuf sb;

        strbuf_init(&sb);
        strbuf_append(&sb, "{\n");
        strbuf_appendf(&sb, "  \"schema_version\": %d,\n",
                       KMSCOPE_SCHEMA_VERSION);

        {
            const struct session_meta *m = session_reader_meta(r);
            char sources[128];

            session_sources_text(m ? m->data_sources : 0, sources,
                                 sizeof(sources));

            strbuf_append(&sb, "  \"session\": {\n");
            strbuf_appendf(&sb, "    \"session_id\": \"%s\",\n",
                           m ? m->session_id : "");
            strbuf_appendf(&sb, "    \"created_at_utc\": \"%s\",\n",
                           m ? m->created_at_utc : "");
            strbuf_appendf(&sb, "    \"finished_at_utc\": \"%s\",\n",
                           m && m->finished_at_utc[0] ? m->finished_at_utc
                                                      : "");
            strbuf_appendf(&sb, "    \"kernel_release\": \"%s\",\n",
                           m ? m->kernel_release : "");
            strbuf_appendf(&sb, "    \"arch\": \"%s\",\n",
                           m ? m->arch : "");
            strbuf_appendf(&sb, "    \"duration_seconds\": %.3f,\n",
                           m ? m->duration_seconds : 0.0);
            strbuf_appendf(&sb, "    \"collect_seconds\": %.3f,\n",
                           m ? m->collect_seconds : 0.0);
            strbuf_appendf(&sb, "    \"wall_seconds\": %.3f,\n",
                           m ? m->wall_seconds : 0.0);
            strbuf_appendf(&sb, "    \"event_span_seconds\": %.3f,\n",
                           m ? m->event_span_seconds : 0.0);
            strbuf_appendf(&sb, "    \"data_sources\": \"%s\"\n", sources);
            strbuf_append(&sb, "  },\n");
        }

        {
            int first = 1;

            for (i = 0; i < KM_SESSION_FILE_COUNT; i++) {
                char name[64];
                size_t k;

                if (!files[i])
                    continue;

                km_strlcpy(name, k_session_files[i], sizeof(name));
                for (k = 0; name[k]; k++) {
                    if (name[k] == '.') {
                        name[k] = '\0';
                        break;
                    }
                }

                strbuf_append(&sb, first ? "  " : ",\n  ");
                strbuf_appendf(&sb, "\"%s\": ", name);
                strbuf_append(&sb, files[i]);
                first = 0;
            }
        }

        strbuf_append(&sb, "\n}\n");
        fputs(strbuf_cstr(&sb), stdout);
        strbuf_free(&sb);
    } else {
        /*
         * 文本格式：按 §18.4 的 12 段顺序。
         *
         * 段落顺序不能随意调整：它同时是"读者第一次接触这份数据"的
         * 认知顺序——先看清观测到了什么、质量如何，再看结论。
         * 把结论放在数据之前会诱导读者跳过证据。
         */
        report_overview(r);              /* 1-2 概览 / 目标系统 */
        report_capability(files[SF_CAPABILITY]); /* 3 能力矩阵 */
        {
            /*
             * sources == 0 表示元数据未记录数据源（旧会话）：此时不做
             * “Heap 未启用”的判断，保持旧行为的完整段落输出。
             */
            uint32_t srcs = session_reader_meta(r)
                                ? session_reader_meta(r)->data_sources
                                : 0;
            int heap_on = (srcs == 0) || (srcs & KM_SESSION_SRC_HEAP);

            report_target_sources(srcs);
            report_quality(files[SF_QUALITY]);      /* 5 数据质量 */
            report_stats(files[SF_STATS], heap_on); /* 6 Heap 生命周期统计 */
            report_ledger(files[SF_LEDGER], heap_on);   /* 6 账本 */
            report_windows(files[SF_WINDOWS], heap_on); /* 6 逐窗口趋势 */
        }
        report_stacks(files[SF_STACKS]);      /* 7 分配路径热点 */
        report_buddy(files[SF_BUDDY]);        /* 8 Buddy 趋势 */
        report_page_fail(files[SF_PAGE_FAIL]); /* 8.1 页面分配失败事件 */
        report_cma(files[SF_CAPABILITY]);     /* 9 CMA 状态 */
        report_rules(files[SF_RULES]);        /* 10-12 规则 / 证据 / 建议 */
    }

    for (i = 0; i < KM_SESSION_FILE_COUNT; i++)
        free(files[i]);
    session_reader_close(r);

    return 0;
}

/* ------------------------------------------------------------------ */
/* analyze 子命令                                                     */
/* ------------------------------------------------------------------ */

static int cmd_analyze(int argc, char **argv)
{
    const char *session_dir = NULL;
    struct km_session_reader *r = NULL;
    char err[512];
    char state_buf[64];
    char *stats = NULL;
    char *ledger = NULL;
    char *quality = NULL;
    uint64_t v;
    int rc;
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--session") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --session 缺少参数\n");
                return 2;
            }
            session_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage_report();
            return 0;
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }

    if (!session_dir) {
        fprintf(stderr, "错误: 必须指定 --session <会话目录>\n\n");
        usage_report();
        return 2;
    }

    err[0] = '\0';
    rc = session_reader_open(session_dir, &r, err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "错误: %s\n", err[0] ? err : "无法打开会话目录");
        return 1;
    }

    stats = load_file(r, "stats.json");
    ledger = load_file(r, "ledger.json");
    quality = load_file(r, "quality.json");

    printf("\n会话分析\n");
    print_separator();
    printf("  会话: %s\n", session_reader_meta(r)->session_id);

    /*
     * analyze 与 report 的分工：report 呈现事实，analyze 给出判读。
     * 这里的每条结论都必须能从会话数据推出，不能引入会话外的假设。
     */
    printf("\n可复核的关键判读\n");
    print_separator();

    /* 1. 数据完整性 */
    {
        uint64_t submit_fail = 0;
        uint64_t queue_drop = 0;
        int have_sf = stats && lookup_u64(stats, "submit_fail", &submit_fail) == 0;
        int have_qd = stats && lookup_u64(stats, "queue_drop", &queue_drop) == 0;

        printf("\n  1) 采集链路完整性\n");
        if (have_sf)
            printf("     内核侧提交失败 : %llu%s\n",
                   (unsigned long long)submit_fail,
                   submit_fail == 0 ? "（无丢失）"
                                    : "（Ring Buffer 不足，数据有损）");
        if (have_qd)
            printf("     用户态队列丢弃 : %llu%s\n",
                   (unsigned long long)queue_drop,
                   queue_drop == 0 ? "（无丢失）"
                                   : "（消费跟不上，数据有损）");
        if (!have_sf && !have_qd)
            printf("     （stats.json 不可用，无法评估）\n");

        if ((have_sf && submit_fail > 0) || (have_qd && queue_drop > 0))
            printf("     → 存在丢失：所有基于事件计数的结论都应降级\n");
    }

    /* 2. 账本自洽性 */
    {
        uint64_t actual = 0;
        uint64_t expected = 0;

        printf("\n  2) 账本自洽性\n");
        if (ledger && lookup_u64(ledger, "actual_bytes", &actual) == 0 &&
            lookup_u64(ledger, "expected_bytes", &expected) == 0) {
            if (actual == expected) {
                printf("     不变式成立（%llu == %llu）\n",
                       (unsigned long long)actual,
                       (unsigned long long)expected);
                printf("     → 字节账目可复核\n");
            } else {
                printf("     不变式不成立（%llu != %llu）\n",
                       (unsigned long long)actual,
                       (unsigned long long)expected);
                printf("     → 账本内部错误，所有账本数字不可信\n");
            }
        } else {
            printf("     （ledger.json 不可用或无不变式字段）\n");
        }
    }

    /* 3. 账本异常的影响 */
    {
        uint64_t dup = 0;
        uint64_t unm = 0;
        uint64_t dedup = 0;
        int have_dup = ledger && lookup_u64(ledger, "duplicate_alloc", &dup) == 0;
        int have_unm = ledger && lookup_u64(ledger, "unmatched_free", &unm) == 0;
        int have_dedup =
            ledger && lookup_u64(ledger, "double_emit_dropped", &dedup) == 0;

        printf("\n  3) 账本异常\n");
        if (have_dup)
            printf("     重复分配 : %llu\n", (unsigned long long)dup);
        if (have_unm)
            printf("     未匹配释放: %llu\n", (unsigned long long)unm);
        if (have_dedup && dedup > 0)
            printf("     大对象重投递（已去重，不算异常）: %llu\n",
                   (unsigned long long)dedup);

        if ((have_dup && dup > 0) || (have_unm && unm > 0)) {
            printf("     → 活跃对象数存在偏差，不能作为精确真值\n");
            printf("     → 若需定位成因，重跑采集时加 --diag-duplicate\n");
        } else if (have_dup && have_unm) {
            printf("     → 无异常，账本内部自洽\n");
        }
    }

    /* 4. 质量状态的含义 */
    {
        char state[64] = "";

        printf("\n  4) 数据质量\n");
        if (quality && lookup_str(quality, "state", state, sizeof(state)) == 0) {
            printf("     状态: %s\n", state);

            /*
             * 关键纪律：DEGRADED 及以上不得输出泄漏结论（§10.7 / §16.3）。
             * 这里必须明确说出来，否则使用者会自己去过度解读。
             */
            if (strcmp(state, "COMPLETE") == 0) {
                printf("     → 当前观测范围内未发现已知关键问题\n");
                printf("       注意：COMPLETE 不表示绝对无误，也不构成统计置信度\n");
            } else if (strcmp(state, "DEGRADED") == 0) {
                printf("     → 存在可量化丢失或字段缺失，结论需附加限制\n");
                printf("       禁止据此输出任何泄漏结论（§10.7）\n");
            } else if (strcmp(state, "INCOMPLETE") == 0) {
                printf("     → 关键数据缺失，结论不可靠\n");
                printf("       不得输出强诊断结论（§16.3）\n");
            } else if (strcmp(state, "UNAVAILABLE") == 0) {
                printf("     → 关键数据源不可用，本次会话无法支撑任何诊断\n");
            }
        } else {
            printf("     （quality.json 不可用）\n");
        }
    }

    /* 5. 下一步建议（基于会话数据，不含猜测） */
    printf("\n下一步建议\n");
    print_separator();
    {
        int suggested = 0;

        if (ledger && lookup_u64(ledger, "duplicate_alloc", &v) == 0 && v > 0) {
            printf("  - 重跑并加 --diag-duplicate 定位重复分配成因\n");
            suggested = 1;
        }
        if (stats && lookup_u64(stats, "submit_fail", &v) == 0 && v > 0) {
            printf("  - 增大 --ring-buffer 后重测（当前内核侧有提交失败）\n");
            suggested = 1;
        }
        if (stats && lookup_u64(stats, "queue_drop", &v) == 0 && v > 0) {
            printf("  - 增大 --queue 或减少并发负载后重测\n");
            suggested = 1;
        }
        if (quality && lookup_str(quality, "state", state_buf,
                                  sizeof(state_buf)) == 0 &&
            strcmp(state_buf, "COMPLETE") != 0) {
            printf("  - 治理上述质量问题后重新采集，以获得 COMPLETE 级数据\n");
            suggested = 1;
        }
        if (!suggested) {
            printf("  - 本次会话未发现需要立即处置的问题\n");
            printf("  - 如需对比，可采集多次后用 report --format json 逐一比对\n");
        }
    }

    printf("\n注意：以上判读全部基于本会话数据，不含会话外假设。\n");
    printf("      阈值使用代码默认值，§15.3 要求按目标设备实测校准。\n");

    free(stats);
    free(ledger);
    free(quality);
    session_reader_close(r);

    return 0;
}

/* ------------------------------------------------------------------ */
/* diff 子命令入口                                                     */
/* ------------------------------------------------------------------ */

/*
 * 会话对比。
 *
 * 为什么参数是 --a / --b 而不是 --session1 / --session2：
 *   报告里始终按"A → B"表述，命令行用同名参数可以避免
 *   "谁是基线"的歧义——A 是基线，B 是改动后。
 *
 * 退出码：
 *   0 成功
 *   1 任一会话无法加载
 *   2 参数错误
 *   3 渲染或写文件失败
 *
 * 为什么不用 4 表示"数据不可比"：
 *   两侧都缺少 stacks.json 是完全合法的场景（都没开 --stacks），
 *   此时对比账本依然有意义，不应该被当成错误。
 *   不可比的信息在输出里明确标注，而不是靠退出码表达。
 */
static int cmd_diff(int argc, char **argv)
{
    const char *dir_a = NULL;
    const char *dir_b = NULL;
    const char *format = "text";
    const char *out_path = NULL;
    struct session_diff diff;
    struct strbuf sb;
    char err[512];
    int i;
    int rc;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--a") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --a 缺少参数\n");
                return 2;
            }
            dir_a = argv[++i];
        } else if (strcmp(argv[i], "--b") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --b 缺少参数\n");
                return 2;
            }
            dir_b = argv[++i];
        } else if (strcmp(argv[i], "--format") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --format 缺少参数\n");
                return 2;
            }
            format = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --out 缺少参数\n");
                return 2;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage_report();
            return 0;
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }

    if (!dir_a || !dir_b) {
        fprintf(stderr, "错误: 必须同时指定 --a 与 --b 两个会话目录\n\n");
        usage_report();
        return 2;
    }

    if (strcmp(format, "text") != 0 && strcmp(format, "json") != 0) {
        fprintf(stderr, "错误: --format 只支持 text 或 json\n");
        return 2;
    }

    /*
     * 两侧分别加载：错误信息必须指明是哪一侧，否则使用者
     * 拿着 "无法打开 meta.json" 不知道该查哪个目录。
     */
    memset(&diff, 0, sizeof(diff));

    err[0] = '\0';
    if (session_diff_load(dir_a, &diff.a, err, sizeof(err)) != 0) {
        fprintf(stderr, "错误: 无法加载会话 A（%s）: %s\n", dir_a,
                err[0] ? err : "未知原因");
        return 1;
    }

    err[0] = '\0';
    if (session_diff_load(dir_b, &diff.b, err, sizeof(err)) != 0) {
        fprintf(stderr, "错误: 无法加载会话 B（%s）: %s\n", dir_b,
                err[0] ? err : "未知原因");
        return 1;
    }

    strbuf_init(&sb);
    if (strcmp(format, "json") == 0)
        rc = session_diff_render_json(&diff, &sb);
    else
        rc = session_diff_render_text(&diff, &sb);

    if (rc != KM_OK) {
        fprintf(stderr, "错误: 生成对比结果失败（rc=%d）\n", rc);
        strbuf_free(&sb);
        return 3;
    }

    if (out_path) {
        if (km_ensure_parent_dir(out_path) != 0) {
            fprintf(stderr, "错误: 无法创建输出目录（%s，errno=%d）\n",
                    out_path, errno);
            strbuf_free(&sb);
            return 3;
        }
        if (km_write_text_file(out_path, strbuf_cstr(&sb)) != 0) {
            fprintf(stderr, "错误: 写入 %s 失败（errno=%d）\n", out_path,
                    errno);
            strbuf_free(&sb);
            return 3;
        }
        printf("对比结果已写入 %s（%s）\n", out_path,
               strcmp(format, "json") == 0 ? "JSON" : "文本");
    } else {
        fputs(strbuf_cstr(&sb), stdout);
    }

    strbuf_free(&sb);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 分发                                                               */
/* ------------------------------------------------------------------ */

int cli_report(int argc, char **argv)
{
    if (argc < 1) {
        usage_report();
        return 2;
    }

    if (strcmp(argv[0], "report") == 0)
        return cmd_report(argc - 1, argv + 1);

    if (strcmp(argv[0], "analyze") == 0)
        return cmd_analyze(argc - 1, argv + 1);

    if (strcmp(argv[0], "diff") == 0)
        return cmd_diff(argc - 1, argv + 1);

    fprintf(stderr, "错误: 未知子命令 '%s'\n", argv[0]);
    usage_report();
    return 2;
}
