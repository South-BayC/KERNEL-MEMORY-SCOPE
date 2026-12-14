/*
 * session_diff.c - 两次会话的差异对比实现
 *
 * 设计依据：设计文档 V1.1 §18.3、§18.4、§17.1
 *
 * 实现纪律
 * ========
 * 1. 缺失与 0 严格区分：某侧没有该数据时显示"不可用"或 JSON null，
 *    绝不显示 0——0 是一个有效的观测结果，不能被"没采到"冒名顶替。
 * 2. 差值只对"两侧都可用"的指标计算，避免拿 0 当基线算出荒谬的百分比。
 * 3. 文本表格用 strbuf_append_cell() 按显示宽度对齐，
 *    中文标签与数字列不会错位。
 * 4. 结论措辞不越界：只描述数值变化，不推断泄漏或因果。
 */
#include "session_diff.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "json_scan.h"
#include "session.h"

/* ------------------------------------------------------------------ */
/* 加载                                                               */
/* ------------------------------------------------------------------ */

static void load_ledger(const char *json, struct diff_ledger *l)
{
    uint64_t probe = 0;
    int have_actual;
    int have_expected;
    int have_ok;
    int ok = 0;

    if (!json)
        return;

    /*
     * 用 active_objects 作为"这份 ledger.json 真的可用"的探针。
     * 只看文件存在会把损坏/空文件当成"活动对象 0"，进而算出错误的差值。
     */
    if (json_scan_u64(json, "active_objects", &probe) != 0)
        return;

    l->available = 1;

    json_scan_u64(json, "alloc_events", &l->alloc_events);
    json_scan_u64(json, "free_events", &l->free_events);
    json_scan_u64(json, "active_objects", &l->active_objects);
    json_scan_u64(json, "active_bytes", &l->active_bytes);
    json_scan_u64(json, "peak_active_objects", &l->peak_active_objects);
    json_scan_u64(json, "duplicate_alloc", &l->duplicate_alloc);
    json_scan_u64(json, "unmatched_free", &l->unmatched_free);
    json_scan_u64(json, "address_reuse", &l->address_reuse);
    json_scan_u64(json, "capacity_exceeded", &l->capacity_exceeded);

    have_actual = (json_scan_u64(json, "actual_bytes", &l->actual_bytes) == 0);
    have_expected =
        (json_scan_u64(json, "expected_bytes", &l->expected_bytes) == 0);
    have_ok = (json_scan_bool(json, "ok", &ok) == 0);

    /*
     * 不变式结论优先采信文件里记录的 ok 字段——那是采集时刻的判断，
     * 本工具不应在事后重新推导并覆盖它。
     * 仅当该字段缺失时才退回"两个字节数比较"。
     * 两者都拿不到时置 -1（未知），而不是默认"成立"：
     * 把"没检查"当成"检查通过"是报告类工具最危险的错误。
     */
    if (have_ok)
        l->invariant_ok = ok ? 1 : 0;
    else if (have_actual && have_expected)
        l->invariant_ok = (l->actual_bytes == l->expected_bytes) ? 1 : 0;
    else
        l->invariant_ok = -1;
}

static void load_stacks(const char *json, struct diff_stacks *s)
{
    int enabled = 0;

    if (!json)
        return;

    /*
     * stacks.json 总会写出（即使未启用栈采集），因此必须看 enabled，
     * 不能只看文件存在。未启用时把 0 当成"指纹活动对象为 0"会误导。
     */
    if (json_scan_bool(json, "enabled", &enabled) != 0 || !enabled)
        return;

    s->available = 1;

    json_scan_u64(json, "active_objects_total", &s->active_objects_total);
    json_scan_u64(json, "active_bytes_total", &s->active_bytes_total);
    json_scan_u64(json, "overflow_alloc_events", &s->overflow_alloc_events);
    json_scan_u64(json, "alloc_with_stack", &s->alloc_with_stack);
    json_scan_u64(json, "alloc_without_stack", &s->alloc_without_stack);
    json_scan_u64(json, "fingerprint_total", &s->fingerprint_total);
}

int session_diff_load(const char *session_dir, struct session_diff_side *out,
                      char *errbuf, size_t errlen)
{
    struct km_session_reader *r = NULL;
    const struct session_meta *m;
    char *ledger = NULL;
    char *stacks = NULL;
    char *quality = NULL;
    int rc;

    if (!session_dir || !out)
        return -1;

    memset(out, 0, sizeof(*out));

    rc = session_reader_open(session_dir, &r, errbuf, errlen);
    if (rc != 0)
        return -1;

    m = session_reader_meta(r);
    if (m) {
        km_strlcpy(out->session_id, m->session_id, sizeof(out->session_id));
        km_strlcpy(out->created_at_utc, m->created_at_utc,
                   sizeof(out->created_at_utc));
        out->duration_seconds = m->duration_seconds;
        km_strlcpy(out->kernel_release, m->kernel_release,
                   sizeof(out->kernel_release));
        km_strlcpy(out->fingerprint_algorithm, m->fingerprint_algorithm,
                   sizeof(out->fingerprint_algorithm));
        out->fingerprint_algorithm_version =
            m->fingerprint_algorithm_version;
    }

    ledger = session_reader_read_file(r, "ledger.json", NULL);
    stacks = session_reader_read_file(r, "stacks.json", NULL);
    quality = session_reader_read_file(r, "quality.json", NULL);

    load_ledger(ledger, &out->ledger);
    load_stacks(stacks, &out->stacks);

    if (quality)
        json_scan_str(quality, "state", out->quality_state,
                      sizeof(out->quality_state));
    if (out->quality_state[0] == '\0')
        km_strlcpy(out->quality_state, "UNKNOWN",
                   sizeof(out->quality_state));

    free(ledger);
    free(stacks);
    free(quality);
    session_reader_close(r);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 文本渲染                                                           */
/* ------------------------------------------------------------------ */

/* 质量状态排序：数值越大越差；UNKNOWN 不参与比较 */
static int quality_rank(const char *s)
{
    if (!s)
        return -1;
    if (strcmp(s, "COMPLETE") == 0)
        return 0;
    if (strcmp(s, "DEGRADED") == 0)
        return 1;
    if (strcmp(s, "INCOMPLETE") == 0)
        return 2;
    if (strcmp(s, "UNAVAILABLE") == 0)
        return 3;
    return -1;
}

static const char *quality_direction(const char *a, const char *b)
{
    int ra = quality_rank(a);
    int rb = quality_rank(b);

    if (ra < 0 || rb < 0)
        return "不可比";
    if (ra == rb)
        return "相同";
    return (rb > ra) ? "变差" : "变好";
}

/* 格式化计数差值；a==0 时不输出百分比（除零无意义） */
static void format_delta(uint64_t a, uint64_t b, char *buf, size_t len)
{
    long long d = (long long)b - (long long)a;

    if (d == 0) {
        snprintf(buf, len, "0");
        return;
    }

    if (a > 0) {
        double pct = (double)d * 100.0 / (double)a;

        snprintf(buf, len, "%+lld (%+.1f%%)", d, pct);
    } else {
        snprintf(buf, len, "%+lld（基线为 0）", d);
    }
}

/* 一行对比数据 */
struct diff_row {
    const char *label;
    int has_a;
    uint64_t a;
    int has_b;
    uint64_t b;
};

static void append_row(struct strbuf *out, const struct diff_row *row)
{
    char a_text[32];
    char b_text[32];
    char d_text[48];

    if (row->has_a)
        snprintf(a_text, sizeof(a_text), "%llu",
                 (unsigned long long)row->a);
    else
        snprintf(a_text, sizeof(a_text), "—");

    if (row->has_b)
        snprintf(b_text, sizeof(b_text), "%llu",
                 (unsigned long long)row->b);
    else
        snprintf(b_text, sizeof(b_text), "—");

    if (row->has_a && row->has_b)
        format_delta(row->a, row->b, d_text, sizeof(d_text));
    else
        snprintf(d_text, sizeof(d_text), "—");

    strbuf_append(out, "  ");
    strbuf_append_cell(out, row->label, 26);
    strbuf_append_cell(out, a_text, 18);
    strbuf_append_cell(out, b_text, 18);
    strbuf_append(out, d_text);
    strbuf_append(out, "\n");
}

static void append_table_header(struct strbuf *out)
{
    strbuf_append(out, "  ");
    strbuf_append_cell(out, "指标", 26);
    strbuf_append_cell(out, "会话 A", 18);
    strbuf_append_cell(out, "会话 B", 18);
    strbuf_append(out, "变化\n");
    strbuf_append(out,
                  "  ------------------------------------------------------------"
                  "--------\n");
}

int session_diff_render_text(const struct session_diff *d, struct strbuf *out)
{
    const struct diff_ledger *la;
    const struct diff_ledger *lb;
    const struct diff_stacks *sa;
    const struct diff_stacks *sb;
    struct diff_row rows[13];
    size_t n = 0;
    size_t i;
    char ts[32];

    if (!d || !out)
        return KM_ERR_INVALID_ARG;

    la = &d->a.ledger;
    lb = &d->b.ledger;
    sa = &d->a.stacks;
    sb = &d->b.stacks;

    strbuf_reset(out);
    km_utc_now_iso8601(ts, sizeof(ts));

    strbuf_append(out, "会话对比（A → B）\n");
    strbuf_append(out, "==================================================\n");
    strbuf_appendf(out, "  生成时刻 (UTC) : %s\n", ts);
    strbuf_appendf(out, "  会话 A         : %s（%s）\n",
                   d->a.session_id[0] ? d->a.session_id : "(未知)",
                   d->a.created_at_utc[0] ? d->a.created_at_utc : "时间未知");
    strbuf_appendf(out, "  会话 B         : %s（%s）\n",
                   d->b.session_id[0] ? d->b.session_id : "(未知)",
                   d->b.created_at_utc[0] ? d->b.created_at_utc : "时间未知");

    /*
     * 可比性前提必须前置显示。
     *
     * 若两侧内核版本或指纹算法不同，后面的差值就不该被当作
     * "改动的效果"——那是环境差异。放在表格之前而不是之后，
     * 是因为读者可能只看表格就下结论。
     */
    {
        int kernel_diff = strcmp(d->a.kernel_release, d->b.kernel_release) != 0;
        int algo_diff =
            strcmp(d->a.fingerprint_algorithm,
                   d->b.fingerprint_algorithm) != 0 ||
            d->a.fingerprint_algorithm_version !=
                d->b.fingerprint_algorithm_version;

        if (!kernel_diff && !algo_diff &&
            d->a.kernel_release[0] != '\0' &&
            d->a.fingerprint_algorithm[0] != '\0')
            strbuf_append(out,
                          "  可比性         : 内核版本与指纹算法一致\n");
        else {
            strbuf_appendf(out,
                           "  可比性         : 内核 A=%s / B=%s%s\n",
                           d->a.kernel_release[0] ? d->a.kernel_release
                                                  : "(未记录)",
                           d->b.kernel_release[0] ? d->b.kernel_release
                                                  : "(未记录)",
                           kernel_diff ? "  ← 不同" : "");
            strbuf_appendf(out,
                           "                   指纹算法 A=%s v%d / B=%s v%d%s\n",
                           d->a.fingerprint_algorithm[0]
                               ? d->a.fingerprint_algorithm
                               : "(未记录)",
                           d->a.fingerprint_algorithm_version,
                           d->b.fingerprint_algorithm[0]
                               ? d->b.fingerprint_algorithm
                               : "(未记录)",
                           d->b.fingerprint_algorithm_version,
                           algo_diff ? "  ← 不同" : "");
        }
    }

    strbuf_append(out, "\n");
    append_table_header(out);

    /* 观测时长与质量：文本型行，单独处理 */
    {
        char a_text[32];
        char b_text[32];
        char d_text[48];

        snprintf(a_text, sizeof(a_text), "%.2f 秒", d->a.duration_seconds);
        snprintf(b_text, sizeof(b_text), "%.2f 秒", d->b.duration_seconds);
        snprintf(d_text, sizeof(d_text), "%+.2f 秒",
                 d->b.duration_seconds - d->a.duration_seconds);

        strbuf_append(out, "  ");
        strbuf_append_cell(out, "观测时长", 26);
        strbuf_append_cell(out, a_text, 18);
        strbuf_append_cell(out, b_text, 18);
        strbuf_append(out, d_text);
        strbuf_append(out, "\n");
    }

    {
        char d_text[48];

        snprintf(d_text, sizeof(d_text), "%s",
                 quality_direction(d->a.quality_state, d->b.quality_state));

        strbuf_append(out, "  ");
        strbuf_append_cell(out, "数据质量", 26);
        strbuf_append_cell(out, d->a.quality_state, 18);
        strbuf_append_cell(out, d->b.quality_state, 18);
        strbuf_append(out, d_text);
        strbuf_append(out, "\n");
    }

    /* 账本指标 */
    rows[n].label = "分配事件";
    rows[n].has_a = la->available;
    rows[n].a = la->alloc_events;
    rows[n].has_b = lb->available;
    rows[n].b = lb->alloc_events;
    n++;

    rows[n].label = "释放事件";
    rows[n].has_a = la->available;
    rows[n].a = la->free_events;
    rows[n].has_b = lb->available;
    rows[n].b = lb->free_events;
    n++;

    rows[n].label = "活动对象（会话结束）";
    rows[n].has_a = la->available;
    rows[n].a = la->active_objects;
    rows[n].has_b = lb->available;
    rows[n].b = lb->active_objects;
    n++;

    rows[n].label = "活动字节（会话结束）";
    rows[n].has_a = la->available;
    rows[n].a = la->active_bytes;
    rows[n].has_b = lb->available;
    rows[n].b = lb->active_bytes;
    n++;

    rows[n].label = "峰值活动对象";
    rows[n].has_a = la->available;
    rows[n].a = la->peak_active_objects;
    rows[n].has_b = lb->available;
    rows[n].b = lb->peak_active_objects;
    n++;

    rows[n].label = "duplicate_alloc";
    rows[n].has_a = la->available;
    rows[n].a = la->duplicate_alloc;
    rows[n].has_b = lb->available;
    rows[n].b = lb->duplicate_alloc;
    n++;

    rows[n].label = "unmatched_free";
    rows[n].has_a = la->available;
    rows[n].a = la->unmatched_free;
    rows[n].has_b = lb->available;
    rows[n].b = lb->unmatched_free;
    n++;

    rows[n].label = "address_reuse";
    rows[n].has_a = la->available;
    rows[n].a = la->address_reuse;
    rows[n].has_b = lb->available;
    rows[n].b = lb->address_reuse;
    n++;

    rows[n].label = "capacity_exceeded";
    rows[n].has_a = la->available;
    rows[n].a = la->capacity_exceeded;
    rows[n].has_b = lb->available;
    rows[n].b = lb->capacity_exceeded;
    n++;

    /* 指纹指标 */
    rows[n].label = "指纹活动对象";
    rows[n].has_a = sa->available;
    rows[n].a = sa->active_objects_total;
    rows[n].has_b = sb->available;
    rows[n].b = sb->active_objects_total;
    n++;

    rows[n].label = "指纹活动字节";
    rows[n].has_a = sa->available;
    rows[n].a = sa->active_bytes_total;
    rows[n].has_b = sb->available;
    rows[n].b = sb->active_bytes_total;
    n++;

    rows[n].label = "指纹溢出事件";
    rows[n].has_a = sa->available;
    rows[n].a = sa->overflow_alloc_events;
    rows[n].has_b = sb->available;
    rows[n].b = sb->overflow_alloc_events;
    n++;

    rows[n].label = "无栈分配";
    rows[n].has_a = sa->available;
    rows[n].a = sa->alloc_without_stack;
    rows[n].has_b = sb->available;
    rows[n].b = sb->alloc_without_stack;
    n++;

    for (i = 0; i < n; i++)
        append_row(out, &rows[i]);

    /* 账本自洽性：文本行，因为它是"成立/不成立"而非数值 */
    {
        const char *a_text = la->invariant_ok == 1
                                 ? "成立"
                                 : (la->invariant_ok == 0 ? "不成立" : "不可用");
        const char *b_text = lb->invariant_ok == 1
                                 ? "成立"
                                 : (lb->invariant_ok == 0 ? "不成立" : "不可用");

        strbuf_append(out, "  ");
        strbuf_append_cell(out, "账本自洽性", 26);
        strbuf_append_cell(out, a_text, 18);
        strbuf_append_cell(out, b_text, 18);
        strbuf_append(out, "—\n");
    }

    /* 不可用说明：必须让使用者知道"没比"而不是"比出 0" */
    if (!la->available || !lb->available)
        strbuf_append(out, "\n  注：至少一侧的 ledger.json 不可用，"
                           "账本指标显示为「—」\n");
    if (!sa->available || !sb->available)
        strbuf_append(out, "  注：至少一侧未启用调用栈采集，"
                           "指纹指标显示为「—」\n");

    strbuf_append(out, "\n  判读边界\n");
    strbuf_append(out, "    - 本表只是数值对比：增长不等于泄漏，减少也不等于问题已解决\n");
    strbuf_append(out, "    - 两侧数据质量不同时，优先采信质量更高的一侧\n");
    strbuf_append(out, "    - 指纹只比合计；stack_id 跨内核/跨符号环境不可比\n");
    if (strcmp(d->a.kernel_release, d->b.kernel_release) != 0)
        strbuf_append(out,
                      "    - 两侧内核版本不同：部分差额来自环境差异，不是改动效果\n");
    if (strcmp(d->a.fingerprint_algorithm, d->b.fingerprint_algorithm) != 0 ||
        d->a.fingerprint_algorithm_version !=
            d->b.fingerprint_algorithm_version)
        strbuf_append(out,
                      "    - 两侧指纹算法不同：指纹口径不可直接比较\n");

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}

/* ------------------------------------------------------------------ */
/* JSON 渲染                                                          */
/* ------------------------------------------------------------------ */

static void append_indent(struct strbuf *out, int indent)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, " ");
}

static void kv_u64(struct strbuf *out, int indent, const char *key, uint64_t v,
                   int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": %llu%s\n", key, (unsigned long long)v,
                   last ? "" : ",");
}

static void kv_i64(struct strbuf *out, int indent, const char *key,
                   long long v, int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": %lld%s\n", key, v, last ? "" : ",");
}

static void kv_null(struct strbuf *out, int indent, const char *key, int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": null%s\n", key, last ? "" : ",");
}

static void kv_bool(struct strbuf *out, int indent, const char *key, int v,
                    int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": %s%s\n", key, v ? "true" : "false",
                   last ? "" : ",");
}

static void kv_str(struct strbuf *out, int indent, const char *key,
                   const char *v, int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": \"", key);
    strbuf_append_json_escaped(out, v ? v : "");
    strbuf_appendf(out, "\"%s\n", last ? "" : ",");
}

static void kv_double(struct strbuf *out, int indent, const char *key,
                      double v, int last)
{
    append_indent(out, indent);
    strbuf_appendf(out, "\"%s\": %.3f%s\n", key, v, last ? "" : ",");
}

/* 输出一个"两侧都可用才有值"的差值字段 */
static void kv_delta(struct strbuf *out, int indent, const char *key, int has,
                     uint64_t a, uint64_t b, int last)
{
    if (!has) {
        kv_null(out, indent, key, last);
        return;
    }
    kv_i64(out, indent, key, (long long)b - (long long)a, last);
}

static void render_side(struct strbuf *out, const char *name,
                        const struct session_diff_side *s, int last_side)
{
    const struct diff_ledger *l = &s->ledger;
    const struct diff_stacks *k = &s->stacks;

    append_indent(out, 2);
    strbuf_appendf(out, "\"%s\": {\n", name);

    kv_str(out, 4, "session_id", s->session_id, 0);
    kv_str(out, 4, "created_at_utc", s->created_at_utc, 0);
    kv_double(out, 4, "duration_seconds", s->duration_seconds, 0);
    kv_str(out, 4, "quality", s->quality_state, 0);
    /* 可比性前提（§11.3）：消费者据此判断该不该直接比数值 */
    kv_str(out, 4, "kernel_release", s->kernel_release, 0);
    kv_str(out, 4, "fingerprint_algorithm", s->fingerprint_algorithm, 0);
    kv_u64(out, 4, "fingerprint_algorithm_version",
           (uint64_t)s->fingerprint_algorithm_version, 0);

    /* 账本 */
    append_indent(out, 4);
    strbuf_append(out, "\"ledger\": {\n");
    kv_bool(out, 6, "available", l->available, 0);
    if (l->available) {
        kv_u64(out, 6, "alloc_events", l->alloc_events, 0);
        kv_u64(out, 6, "free_events", l->free_events, 0);
        kv_u64(out, 6, "active_objects", l->active_objects, 0);
        kv_u64(out, 6, "active_bytes", l->active_bytes, 0);
        kv_u64(out, 6, "peak_active_objects", l->peak_active_objects, 0);
        kv_u64(out, 6, "duplicate_alloc", l->duplicate_alloc, 0);
        kv_u64(out, 6, "unmatched_free", l->unmatched_free, 0);
        kv_u64(out, 6, "address_reuse", l->address_reuse, 0);
        kv_u64(out, 6, "capacity_exceeded", l->capacity_exceeded, 0);
        kv_u64(out, 6, "actual_bytes", l->actual_bytes, 0);
        kv_u64(out, 6, "expected_bytes", l->expected_bytes, 0);
        if (l->invariant_ok < 0)
            kv_null(out, 6, "invariant_ok", 1);
        else
            kv_bool(out, 6, "invariant_ok", l->invariant_ok, 1);
    } else {
        /* available=false 时不再输出字段，避免把"没采到"读成 0 */
        append_indent(out, 6);
        strbuf_append(out, "\"fields_omitted\": true\n");
    }
    append_indent(out, 4);
    strbuf_append(out, "},\n");

    /* 指纹 */
    append_indent(out, 4);
    strbuf_append(out, "\"stacks\": {\n");
    kv_bool(out, 6, "available", k->available, 0);
    if (k->available) {
        kv_u64(out, 6, "active_objects_total", k->active_objects_total, 0);
        kv_u64(out, 6, "active_bytes_total", k->active_bytes_total, 0);
        kv_u64(out, 6, "overflow_alloc_events", k->overflow_alloc_events, 0);
        kv_u64(out, 6, "alloc_with_stack", k->alloc_with_stack, 0);
        kv_u64(out, 6, "alloc_without_stack", k->alloc_without_stack, 0);
        kv_u64(out, 6, "fingerprint_total", k->fingerprint_total, 1);
    } else {
        append_indent(out, 6);
        strbuf_append(out, "\"fields_omitted\": true\n");
    }
    append_indent(out, 4);
    strbuf_append(out, "}\n");

    append_indent(out, 2);
    strbuf_appendf(out, "}%s\n", last_side ? "" : ",");
}

int session_diff_render_json(const struct session_diff *d, struct strbuf *out)
{
    const struct diff_ledger *la;
    const struct diff_ledger *lb;
    const struct diff_stacks *sa;
    const struct diff_stacks *sb;
    int both_ledger;
    int both_stacks;
    char ts[32];

    if (!d || !out)
        return KM_ERR_INVALID_ARG;

    la = &d->a.ledger;
    lb = &d->b.ledger;
    sa = &d->a.stacks;
    sb = &d->b.stacks;
    both_ledger = la->available && lb->available;
    both_stacks = sa->available && sb->available;

    strbuf_reset(out);
    km_utc_now_iso8601(ts, sizeof(ts));

    strbuf_append(out, "{\n");
    strbuf_appendf(out, "  \"schema_version\": %d,\n", KMSCOPE_SCHEMA_VERSION);
    strbuf_append(out, "  \"tool\": \"kmscope\",\n");
    strbuf_appendf(out, "  \"tool_version\": \"%s\",\n", KMSCOPE_VERSION);
    strbuf_appendf(out, "  \"generated_at_utc\": \"%s\",\n", ts);

    render_side(out, "a", &d->a, 0);
    render_side(out, "b", &d->b, 0);

    strbuf_append(out, "  \"delta\": {\n");

    append_indent(out, 4);
    strbuf_append(out, "\"ledger\": {\n");
    kv_delta(out, 6, "alloc_events", both_ledger, la->alloc_events,
             lb->alloc_events, 0);
    kv_delta(out, 6, "free_events", both_ledger, la->free_events,
             lb->free_events, 0);
    kv_delta(out, 6, "active_objects", both_ledger, la->active_objects,
             lb->active_objects, 0);
    kv_delta(out, 6, "active_bytes", both_ledger, la->active_bytes,
             lb->active_bytes, 0);
    kv_delta(out, 6, "peak_active_objects", both_ledger,
             la->peak_active_objects, lb->peak_active_objects, 0);
    kv_delta(out, 6, "duplicate_alloc", both_ledger, la->duplicate_alloc,
             lb->duplicate_alloc, 0);
    kv_delta(out, 6, "unmatched_free", both_ledger, la->unmatched_free,
             lb->unmatched_free, 0);
    kv_delta(out, 6, "address_reuse", both_ledger, la->address_reuse,
             lb->address_reuse, 0);
    kv_delta(out, 6, "capacity_exceeded", both_ledger, la->capacity_exceeded,
             lb->capacity_exceeded, 1);
    append_indent(out, 4);
    strbuf_append(out, "},\n");

    append_indent(out, 4);
    strbuf_append(out, "\"stacks\": {\n");
    kv_delta(out, 6, "active_objects_total", both_stacks,
             sa->active_objects_total, sb->active_objects_total, 0);
    kv_delta(out, 6, "active_bytes_total", both_stacks,
             sa->active_bytes_total, sb->active_bytes_total, 0);
    kv_delta(out, 6, "overflow_alloc_events", both_stacks,
             sa->overflow_alloc_events, sb->overflow_alloc_events, 1);
    append_indent(out, 4);
    strbuf_append(out, "}\n");

    strbuf_append(out, "  },\n");

    strbuf_append(out, "  \"notes\": [\n");
    strbuf_append(out,
                  "    \"本结果只是数值对比：增长不等于泄漏，减少也不等于问题已解决\",\n");
    strbuf_append(out,
                  "    \"两侧数据质量不同时，优先采信质量更高的一侧\",\n");
    strbuf_append(out,
                  "    \"指纹只比合计；stack_id 跨内核/跨符号环境不可比\",\n");
    /*
     * 可比性提示同样进 JSON：接 CI 的消费者拿不到文本，
     * 只读数值就会把环境差异当成回归。
     */
    if (strcmp(d->a.kernel_release, d->b.kernel_release) != 0)
        strbuf_append(out,
                      "    \"两侧内核版本不同：部分差额来自环境差异，不是改动效果\",\n");
    if (strcmp(d->a.fingerprint_algorithm, d->b.fingerprint_algorithm) != 0 ||
        d->a.fingerprint_algorithm_version !=
            d->b.fingerprint_algorithm_version)
        strbuf_append(out,
                      "    \"两侧指纹算法不同：指纹口径不可直接比较\",\n");
    strbuf_append(out,
                  "    \"delta 中为 null 表示至少一侧缺少该数据，不代表 0\"\n");
    strbuf_append(out, "  ]\n");
    strbuf_append(out, "}\n");

    return strbuf_failed(out) ? KM_ERR_NOMEM : KM_OK;
}
