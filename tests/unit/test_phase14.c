/*
 * test_phase14.c - 阶段 14 单元测试：会话对比与扁平键名扫描
 *
 * 设计依据：设计文档 V1.1 §18.3（会话内容）、§18.4（报告结构）
 *
 * 覆盖范围：
 *   - json_scan：整数 / 布尔 / 字符串取值，缺失与 0 必须可区分
 *   - json_scan：负值不得被当成巨大无符号数
 *   - json_scan：字符串转义还原
 *   - 会话对比：两侧字段正确读取
 *   - 文本输出：包含对照表与判读边界，缺失侧显示「—」而不是 0
 *   - JSON 输出：可被项目自带解析器解析，delta 在缺失侧为 null
 *   - 一侧未启用栈采集时，指纹差值必须为 null
 *   - 目录不存在时加载失败并给出错误
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"
#include "json.h"
#include "json_scan.h"
#include "session.h"
#include "session_diff.h"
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

#define CHECK_EQ_U64(actual, expected, msg)                           \
    do {                                                              \
        uint64_t _a = (uint64_t)(actual);                             \
        uint64_t _e = (uint64_t)(expected);                           \
        g_checks++;                                                   \
        if (_a != _e) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu "      \
                    "(%s:%d)\n", msg,                                 \
                    (unsigned long long)_e, (unsigned long long)_a,   \
                    __FILE__, __LINE__);                              \
        }                                                             \
    } while (0)

#define CHECK_EQ_STR(actual, expected, msg)                           \
    do {                                                              \
        const char *_a = (actual);                                    \
        const char *_e = (expected);                                  \
        g_checks++;                                                   \
        if (!_a || strcmp(_a, _e) != 0) {                             \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 \"%s\"，实际 \"%s\" "  \
                    "(%s:%d)\n", msg, _e, _a ? _a : "(null)",         \
                    __FILE__, __LINE__);                              \
        }                                                             \
    } while (0)

/* 测试用临时根目录（只在 /tmp 下） */
static void make_temp_root(char *out, size_t outlen)
{
    snprintf(out, outlen, "/tmp/kmscope_diff_%d", (int)getpid());
}

static void remove_tree(const char *path)
{
    char cmd[600];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) {
        /* 清理失败不影响结论 */
    }
}

/* ------------------------------------------------------------------ */
/* json_scan                                                          */
/* ------------------------------------------------------------------ */

static void test_json_scan(void)
{
    const char *doc =
        "{\n"
        "  \"active_objects\": 1791,\n"
        "  \"zero\": 0,\n"
        "  \"negative\": -5,\n"
        "  \"float_value\": 12.5,\n"
        "  \"enabled\": true,\n"
        "  \"disabled\": false,\n"
        "  \"state\": \"COMPLETE\",\n"
        "  \"escaped\": \"a\\\"b\\\\c\\nd\"\n"
        "}\n";
    uint64_t v = 12345;
    int b = -1;
    char s[64];

    printf("json_scan：取值与缺失区分\n");

    CHECK(json_scan_u64(doc, "active_objects", &v) == 0, "取到整数字段");
    CHECK_EQ_U64(v, 1791, "整数值正确");

    /* 值为 0 与键不存在必须可区分 */
    v = 12345;
    CHECK(json_scan_u64(doc, "zero", &v) == 0, "值为 0 也算取到");
    CHECK_EQ_U64(v, 0, "0 值正确");

    v = 12345;
    CHECK(json_scan_u64(doc, "missing_key", &v) == -1, "缺失键返回 -1");
    CHECK_EQ_U64(v, 12345, "缺失时不改写输出");

    /* 负数不是合法无符号值 */
    v = 12345;
    CHECK(json_scan_u64(doc, "negative", &v) == -1, "负值被拒绝");

    /* 小数不能被静默截断成整数 */
    v = 12345;
    CHECK(json_scan_u64(doc, "float_value", &v) == -1,
          "小数被拒绝而不是截断");

    CHECK(json_scan_bool(doc, "enabled", &b) == 0, "取到 true");
    CHECK(b == 1, "true 解析为 1");
    CHECK(json_scan_bool(doc, "disabled", &b) == 0, "取到 false");
    CHECK(b == 0, "false 解析为 0");
    CHECK(json_scan_bool(doc, "active_objects", &b) == -1,
          "数字不是布尔");

    CHECK(json_scan_str(doc, "state", s, sizeof(s)) == 0, "取到字符串");
    CHECK_EQ_STR(s, "COMPLETE", "字符串内容正确");

    CHECK(json_scan_str(doc, "escaped", s, sizeof(s)) == 0, "取到转义字符串");
    CHECK_EQ_STR(s, "a\"b\\c\nd", "转义被还原");

    /* 截断：必须留出结尾 NUL，不越界 */
    memset(s, 'X', sizeof(s));
    CHECK(json_scan_str(doc, "state", s, 4) == 0, "短缓冲也成功");
    CHECK_EQ_STR(s, "COM", "短缓冲按容量截断");

    /* NULL 入参安全 */
    CHECK(json_scan_u64(NULL, "x", &v) == -1, "NULL JSON 安全");
    CHECK(json_scan_u64(doc, NULL, &v) == -1, "NULL 键安全");
    CHECK(json_scan_u64(doc, "zero", NULL) == -1, "NULL 输出安全");
}

/* ------------------------------------------------------------------ */
/* 构造测试会话                                                        */
/* ------------------------------------------------------------------ */

struct session_fixture {
    uint64_t alloc_events;
    uint64_t free_events;
    uint64_t active_objects;
    uint64_t active_bytes;
    uint64_t peak_active_objects;
    uint64_t duplicate_alloc;
    uint64_t unmatched_free;
    uint64_t address_reuse;
    uint64_t capacity_exceeded;
    uint64_t actual_bytes;
    uint64_t expected_bytes;
    double duration_seconds;
    const char *quality_state;
    int with_stacks;
    uint64_t fp_objects;
    uint64_t fp_bytes;
    uint64_t fp_overflow;
    uint64_t fp_with_stack;
    uint64_t fp_without_stack;
    uint64_t fp_total;

    /* 可比性前提（§11.3）：默认两侧一致，个别用例可改成不同 */
    const char *kernel_release;
    const char *fp_algorithm;
    int fp_algorithm_version;
};

static int build_session(const char *root, const struct session_fixture *f,
                         char *out_dir, size_t outlen, char *err,
                         size_t errlen)
{
    struct km_session *s = NULL;
    struct strbuf sb;
    int rc = 0;

    if (session_create(root, &s, err, errlen) != 0 || !s)
        return -1;

    km_strlcpy(out_dir, session_path(s), outlen);

    {
        struct session_meta *m = session_meta_mutable(s);

        if (m) {
            km_strlcpy(m->kernel_release, f->kernel_release,
                       sizeof(m->kernel_release));
            km_strlcpy(m->arch, "x86_64", sizeof(m->arch));
            m->duration_seconds = f->duration_seconds;
            m->data_sources = KM_SESSION_SRC_HEAP;

            /* §11.3：指纹算法版本是 diff 的可比性前提，必须有值 */
            km_strlcpy(m->fingerprint_algorithm, f->fp_algorithm,
                       sizeof(m->fingerprint_algorithm));
            m->fingerprint_algorithm_version = f->fp_algorithm_version;
            m->stack_max_depth = 32;
            km_strlcpy(m->symbol_source, "kallsyms",
                       sizeof(m->symbol_source));
        }
    }

    strbuf_init(&sb);
    strbuf_appendf(&sb,
                   "{\n"
                   "  \"counters\": {\n"
                   "    \"alloc_events\": %llu,\n"
                   "    \"free_events\": %llu,\n"
                   "    \"active_objects\": %llu,\n"
                   "    \"active_bytes\": %llu,\n"
                   "    \"peak_active_objects\": %llu\n"
                   "  },\n"
                   "  \"anomalies\": {\n"
                   "    \"duplicate_alloc\": %llu,\n"
                   "    \"unmatched_free\": %llu,\n"
                   "    \"address_reuse\": %llu,\n"
                   "    \"capacity_exceeded\": %llu\n"
                   "  },\n"
                   "  \"invariant\": {\n"
                   "    \"ok\": %s,\n"
                   "    \"actual_bytes\": %llu,\n"
                   "    \"expected_bytes\": %llu\n"
                   "  }\n"
                   "}\n",
                   (unsigned long long)f->alloc_events,
                   (unsigned long long)f->free_events,
                   (unsigned long long)f->active_objects,
                   (unsigned long long)f->active_bytes,
                   (unsigned long long)f->peak_active_objects,
                   (unsigned long long)f->duplicate_alloc,
                   (unsigned long long)f->unmatched_free,
                   (unsigned long long)f->address_reuse,
                   (unsigned long long)f->capacity_exceeded,
                   f->actual_bytes == f->expected_bytes ? "true" : "false",
                   (unsigned long long)f->actual_bytes,
                   (unsigned long long)f->expected_bytes);
    if (session_write_json(s, "ledger.json", strbuf_cstr(&sb)) != 0)
        rc = -1;
    strbuf_free(&sb);

    if (rc == 0) {
        strbuf_init(&sb);
        strbuf_appendf(&sb,
                       "{\n"
                       "  \"state\": \"%s\",\n"
                       "  \"reasons\": []\n"
                       "}\n",
                       f->quality_state);
        if (session_write_json(s, "quality.json", strbuf_cstr(&sb)) != 0)
            rc = -1;
        strbuf_free(&sb);
    }

    if (rc == 0) {
        strbuf_init(&sb);
        strbuf_appendf(&sb,
                       "{\n"
                       "  \"enabled\": %s,\n"
                       "  \"alloc_with_stack\": %llu,\n"
                       "  \"alloc_without_stack\": %llu,\n"
                       "  \"fingerprint_total\": %llu,\n"
                       "  \"active_objects_total\": %llu,\n"
                       "  \"active_bytes_total\": %llu,\n"
                       "  \"overflow_alloc_events\": %llu,\n"
                       "  \"fingerprints\": []\n"
                       "}\n",
                       f->with_stacks ? "true" : "false",
                       (unsigned long long)f->fp_with_stack,
                       (unsigned long long)f->fp_without_stack,
                       (unsigned long long)f->fp_total,
                       (unsigned long long)f->fp_objects,
                       (unsigned long long)f->fp_bytes,
                       (unsigned long long)f->fp_overflow);
        if (session_write_json(s, "stacks.json", strbuf_cstr(&sb)) != 0)
            rc = -1;
        strbuf_free(&sb);
    }

    if (session_finish(s) != 0)
        rc = -1;

    session_close(s);
    return rc;
}

static void fixture_init(struct session_fixture *f)
{
    memset(f, 0, sizeof(*f));
    f->quality_state = "COMPLETE";
    f->kernel_release = "7.0.0-test";
    f->fp_algorithm = "bpf_get_stackid+BPF_F_FAST_STACK_CMP";
    f->fp_algorithm_version = 1;
}

/* ------------------------------------------------------------------ */
/* 对比：加载                                                          */
/* ------------------------------------------------------------------ */

static void test_diff_load(void)
{
    char root[256];
    char dir_a[512];
    char dir_b[512];
    char err[256];
    struct session_fixture fa;
    struct session_fixture fb;
    struct session_diff_side side;

    printf("对比：加载两侧会话字段\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    fixture_init(&fa);
    fa.alloc_events = 100;
    fa.free_events = 40;
    fa.active_objects = 60;
    fa.active_bytes = 4096;
    fa.peak_active_objects = 80;
    fa.duplicate_alloc = 2;
    fa.actual_bytes = 4096;
    fa.expected_bytes = 4096;
    fa.duration_seconds = 10.5;
    fa.with_stacks = 1;
    fa.fp_objects = 60;
    fa.fp_bytes = 4096;
    fa.fp_with_stack = 100;
    fa.fp_without_stack = 0;
    fa.fp_total = 3;

    fixture_init(&fb);
    fb.alloc_events = 150;
    fb.free_events = 60;
    fb.active_objects = 90;
    fb.active_bytes = 8192;
    fb.peak_active_objects = 95;
    fb.duplicate_alloc = 0;
    fb.actual_bytes = 8192;
    fb.expected_bytes = 8192;
    fb.duration_seconds = 20.0;
    fb.quality_state = "DEGRADED";
    fb.with_stacks = 1;
    fb.fp_objects = 90;
    fb.fp_bytes = 8192;
    fb.fp_with_stack = 150;
    fb.fp_without_stack = 3;
    fb.fp_total = 5;

    err[0] = '\0';
    if (build_session(root, &fa, dir_a, sizeof(dir_a), err, sizeof(err)) !=
            0 ||
        build_session(root, &fb, dir_b, sizeof(dir_b), err, sizeof(err)) !=
            0) {
        fprintf(stderr, "  [失败] 构造测试会话: %s\n", err);
        g_failures++;
        remove_tree(root);
        return;
    }

    memset(&side, 0, sizeof(side));
    CHECK(session_diff_load(dir_a, &side, err, sizeof(err)) == 0,
          "加载会话 A 成功");
    CHECK_EQ_U64(side.ledger.active_objects, 60, "A 活动对象正确");
    CHECK_EQ_U64(side.ledger.active_bytes, 4096, "A 活动字节正确");
    CHECK_EQ_U64(side.ledger.duplicate_alloc, 2, "A duplicate_alloc 正确");
    CHECK(side.ledger.invariant_ok == 1, "A 不变式成立");
    CHECK_EQ_STR(side.quality_state, "COMPLETE", "A 质量状态正确");
    CHECK(side.stacks.available == 1, "A 指纹可用");
    CHECK_EQ_U64(side.stacks.active_objects_total, 60, "A 指纹活动对象正确");
    CHECK(side.duration_seconds > 10.4 && side.duration_seconds < 10.6,
          "A 观测时长被正确读回（不是 0）");

    memset(&side, 0, sizeof(side));
    CHECK(session_diff_load(dir_b, &side, err, sizeof(err)) == 0,
          "加载会话 B 成功");
    CHECK_EQ_STR(side.quality_state, "DEGRADED", "B 质量状态正确");
    CHECK_EQ_U64(side.stacks.alloc_without_stack, 3, "B 无栈分配数正确");

    /* 目录不存在必须失败，并给出可读原因 */
    err[0] = '\0';
    CHECK(session_diff_load("/nonexistent_kmscope_diff", &side, err,
                            sizeof(err)) == -1,
          "不存在的目录加载失败");
    CHECK(err[0] != '\0', "失败时给出错误原因");

    remove_tree(root);
}

/* ------------------------------------------------------------------ */
/* 对比：文本渲染                                                      */
/* ------------------------------------------------------------------ */

static void test_diff_render_text(void)
{
    char root[256];
    char dir_a[512];
    char dir_b[512];
    char err[256];
    struct session_fixture fa;
    struct session_fixture fb;
    struct session_diff d;
    struct strbuf sb;

    printf("对比：文本对照表\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    fixture_init(&fa);
    fa.alloc_events = 100;
    fa.free_events = 40;
    fa.active_objects = 60;
    fa.active_bytes = 4096;
    fa.duration_seconds = 10.0;
    fa.with_stacks = 1;
    fa.fp_objects = 60;
    fa.fp_bytes = 4096;

    fixture_init(&fb);
    fb.alloc_events = 150;
    fb.free_events = 60;
    fb.active_objects = 90;
    fb.active_bytes = 8192;
    fb.duration_seconds = 20.0;
    fb.quality_state = "DEGRADED";
    /* B 未启用栈采集 */
    fb.with_stacks = 0;

    if (build_session(root, &fa, dir_a, sizeof(dir_a), err, sizeof(err)) !=
            0 ||
        build_session(root, &fb, dir_b, sizeof(dir_b), err, sizeof(err)) !=
            0) {
        g_failures++;
        remove_tree(root);
        return;
    }

    memset(&d, 0, sizeof(d));
    CHECK(session_diff_load(dir_a, &d.a, err, sizeof(err)) == 0, "加载 A");
    CHECK(session_diff_load(dir_b, &d.b, err, sizeof(err)) == 0, "加载 B");

    strbuf_init(&sb);
    CHECK(session_diff_render_text(&d, &sb) == KM_OK, "文本渲染成功");

    CHECK(strstr(strbuf_cstr(&sb), "会话对比（A → B）") != NULL,
          "含标题");
    CHECK(strstr(strbuf_cstr(&sb), "活动对象（会话结束）") != NULL,
          "含活动对象行");
    CHECK(strstr(strbuf_cstr(&sb), "+30") != NULL, "含对象差值 +30");
    CHECK(strstr(strbuf_cstr(&sb), "变差") != NULL, "质量变差被指出");
    CHECK(strstr(strbuf_cstr(&sb), "判读边界") != NULL, "含判读边界");
    CHECK(strstr(strbuf_cstr(&sb), "增长不等于泄漏") != NULL,
          "含因果措辞约束");
    CHECK(strstr(strbuf_cstr(&sb), "至少一侧未启用调用栈采集") != NULL,
          "缺失指纹时明确提示");

    /* 两侧环境一致时必须说"一致"，不能省略这段 */
    CHECK(strstr(strbuf_cstr(&sb), "可比性") != NULL, "含可比性说明");
    CHECK(strstr(strbuf_cstr(&sb), "内核版本与指纹算法一致") != NULL,
          "环境一致时明确说明");

    /* 缺失侧必须是「—」，不能是 0 */
    {
        const char *p = strstr(strbuf_cstr(&sb), "指纹活动对象");
        const char *line_end;

        CHECK(p != NULL, "含指纹活动对象行");
        if (p) {
            line_end = strchr(p, '\n');
            CHECK(line_end != NULL, "指纹行有换行");
            if (line_end) {
                char line[256];
                size_t n = (size_t)(line_end - p);

                if (n >= sizeof(line))
                    n = sizeof(line) - 1;
                memcpy(line, p, n);
                line[n] = '\0';
                CHECK(strstr(line, "—") != NULL,
                      "缺失侧显示「—」而不是 0");
            }
        }
    }

    /* 参数校验 */
    CHECK(session_diff_render_text(NULL, &sb) == KM_ERR_INVALID_ARG,
          "NULL 对比结果被拒绝");
    CHECK(session_diff_render_text(&d, NULL) == KM_ERR_INVALID_ARG,
          "NULL 输出被拒绝");

    strbuf_free(&sb);
    remove_tree(root);
}

/*
 * 环境不一致时必须在表格之前提示（§11.3 可比性前提）。
 *
 * 为什么这条重要：diff 的数值差看起来是"改动的效果"，
 * 但若两侧内核版本或指纹算法不同，差额里混着环境因素。
 * 不提示就会让读者把环境差异当成回归。
 */
static void test_diff_comparability(void)
{
    char root[256];
    char dir_a[512];
    char dir_b[512];
    char err[256];
    struct session_fixture fa;
    struct session_fixture fb;
    struct session_diff d;
    struct strbuf sb;

    printf("对比：环境不一致时提示可比性\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    fixture_init(&fa);
    fa.alloc_events = 100;
    fa.active_objects = 60;
    fa.active_bytes = 4096;
    fa.with_stacks = 1;
    fa.fp_objects = 60;
    fa.fp_bytes = 4096;

    fixture_init(&fb);
    fb.kernel_release = "7.1.0-other";
    fb.fp_algorithm_version = 2;
    fb.alloc_events = 150;
    fb.active_objects = 90;
    fb.active_bytes = 8192;

    if (build_session(root, &fa, dir_a, sizeof(dir_a), err, sizeof(err)) !=
            0 ||
        build_session(root, &fb, dir_b, sizeof(dir_b), err, sizeof(err)) !=
            0) {
        g_failures++;
        remove_tree(root);
        return;
    }

    memset(&d, 0, sizeof(d));
    CHECK(session_diff_load(dir_a, &d.a, err, sizeof(err)) == 0, "加载 A");
    CHECK(session_diff_load(dir_b, &d.b, err, sizeof(err)) == 0, "加载 B");

    strbuf_init(&sb);
    CHECK(session_diff_render_text(&d, &sb) == KM_OK, "文本渲染成功");

    {
        const char *t = strbuf_cstr(&sb);

        CHECK(strstr(t, "7.1.0-other") != NULL, "显示 B 的内核版本");
        CHECK(strstr(t, "← 不同") != NULL, "标出不一致项");
        CHECK(strstr(t, "内核版本不同") != NULL, "判读边界提示内核差异");
        CHECK(strstr(t, "指纹算法不同") != NULL, "判读边界提示算法差异");

        /*
         * 提示必须出现在表格之前：读者可能只看表格就下结论。
         * 用位置比较而不是"存在"断言。
         */
        {
            const char *cmp = strstr(t, "可比性");
            const char *hdr = strstr(t, "指标");

            CHECK(cmp != NULL && hdr != NULL && cmp < hdr,
                  "可比性提示在表格之前");
        }
    }

    strbuf_free(&sb);
    remove_tree(root);
}

/* ------------------------------------------------------------------ */
/* 对比：JSON 渲染                                                     */
/* ------------------------------------------------------------------ */

static void test_diff_render_json(void)
{
    char root[256];
    char dir_a[512];
    char dir_b[512];
    char err[256];
    struct session_fixture fa;
    struct session_fixture fb;
    struct session_diff d;
    struct strbuf sb;
    struct json_doc doc;

    printf("对比：JSON 差异对象\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    fixture_init(&fa);
    fa.alloc_events = 100;
    fa.active_objects = 60;
    fa.active_bytes = 4096;
    fa.duration_seconds = 10.0;
    fa.with_stacks = 1;
    fa.fp_objects = 60;
    fa.fp_bytes = 4096;
    fa.fp_overflow = 0;

    fixture_init(&fb);
    fb.alloc_events = 150;
    fb.active_objects = 90;
    fb.active_bytes = 8192;
    fb.duration_seconds = 20.0;
    fb.with_stacks = 0;

    if (build_session(root, &fa, dir_a, sizeof(dir_a), err, sizeof(err)) !=
            0 ||
        build_session(root, &fb, dir_b, sizeof(dir_b), err, sizeof(err)) !=
            0) {
        g_failures++;
        remove_tree(root);
        return;
    }

    memset(&d, 0, sizeof(d));
    CHECK(session_diff_load(dir_a, &d.a, err, sizeof(err)) == 0, "加载 A");
    CHECK(session_diff_load(dir_b, &d.b, err, sizeof(err)) == 0, "加载 B");

    strbuf_init(&sb);
    CHECK(session_diff_render_json(&d, &sb) == KM_OK, "JSON 渲染成功");

    /* 生成的 JSON 必须能被项目自带解析器解析（结构合法性的硬验证） */
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "生成的 JSON 可被解析");
    if (json_root(&doc)) {
        const struct json_node *root = json_root(&doc);
        const struct json_node *delta = json_member(root, "delta");
        const struct json_node *dl;
        const struct json_node *ds;

        CHECK(delta != NULL, "含 delta 对象");
        dl = json_member(delta, "ledger");
        ds = json_member(delta, "stacks");
        CHECK(dl != NULL, "含 ledger 差值");
        CHECK(ds != NULL, "含 stacks 差值");

        CHECK(json_int(json_member(dl, "active_objects"), -999) == 30,
              "活动对象差值 = +30");

        /*
         * 一侧未启用栈采集：stacks 差值必须为 null。
         * 若输出 0，消费者会误以为"指纹数量没变"。
         */
        CHECK(json_is_null(json_member(ds, "active_objects_total")) == 1,
              "指纹差值在缺失侧为 null");

        /* 两侧都有的账本差值不能是 null */
        CHECK(json_is_null(json_member(dl, "alloc_events")) == 0,
              "账本差值非 null");
    }
    json_destroy(&doc);

    /* 两侧都启用栈采集时，差值必须是数字 */
    d.b.stacks.available = 1;
    d.b.stacks.active_objects_total = 100;
    d.b.stacks.active_bytes_total = 8192;
    strbuf_reset(&sb);
    CHECK(session_diff_render_json(&d, &sb) == KM_OK, "两侧可用时渲染成功");
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "两侧可用时 JSON 合法");
    if (json_root(&doc)) {
        const struct json_node *ds =
            json_member(json_member(json_root(&doc), "delta"), "stacks");

        CHECK(json_int(json_member(ds, "active_objects_total"), -999) == 40,
              "两侧可用时指纹差值 = +40");
    }
    json_destroy(&doc);

    strbuf_free(&sb);
    remove_tree(root);
}

/* ------------------------------------------------------------------ */
/* 对比：不变式缺失时不能假装成立                                       */
/* ------------------------------------------------------------------ */

static void test_diff_invariant_unknown(void)
{
    char root[256];
    char dir_a[512];
    char dir_b[512];
    char err[256];
    struct session_fixture fa;
    struct session_fixture fb;
    struct session_diff d;
    struct strbuf sb;

    printf("对比：不变式字段缺失时标记为未知\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    fixture_init(&fa);
    fa.actual_bytes = 100;
    fa.expected_bytes = 100;

    fixture_init(&fb);
    fb.actual_bytes = 100;
    fb.expected_bytes = 200; /* 不成立 */

    if (build_session(root, &fa, dir_a, sizeof(dir_a), err, sizeof(err)) !=
            0 ||
        build_session(root, &fb, dir_b, sizeof(dir_b), err, sizeof(err)) !=
            0) {
        g_failures++;
        remove_tree(root);
        return;
    }

    memset(&d, 0, sizeof(d));
    CHECK(session_diff_load(dir_a, &d.a, err, sizeof(err)) == 0, "加载 A");
    CHECK(session_diff_load(dir_b, &d.b, err, sizeof(err)) == 0, "加载 B");
    CHECK(d.a.ledger.invariant_ok == 1, "A 不变式成立");
    CHECK(d.b.ledger.invariant_ok == 0, "B 不变式不成立");

    /* 手工抹掉 B 的字节字段：必须变成「不可用」，不能默认成立 */
    d.b.ledger.actual_bytes = 0;
    d.b.ledger.expected_bytes = 0;
    d.b.ledger.invariant_ok = -1;

    strbuf_init(&sb);
    CHECK(session_diff_render_text(&d, &sb) == KM_OK, "渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "不可用") != NULL,
          "未知不变式显示为不可用");

    strbuf_free(&sb);
    remove_tree(root);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 14 单元测试（会话对比）\n");
    printf("=================================================\n\n");

    test_json_scan();
    test_diff_load();
    test_diff_render_text();
    test_diff_comparability();
    test_diff_render_json();
    test_diff_invariant_unknown();

    printf("\n-------------------------------------------------\n");
    printf("断言总数: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败\n");
    return 1;
}
