/*
 * test_phase9.c - 阶段 9 单元测试：JSON 解析器
 *
 * 设计依据：设计文档 V1.1 §18.2（配置文件）、§18.3（会话内容）
 *
 * 为什么这个组件需要重点测试
 * ========================
 * 它要读取两类外部输入：
 *   1. 用户手写的配置文件（可能含笔误）
 *   2. 本工具自己写出的会话文件（可能被截断或损坏）
 *
 * 两类输入都不能导致崩溃、死循环或静默错误。因此必须验证：
 *   - 合法输入全部正确解析
 *   - 非法输入给出行号级错误而非崩溃
 *   - 边界情形（空、超深、超长、代理对）安全处理
 *   - arena 释放不泄漏（用重复解析检测）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "json.h"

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

#define CHECK_EQ_U64(a, b, msg)                                       \
    do {                                                              \
        uint64_t _a = (uint64_t)(a);                                  \
        uint64_t _b = (uint64_t)(b);                                  \
        g_checks++;                                                   \
        if (_a != _b) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu "      \
                    "(%s:%d)\n", msg,                                 \
                    (unsigned long long)_b, (unsigned long long)_a,   \
                    __FILE__, __LINE__);                              \
        }                                                             \
    } while (0)

/* 辅助：解析并断言成功 */
static int parse_ok(struct json_doc *doc, const char *text)
{
    return json_parse(doc, text, strlen(text)) == 0;
}

/* 辅助：解析并断言失败 */
static int parse_fail(struct json_doc *doc, const char *text)
{
    return json_parse(doc, text, strlen(text)) != 0;
}

/* ------------------------------------------------------------------ */
/* 基本类型                                                            */
/* ------------------------------------------------------------------ */

static void test_basic_types(void)
{
    struct json_doc doc;

    printf("JSON：基本类型解析\n");

    /* null */
    CHECK(parse_ok(&doc, "null"), "解析 null");
    CHECK(json_type_of(json_root(&doc)) == JSON_NULL, "类型为 NULL");
    CHECK(json_is_null(json_root(&doc)), "is_null 为真");
    json_destroy(&doc);

    /* true / false */
    CHECK(parse_ok(&doc, "true"), "解析 true");
    CHECK(json_bool(json_root(&doc), -1) == 1, "true 取值为 1");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "false"), "解析 false");
    CHECK(json_bool(json_root(&doc), -1) == 0, "false 取值为 0");
    json_destroy(&doc);

    /* 整数 / 负数 / 小数 / 指数 */
    CHECK(parse_ok(&doc, "42"), "解析 42");
    CHECK(json_int(json_root(&doc), -1) == 42, "整数取值正确");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "-17"), "解析负数");
    CHECK(json_int(json_root(&doc), 0) == -17, "负数取值正确");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "3.5"), "解析小数");
    CHECK(json_number(json_root(&doc), 0) > 3.49 &&
              json_number(json_root(&doc), 0) < 3.51,
          "小数取值正确");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "1e3"), "解析指数");
    CHECK(json_number(json_root(&doc), 0) == 1000.0, "指数取值正确");
    json_destroy(&doc);

    /* 字符串 */
    CHECK(parse_ok(&doc, "\"hello\""), "解析字符串");
    CHECK(strcmp(json_string(json_root(&doc), ""), "hello") == 0,
          "字符串取值正确");
    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* 字符串转义                                                          */
/* ------------------------------------------------------------------ */

static void test_string_escapes(void)
{
    struct json_doc doc;

    printf("JSON：字符串转义\n");

    CHECK(parse_ok(&doc, "\"a\\\"b\""), "解析转义引号");
    CHECK(strcmp(json_string(json_root(&doc), ""), "a\"b") == 0,
          "转义引号还原正确");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "\"a\\\\b\""), "解析转义反斜杠");
    CHECK(strcmp(json_string(json_root(&doc), ""), "a\\b") == 0,
          "转义反斜杠还原正确");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "\"a\\nb\\tc\""), "解析换行与制表");
    CHECK(strcmp(json_string(json_root(&doc), ""), "a\nb\tc") == 0,
          "换行/制表还原正确");
    json_destroy(&doc);

    /* \u 基本多文种平面 */
    CHECK(parse_ok(&doc, "\"\\u4e2d\\u6587\""), "解析 \\u 中文");
    CHECK(strcmp(json_string(json_root(&doc), ""), "中文") == 0,
          "中文还原正确");
    json_destroy(&doc);

    /*
     * 代理对：U+1F600 (😀) = \uD83D\uDE00
     * 这是最容易写错的地方——若不处理代理对会输出两个畸形字符。
     */
    CHECK(parse_ok(&doc, "\"\\uD83D\\uDE00\""), "解析代理对");
    CHECK(strcmp(json_string(json_root(&doc), ""), "\xF0\x9F\x98\x80") == 0,
          "代理对合成正确的 UTF-8");
    json_destroy(&doc);

    /* 斜杠转义（RFC 允许但非必需） */
    CHECK(parse_ok(&doc, "\"a\\/b\""), "解析转义斜杠");
    CHECK(strcmp(json_string(json_root(&doc), ""), "a/b") == 0,
          "斜杠还原正确");
    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* 复合结构                                                            */
/* ------------------------------------------------------------------ */

static void test_structures(void)
{
    struct json_doc doc;
    const struct json_node *root;

    printf("JSON：对象与数组\n");

    CHECK(parse_ok(&doc, "{\"a\":1,\"b\":[1,2,3]}"), "解析嵌套结构");
    root = json_root(&doc);

    CHECK(json_type_of(root) == JSON_OBJECT, "根是对象");
    CHECK(json_object_size(root) == 2, "对象有 2 个成员");
    CHECK(json_int(json_member(root, "a"), 0) == 1, "成员 a = 1");

    {
        const struct json_node *arr = json_member(root, "b");

        CHECK(json_array_size(arr) == 3, "数组有 3 个元素");
        CHECK(json_int(json_array_at(arr, 0), 0) == 1, "元素 0 = 1");
        CHECK(json_int(json_array_at(arr, 2), 0) == 3, "元素 2 = 3");
        CHECK(json_array_at(arr, 3) == NULL, "越界返回 NULL");
    }

    json_destroy(&doc);

    /* 空对象 / 空数组 */
    CHECK(parse_ok(&doc, "{}"), "解析空对象");
    CHECK(json_object_size(json_root(&doc)) == 0, "空对象成员数为 0");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "[]"), "解析空数组");
    CHECK(json_array_size(json_root(&doc)) == 0, "空数组元素数为 0");
    json_destroy(&doc);

    /* 路径访问 */
    CHECK(parse_ok(&doc,
                    "{\"collector\":{\"enable_heap\":true},"
                    "\"sampling\":{\"buddy_interval_ms\":1000}}"),
          "解析多层配置");
    CHECK(json_bool(json_get(json_root(&doc), "collector.enable_heap"), 0)
              == 1,
          "路径访问 collector.enable_heap");
    CHECK(json_int(json_get(json_root(&doc), "sampling.buddy_interval_ms"),
                   0) == 1000,
          "路径访问 sampling.buddy_interval_ms");
    CHECK(json_get(json_root(&doc), "collector.missing") == NULL,
          "不存在的路径返回 NULL");
    CHECK(json_get(json_root(&doc), "nope.a.b") == NULL,
          "首层缺失返回 NULL");
    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* 非法输入                                                            */
/* ------------------------------------------------------------------ */

static void test_invalid_input(void)
{
    struct json_doc doc;

    printf("JSON：非法输入的拒绝\n");

    /* 尾逗号：JSON 不允许，必须拒绝 */
    CHECK(parse_fail(&doc, "{\"a\":1,}"), "拒绝对象尾逗号");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "[1,2,]"), "拒绝数组尾逗号");
    json_destroy(&doc);

    /* 单引号 */
    CHECK(parse_fail(&doc, "{'a':1}"), "拒绝单引号键");
    json_destroy(&doc);

    /* 注释 */
    CHECK(parse_fail(&doc, "{\"a\":1 /*c*/}"), "拒绝注释");
    json_destroy(&doc);

    /* 未闭合 */
    CHECK(parse_fail(&doc, "{\"a\":1"), "拒绝未闭合对象");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "[1,2"), "拒绝未闭合数组");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "\"abc"), "拒绝未闭合字符串");
    json_destroy(&doc);

    /* 裸换行在字符串内 */
    CHECK(parse_fail(&doc, "\"a\nb\""), "拒绝字符串内裸换行");
    json_destroy(&doc);

    /* 键缺少引号 */
    CHECK(parse_fail(&doc, "{a:1}"), "拒绝无引号的键");
    json_destroy(&doc);

    /* 缺少冒号 */
    CHECK(parse_fail(&doc, "{\"a\" 1}"), "拒绝缺少冒号");
    json_destroy(&doc);

    /* NaN / Infinity */
    CHECK(parse_fail(&doc, "NaN"), "拒绝 NaN");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "Infinity"), "拒绝 Infinity");
    json_destroy(&doc);

    /* 根之后有多余内容 */
    CHECK(parse_fail(&doc, "{} {}"), "拒绝根值后的多余内容");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "1 2"), "拒绝两个根值");
    json_destroy(&doc);

    /* 空输入 */
    CHECK(parse_fail(&doc, ""), "拒绝空输入");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "   "), "拒绝纯空白输入");
    json_destroy(&doc);

    /* 孤立代理对 */
    CHECK(parse_fail(&doc, "\"\\uD83D\""), "拒绝孤立的高位代理");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "\"\\uDE00\""), "拒绝孤立的低位代理");
    json_destroy(&doc);

    /* 非法 \u 十六进制 */
    CHECK(parse_fail(&doc, "\"\\uZZZZ\""), "拒绝非法 \\u 字符");
    json_destroy(&doc);

    /* 非法转义 */
    CHECK(parse_fail(&doc, "\"\\q\""), "拒绝未知转义");
    json_destroy(&doc);

    /* 数字格式 */
    CHECK(parse_fail(&doc, "01"), "拒绝前导零");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "1."), "拒绝小数点后无数字");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "-"), "拒绝只有负号");
    json_destroy(&doc);

    CHECK(parse_fail(&doc, "1e"), "拒绝指数无数字");
    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* 错误定位                                                            */
/* ------------------------------------------------------------------ */

static void test_error_position(void)
{
    struct json_doc doc;

    printf("JSON：错误位置可定位\n");

    /*
     * 第 2 行第 5 列附近有一个非法字符。
     * 行号必须准确，否则使用者无法快速定位配置笔误。
     */
    CHECK(parse_fail(&doc, "{\n  \"a\": 1\n  \"b\": 2\n}"),
          "拒绝缺少逗号的对象");
    CHECK(json_error(&doc) != NULL, "给出错误描述");
    CHECK_EQ_U64(json_error_line(&doc), 3, "错误行号为 3（缺少逗号的下一行）");
    json_destroy(&doc);

    /* 空输入时错误描述非空 */
    CHECK(parse_fail(&doc, "{"), "拒绝单个左花括号");
    CHECK(json_error(&doc) != NULL, "给出错误描述");
    json_destroy(&doc);

    /* 成功时错误为 NULL */
    CHECK(parse_ok(&doc, "{}"), "解析成功");
    CHECK(json_error(&doc) == NULL, "成功后无错误描述");
    json_destroy(&doc);
}

/* ------------------------------------------------------------------ */
/* 边界与防御                                                          */
/* ------------------------------------------------------------------ */

static void test_depth_limit(void)
{
    struct json_doc doc;
    char buf[512];
    size_t i;
    int rc;

    printf("JSON：嵌套深度限制\n");

    /*
     * 构造 KM_JSON_MAX_DEPTH 层嵌套数组。
     * 超过限制必须拒绝而不是栈溢出。
     */
    {
        size_t depth = KM_JSON_MAX_DEPTH + 10;

        for (i = 0; i < depth && i < sizeof(buf) / 2; i++)
            buf[i] = '[';
        buf[i] = '\0';

        rc = json_parse(&doc, buf, strlen(buf));
        CHECK(rc != 0, "超深嵌套被拒绝（不崩溃）");
        json_destroy(&doc);
    }

    /* 合理深度必须正常解析 */
    {
        size_t depth = 8;

        for (i = 0; i < depth; i++)
            buf[i] = '[';
        for (i = 0; i < depth; i++)
            buf[depth + i] = ']';
        buf[depth * 2] = '\0';

        rc = json_parse(&doc, buf, strlen(buf));
        CHECK(rc == 0, "8 层嵌套正常解析");
        json_destroy(&doc);
    }
}

static void test_large_numbers(void)
{
    struct json_doc doc;

    printf("JSON：超大整数的处理\n");

    /*
     * 2^53 是 double 能精确表示的最大整数边界。
     * 超过这个值必须返回默认值，而不是静默截断成错误的数。
     */
    CHECK(parse_ok(&doc, "9007199254740992"), "解析 2^53");
    CHECK(json_int(json_root(&doc), -1) == -1,
          "恰好 2^53 超出精确范围，返回默认值");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "9007199254740991"), "解析 2^53-1");
    CHECK(json_int(json_root(&doc), -1) == 9007199254740991LL,
          "2^53-1 可精确表示");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "-1"), "解析 -1");
    CHECK(json_uint(json_root(&doc), 999) == 999,
          "负数取 uint 返回默认值");
    json_destroy(&doc);
}

static void test_file_io(void)
{
    struct json_doc doc;
    char path[256];
    FILE *fp;
    int rc;

    printf("JSON：文件读取\n");

    snprintf(path, sizeof(path), "/tmp/kmscope_json_%d.json",
             (int)getpid());

    fp = fopen(path, "w");
    CHECK(fp != NULL, "创建临时文件");
    if (fp) {
        fputs("{\"ok\": true, \"v\": 7}\n", fp);
        fclose(fp);

        rc = json_parse_file(&doc, path);
        CHECK(rc == 0, "成功解析文件");
        CHECK(json_bool(json_get(json_root(&doc), "ok"), 0) == 1,
              "文件内容正确");
        CHECK(json_int(json_get(json_root(&doc), "v"), 0) == 7,
              "数值正确");
        json_destroy(&doc);

        unlink(path);
    }

    /* 不存在的文件必须返回失败而非崩溃 */
    rc = json_parse_file(&doc, "/nonexistent_kmscope_test/x.json");
    CHECK(rc != 0, "不存在的文件返回失败");
    CHECK(json_error(&doc) != NULL, "给出错误描述");
    json_destroy(&doc);
}

static void test_repeated_parse_no_leak(void)
{
    struct json_doc doc;
    int i;
    int all_ok = 1;

    printf("JSON：重复解析（arena 不泄漏）\n");

    /*
     * 重复解析 200 次。若 arena 有泄漏，长时间运行的 report/analyze
     * 会累积内存——而这两个命令正是要反复读会话文件的。
     *
     * 注意：这里无法直接测内存，但可以验证每次解析结果一致，
     * 且不会因资源耗尽而失败。真正的泄漏由 valgrind/asan 发现。
     */
    for (i = 0; i < 200; i++) {
        if (json_parse(&doc, "{\"a\":[1,2,3],\"b\":\"xyz\"}",
                       strlen("{\"a\":[1,2,3],\"b\":\"xyz\"}")) != 0) {
            all_ok = 0;
            break;
        }
        if (json_int(json_array_at(json_get(json_root(&doc), "a"), 1),
                     0) != 2)
            all_ok = 0;
        json_destroy(&doc);
    }

    CHECK(all_ok, "200 次重复解析全部成功且结果一致");
}

static void test_null_safety(void)
{
    struct json_doc doc;

    printf("JSON：空指针防御\n");

    CHECK(json_parse(NULL, "{}", 2) != 0, "doc=NULL 返回失败");
    CHECK(json_root(NULL) == NULL, "root(NULL) 返回 NULL");
    CHECK(json_type_of(NULL) == JSON_NULL, "type_of(NULL) 为 NULL 类型");
    CHECK(json_is_null(NULL) == 1, "is_null(NULL) 为真");
    CHECK(json_bool(NULL, 42) == 42, "bool(NULL) 返回默认值");
    CHECK(json_int(NULL, 42) == 42, "int(NULL) 返回默认值");
    CHECK(json_string(NULL, "def") != NULL, "string(NULL) 返回默认值");
    CHECK(json_member(NULL, "k") == NULL, "member(NULL) 返回 NULL");
    CHECK(json_get(NULL, "a") == NULL, "get(NULL) 返回 NULL");
    CHECK(json_array_size(NULL) == 0, "array_size(NULL) 为 0");
    CHECK(json_object_size(NULL) == 0, "object_size(NULL) 为 0");

    /* destroy 对清零的 doc 安全 */
    memset(&doc, 0, sizeof(doc));
    json_destroy(&doc);
    CHECK(1, "destroy 对空文档安全");

    /* 双重 destroy 安全（destroy 内部 memset） */
    json_destroy(&doc);
    CHECK(1, "双重 destroy 安全");
}

static void test_bool_lenient(void)
{
    struct json_doc doc;

    printf("JSON：宽松布尔（兼容手写配置）\n");

    CHECK(parse_ok(&doc, "true"), "解析 true");
    CHECK(json_bool_lenient(json_root(&doc), -1) == 1, "true -> 1");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "1"), "解析 1");
    CHECK(json_bool_lenient(json_root(&doc), -1) == 1, "数值 1 -> 1");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "0"), "解析 0");
    CHECK(json_bool_lenient(json_root(&doc), -1) == 0, "数值 0 -> 0");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "2"), "解析 2");
    CHECK(json_bool_lenient(json_root(&doc), -1) == -1,
          "数值 2 不猜，返回默认值");
    json_destroy(&doc);

    CHECK(parse_ok(&doc, "\"yes\""), "解析字符串");
    CHECK(json_bool_lenient(json_root(&doc), -1) == -1,
          "字符串不猜，返回默认值");
    json_destroy(&doc);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 9 单元测试（JSON 解析器）\n");
    printf("=================================================\n\n");

    test_basic_types();
    test_string_escapes();
    test_structures();
    test_invalid_input();
    test_error_position();
    test_depth_limit();
    test_large_numbers();
    test_file_io();
    test_repeated_parse_no_leak();
    test_null_safety();
    test_bool_lenient();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
