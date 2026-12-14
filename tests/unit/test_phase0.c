/*
 * test_phase0.c - 阶段 0 单元测试
 *
 * 覆盖（设计文档 §20.1 单元测试层）：
 *   - buddyinfo 解析：单/多 Zone、空行、异常字段、order 数量
 *   - meminfo 字段提取：精确匹配，避免前缀误匹配
 *   - tracepoint format 解析：字段名/偏移/大小/有符号性
 *   - JSON 字符串转义（含截断 UTF-8 的安全替换）
 *   - 工具函数：trim / strlcpy / UTF-8 残片清理
 *
 * 测试使用进程内临时文件，不依赖目标内核状态，可在任何 Linux 上运行。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "capability.h"
#include "common.h"
#include "fsutil.h"
#include "procfs.h"
#include "strbuf.h"
#include "tracefs.h"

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
        unsigned long long a_ = (unsigned long long)(actual);         \
        unsigned long long e_ = (unsigned long long)(expected);       \
        g_checks++;                                                   \
        if (a_ != e_) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu (%s:%d)\n", \
                    msg, e_, a_, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

/* 创建临时文件并写入内容，返回路径（调用方负责 unlink） */
static int make_temp_file(char *path, size_t pathlen, const char *content)
{
    int fd;
    FILE *fp;

    snprintf(path, pathlen, "/tmp/kmscope_test_XXXXXX");
    fd = mkstemp(path);
    if (fd < 0)
        return -1;

    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(path);
        return -1;
    }
    fputs(content, fp);
    fclose(fp);
    return 0;
}

static void test_buddy_parse_multi_zone(void)
{
    const char *content =
        "Node 0, zone      DMA      1      1      1      0      2      1      1      0      1      1      3 \n"
        "Node 0, zone    DMA32   1234    567    89     12     3      0      0      0      0      0      0 \n"
        "\n"
        "Node 1, zone   Normal      0      0      0      0      5      4      3      2      1      0      0 \n";
    char path[256];
    struct buddy_snapshot snap;
    char err[256];

    printf("test_buddy_parse_multi_zone\n");

    CHECK(make_temp_file(path, sizeof(path), content) == 0, "创建临时 buddyinfo");

    CHECK(buddy_snapshot_parse_file(path, &snap, err, sizeof(err)) == KM_OK,
          "多 Zone buddyinfo 解析成功");
    CHECK_EQ_U64(snap.zone_count, 3, "Zone 数量");
    CHECK_EQ_U64(snap.bad_line_count, 0, "无异常行");

    CHECK(strcmp(snap.zones[0].node_name, "0") == 0, "Node 名称解析");
    CHECK(strcmp(snap.zones[0].zone_name, "DMA") == 0, "Zone 名称解析");
    CHECK_EQ_U64(snap.zones[0].order_count, 11, "Order 数量");
    CHECK_EQ_U64(snap.zones[0].orders[0].free_blocks, 1, "Order 0 空闲块");
    CHECK_EQ_U64(snap.zones[0].orders[4].free_blocks, 2, "Order 4 空闲块");

    CHECK(strcmp(snap.zones[1].zone_name, "DMA32") == 0, "第二个 Zone 名称");
    CHECK(strcmp(snap.zones[2].node_name, "1") == 0, "第二个 Node 名称");
    CHECK(strcmp(snap.zones[2].zone_name, "Normal") == 0, "Node 1 Zone 名称");

    buddy_snapshot_free(&snap);
    unlink(path);
}

static void test_buddy_parse_bad_lines(void)
{
    const char *content =
        "Node 0, zone      DMA      1      2      3\n"
        "garbage line without zone keyword\n"
        "Node 0, zone   Normal      1      x      3\n"
        "\n"
        "Node 1, zone   Movable      9      8      7\n";
    char path[256];
    struct buddy_snapshot snap;
    char err[256];

    printf("test_buddy_parse_bad_lines\n");

    CHECK(make_temp_file(path, sizeof(path), content) == 0, "创建临时 buddyinfo");
    CHECK(buddy_snapshot_parse_file(path, &snap, err, sizeof(err)) == KM_OK,
          "含异常行的文件仍可解析");
    CHECK_EQ_U64(snap.zone_count, 2, "仅统计可解析 Zone");
    CHECK_EQ_U64(snap.bad_line_count, 2, "异常行计数");

    buddy_snapshot_free(&snap);
    unlink(path);
}

static void test_buddy_parse_missing_file(void)
{
    struct buddy_snapshot snap;
    char err[256];

    printf("test_buddy_parse_missing_file\n");

    CHECK(buddy_snapshot_parse_file("/nonexistent/buddyinfo", &snap, err,
                                    sizeof(err)) != KM_OK,
          "不存在的文件应返回错误");
    CHECK(err[0] != '\0', "错误信息非空");
    CHECK_EQ_U64(snap.zone_count, 0, "失败时无 Zone");
}

static void test_buddy_metrics(void)
{
    const char *content =
        "Node 0, zone   Normal      1      2      3      4      5\n";
    char path[256];
    struct buddy_snapshot snap;
    char err[256];
    uint64_t blocks;
    uint64_t bytes;

    printf("test_buddy_metrics\n");

    CHECK(make_temp_file(path, sizeof(path), content) == 0, "创建临时 buddyinfo");
    CHECK(buddy_snapshot_parse_file(path, &snap, err, sizeof(err)) == KM_OK,
          "解析成功");

    /* Order>=2 的块数: 3+4+5 = 12 */
    blocks = buddy_snapshot_blocks_from_order(&snap.zones[0], 2);
    CHECK_EQ_U64(blocks, 12, "Order>=2 块数");

    /*
     * 空闲字节估算（页大小 4096）:
     * 1*2^0 + 2*2^1 + 3*2^2 + 4*2^3 + 5*2^4 = 1+4+12+32+80 = 129 页
     * 129 * 4096 = 528384
     */
    bytes = buddy_snapshot_free_bytes(&snap.zones[0], 4096);
    CHECK_EQ_U64(bytes, 528384, "空闲字节估算");

    buddy_snapshot_free(&snap);
    unlink(path);
}

static void test_meminfo_lookup(void)
{
    const char *content =
        "MemTotal:       16384000 kB\n"
        "MemFree:         1234567 kB\n"
        "CmaTotal:         131072 kB\n"
        "CmaFree:           65536 kB\n"
        "CmaTotalFake:     999999 kB\n";

    uint64_t v = 0;

    printf("test_meminfo_lookup\n");

    CHECK(meminfo_lookup_kb(content, "CmaTotal", &v) == 1, "CmaTotal 可找到");
    CHECK_EQ_U64(v, 131072, "CmaTotal 值");

    CHECK(meminfo_lookup_kb(content, "CmaFree", &v) == 1, "CmaFree 可找到");
    CHECK_EQ_U64(v, 65536, "CmaFree 值");

    CHECK(meminfo_lookup_kb(content, "MemTotal", &v) == 1, "MemTotal 可找到");
    CHECK_EQ_U64(v, 16384000, "MemTotal 值");

    /* 关键：CmaTotal 不能误匹配 CmaTotalFake */
    CHECK(meminfo_lookup_kb(content, "CmaTot", &v) == 0,
          "非完整 key 不应匹配（缺少冒号）");

    CHECK(meminfo_lookup_kb(content, "NotExist", &v) == 0, "不存在的 key 返回 0");
}

static void test_tracepoint_format_parse(void)
{
    const char *content =
        "name: kmalloc\n"
        "ID: 1024\n"
        "format:\n"
        "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
        "\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
        "\tfield:unsigned long call_site;\toffset:8;\tsize:8;\tsigned:0;\n"
        "\tfield:const void * ptr;\toffset:16;\tsize:8;\tsigned:0;\n"
        "\tfield:size_t bytes_req;\toffset:24;\tsize:8;\tsigned:0;\n"
        "\tfield:size_t bytes_alloc;\toffset:32;\tsize:8;\tsigned:0;\n"
        "\tfield:int gfp_flags;\toffset:40;\tsize:4;\tsigned:1;\n";
    char path[256];
    struct tracepoint_format fmt;
    char err[256];
    int idx;

    printf("test_tracepoint_format_parse\n");

    CHECK(make_temp_file(path, sizeof(path), content) == 0, "创建临时 format");
    CHECK(tracefs_parse_format(path, "kmem/kmalloc", &fmt, err, sizeof(err)) ==
              KM_OK,
          "format 解析成功");

    CHECK_EQ_U64(fmt.id, 1024, "事件 ID");
    CHECK_EQ_U64(fmt.field_count, 7, "字段数量");
    CHECK(fmt.has_common_type == 1, "识别 common_type");

    idx = tracepoint_find_field(&fmt, "common_type");
    CHECK(idx >= 0, "找到 common_type");
    CHECK_EQ_U64(fmt.fields[idx].offset, 0, "common_type offset");
    CHECK_EQ_U64(fmt.fields[idx].size, 2, "common_type size");

    idx = tracepoint_find_field(&fmt, "ptr");
    CHECK(idx >= 0, "找到 ptr");
    CHECK_EQ_U64(fmt.fields[idx].offset, 16, "ptr offset");
    CHECK_EQ_U64(fmt.fields[idx].size, 8, "ptr size");
    CHECK(strstr(fmt.fields[idx].type, "void") != NULL, "ptr 类型含 void");

    idx = tracepoint_find_field(&fmt, "bytes_req");
    CHECK(idx >= 0, "找到 bytes_req");
    CHECK_EQ_U64(fmt.fields[idx].offset, 24, "bytes_req offset");

    idx = tracepoint_find_field(&fmt, "gfp_flags");
    CHECK(idx >= 0, "找到 gfp_flags");
    CHECK(fmt.fields[idx].is_signed == 1, "gfp_flags 为有符号");

    unlink(path);
}

static void test_tracepoint_format_invalid(void)
{
    const char *content = "name: broken\nID: 1\nno format section here\n";
    char path[256];
    struct tracepoint_format fmt;
    char err[256];

    printf("test_tracepoint_format_invalid\n");

    CHECK(make_temp_file(path, sizeof(path), content) == 0, "创建临时 format");
    CHECK(tracefs_parse_format(path, "x/y", &fmt, err, sizeof(err)) != KM_OK,
          "缺少 format 段应失败");
    CHECK(err[0] != '\0', "给出失败原因");

    unlink(path);
}

static void test_event_kind_semantics(void)
{
    printf("test_event_kind_semantics\n");

    /* Heap 对象事件与页级事件必须可区分（设计文档 §8.4 / §28.3 第 1 条） */
    CHECK(strcmp(km_event_kind_name(KM_EVENT_HEAP_ALLOC), "heap-alloc") == 0,
          "heap-alloc 名称");
    CHECK(strcmp(km_event_kind_name(KM_EVENT_HEAP_FREE), "heap-free") == 0,
          "heap-free 名称");
    CHECK(strcmp(km_event_kind_name(KM_EVENT_PAGE_ALLOC), "page-alloc") == 0,
          "page-alloc 名称");
    CHECK(strcmp(km_event_kind_name(KM_EVENT_PAGE_FREE), "page-free") == 0,
          "page-free 名称");
    CHECK(strcmp(km_event_kind_name(KM_EVENT_KIND_UNKNOWN), "unknown") == 0,
          "未分类名称");
}

static void test_strbuf_json_escape(void)
{
    struct strbuf sb;

    printf("test_strbuf_json_escape\n");

    strbuf_init(&sb);
    strbuf_append_json_escaped(&sb, "a\"b\\c\nd\te");

    CHECK(strcmp(strbuf_cstr(&sb), "a\\\"b\\\\c\\nd\\te") == 0,
          "JSON 转义结果正确");
    CHECK(!strbuf_failed(&sb), "strbuf 未失败");
    strbuf_free(&sb);

    /*
     * 回归：定长缓冲区截断可能留下半截 UTF-8（这里是“存”+“在”的前
     * 两个字节），直接透传会让整份 JSON 非法。必须替换为可打印字符。
     */
    strbuf_init(&sb);
    strbuf_append_json_escaped(&sb, "\xE5\xAD\x98\xE5\x9C");
    CHECK(strcmp(strbuf_cstr(&sb), "\xE5\xAD\x98?") == 0,
          "截断的 UTF-8 被替换为 ?");
    CHECK(!strbuf_failed(&sb), "含坏 UTF-8 时 strbuf 未失败");
    strbuf_free(&sb);
}

static void test_utf8_trim_incomplete(void)
{
    char buf[16];

    printf("test_utf8_trim_incomplete\n");

    km_strlcpy(buf, "abc", sizeof(buf));
    km_utf8_trim_incomplete(buf);
    CHECK(strcmp(buf, "abc") == 0, "完整 ASCII 不变");

    km_strlcpy(buf, "存", sizeof(buf));
    km_utf8_trim_incomplete(buf);
    CHECK(strcmp(buf, "存") == 0, "完整汉字不变");

    /* "ab" + 一个被截断的 3 字节汉字首字节 */
    memcpy(buf, "ab\xE5", 4);
    km_utf8_trim_incomplete(buf);
    CHECK(strcmp(buf, "ab") == 0, "1 字节残片被去掉");

    /* "a" + 一个被截断的 3 字节汉字前两字节 */
    memcpy(buf, "a\xE5\xAD", 4);
    km_utf8_trim_incomplete(buf);
    CHECK(strcmp(buf, "a") == 0, "2 字节残片被去掉");

    buf[0] = '\0';
    km_utf8_trim_incomplete(buf);
    CHECK(buf[0] == '\0', "空串不变");
}

static void test_strbuf_helpers(void)
{
    struct strbuf sb;

    printf("test_strbuf_helpers\n");

    /* CJK 按 2 列计宽 */
    CHECK_EQ_U64(km_display_width("abc"), 3, "ASCII 显示宽度");
    CHECK_EQ_U64(km_display_width("能力"), 4, "中文显示宽度");
    CHECK_EQ_U64(km_display_width("Tracepoint: kmem"), 16, "混合 ASCII 宽度");
    CHECK_EQ_U64(km_display_width(""), 0, "空串宽度");

    /* 补空格到指定显示宽度（注意 strbuf_len 是字节数，不是列数） */
    strbuf_init(&sb);
    strbuf_append_cell(&sb, "能力", 10);
    CHECK_EQ_U64(km_display_width(strbuf_cstr(&sb)), 10, "中文单元格补齐列宽");
    CHECK_EQ_U64(strbuf_len(&sb), 12, "中文 6 字节 + 6 空格 = 12 字节");
    strbuf_free(&sb);

    strbuf_init(&sb);
    strbuf_append_cell(&sb, "abc", 8);
    CHECK(strcmp(strbuf_cstr(&sb), "abc     ") == 0, "ASCII 单元格补齐内容");
    strbuf_free(&sb);

    strbuf_init(&sb);
    strbuf_append_cell(&sb, "toolongvalue", 4);
    CHECK(strcmp(strbuf_cstr(&sb), "toolongvalue ") == 0,
          "超宽内容不截断，且补一个分隔空格");
    strbuf_free(&sb);

    /* 回归：超宽单元格不得与下一列粘连 */
    strbuf_init(&sb);
    strbuf_append_cell(&sb, "Tracepoint: kmem/kmem_cache_alloc", 26);
    strbuf_appendf(&sb, "%s", "AVAILABLE");
    CHECK(strstr(strbuf_cstr(&sb), "alloc AVAILABLE") != NULL,
          "超宽单元格与下一列之间有空格分隔");
    strbuf_free(&sb);
}

static void test_fsutil_helpers(void)
{
    char path[256];
    char small[8];
    size_t n = 0;
    int truncated = 0;

    printf("test_fsutil_helpers\n");

    CHECK(km_path_is_dir("/tmp") == 1, "/tmp 是目录");
    CHECK(km_path_is_dir("/nonexistent/path/xyz") == 0, "不存在路径不是目录");
    CHECK(km_path_exists("/proc") == KM_PATH_EXISTS, "/proc 存在");

    /* 小缓冲读取大内容必须标记 truncated（不能静默截断） */
    CHECK(make_temp_file(path, sizeof(path), "0123456789abcdef") == 0,
          "创建截断测试文件");
    CHECK(km_read_small_file(path, small, sizeof(small), &n, &truncated) == 0,
          "读取小缓冲成功");
    CHECK(truncated == 1, "内容超限时置 truncated");
    CHECK_EQ_U64(n, sizeof(small) - 1, "最多读入 cap-1 字节");
    unlink(path);

    /* 内容未超限时不置 truncated */
    CHECK(make_temp_file(path, sizeof(path), "abc") == 0, "创建小文件");
    CHECK(km_read_small_file(path, small, sizeof(small), &n, &truncated) == 0,
          "读取小文件成功");
    CHECK(truncated == 0, "内容未超限不置 truncated");
    CHECK(strcmp(small, "abc") == 0, "内容正确");
    unlink(path);
}

static void test_cma_state(void)
{
    struct meminfo_probe mi;

    printf("test_cma_state\n");

    /* 无 CmaTotal 字段 */
    memset(&mi, 0, sizeof(mi));
    CHECK(meminfo_cma_state(&mi) == CMA_DATA_ABSENT, "无 CmaTotal -> ABSENT");

    /* CmaTotal=0：真实机器上的情形，必须判为不可用 */
    memset(&mi, 0, sizeof(mi));
    mi.has_cma_total = 1;
    mi.cma_total_kb = 0;
    mi.has_cma_free = 1;
    mi.cma_free_kb = 1083176;
    CHECK(meminfo_cma_state(&mi) == CMA_DATA_ZERO_TOTAL,
          "CmaTotal=0 -> ZERO_TOTAL（不得判为可用）");

    /* CmaFree > CmaTotal：数据自相矛盾 */
    memset(&mi, 0, sizeof(mi));
    mi.has_cma_total = 1;
    mi.cma_total_kb = 1024;
    mi.has_cma_free = 1;
    mi.cma_free_kb = 2048;
    CHECK(meminfo_cma_state(&mi) == CMA_DATA_INCONSISTENT,
          "CmaFree>CmaTotal -> INCONSISTENT");

    /* 只有总量 */
    memset(&mi, 0, sizeof(mi));
    mi.has_cma_total = 1;
    mi.cma_total_kb = 4096;
    CHECK(meminfo_cma_state(&mi) == CMA_DATA_PARTIAL, "缺 CmaFree -> PARTIAL");

    /* 正常可用 */
    memset(&mi, 0, sizeof(mi));
    mi.has_cma_total = 1;
    mi.cma_total_kb = 4096;
    mi.has_cma_free = 1;
    mi.cma_free_kb = 1024;
    CHECK(meminfo_cma_state(&mi) == CMA_DATA_USABLE,
          "总量与空闲量自洽 -> USABLE");
}

static void test_str_utils(void)
{
    char buf[32];

    printf("test_str_utils\n");

    CHECK_EQ_U64(km_strlcpy(buf, "hello", sizeof(buf)), 5, "strlcpy 返回源长度");
    CHECK(strcmp(buf, "hello") == 0, "strlcpy 复制内容");

    km_strlcpy(buf, "abcdef", 4);
    CHECK(strcmp(buf, "abc") == 0, "strlcpy 截断");

    {
        char t[] = "  \t value with spaces \r\n";
        km_trim(t);
        CHECK(strcmp(t, "value with spaces") == 0, "trim 去除首尾空白");
    }

    {
        char t[] = "   ";
        km_trim(t);
        CHECK(strcmp(t, "") == 0, "trim 全空白得到空串");
    }
}

/*
 * 能力矩阵从会话 JSON 重放（§18.4 报告第 3 段）。
 *
 * 为什么必须测：
 *   capability.json 是 report 唯一的"能力"来源。若这个重放函数
 *   解析错、或缺失字段时崩溃，报告就会静默少一段——
 *   而"少一段"很难被使用者察觉，正是最危险的失败模式。
 */
static void test_capability_matrix_replay(void)
{
    static const char k_json[] =
        "{\n"
        "  \"schema_version\": 1,\n"
        "  \"target\": {\n"
        "    \"probe_time\": \"2026-11-29T10:00:00Z\",\n"
        "    \"kernel_release\": \"7.0.0-43-generic\",\n"
        "    \"arch\": \"x86_64\"\n"
        "  },\n"
        "  \"capabilities\": [\n"
        "    {\"name\": \"tracefs\", \"status\": \"AVAILABLE\","
        " \"source\": \"/sys/kernel/tracing\", \"reason\": \"可读\","
        " \"limitation\": \"-\"},\n"
        "    {\"name\": \"CMA\", \"status\": \"UNAVAILABLE\","
        " \"source\": \"/proc/meminfo\", \"reason\": \"无 CMA 字段\","
        " \"limitation\": \"P2 未实现专项分析\"}\n"
        "  ]\n"
        "}\n";
    struct strbuf sb;

    printf("test_capability_matrix_replay\n");

    strbuf_init(&sb);
    CHECK(capability_render_matrix_from_json(k_json, &sb) == KM_OK,
          "重放成功");

    {
        const char *t = strbuf_cstr(&sb);

        CHECK(strstr(t, "2026-11-29T10:00:00Z") != NULL, "含探测时间");
        CHECK(strstr(t, "7.0.0-43-generic") != NULL, "含内核版本");
        CHECK(strstr(t, "AVAILABLE") != NULL, "含第一条状态");
        CHECK(strstr(t, "UNAVAILABLE") != NULL, "含第二条状态");
        CHECK(strstr(t, "tracefs") != NULL, "含第一条名称");
        CHECK(strstr(t, "无 CMA 字段") != NULL, "含原因");
        CHECK(strstr(t, "P2 未实现专项分析") != NULL, "含限制");

        /*
         * 采集侧用 "-" 表示"无内容"。直接打印会读成
         * "限制就是减号"，属于噪声，必须过滤掉。
         */
        CHECK(strstr(t, "限制: -") == NULL, "占位符「-」不作为限制输出");
    }

    /* 空能力列表必须说明"没有条目"，而不是输出空白 */
    {
        static const char k_empty[] =
            "{\"target\":{\"probe_time\":\"x\"},\"capabilities\":[]}";

        CHECK(capability_render_matrix_from_json(k_empty, &sb) == KM_OK,
              "空列表重放成功");
        CHECK(strstr(strbuf_cstr(&sb), "没有能力条目") != NULL,
              "空列表有明确说明");
    }

    /* 非法 JSON 必须返回错误，不能渲染出半截内容 */
    /*
     * 注意：KM_ERR_* 枚举本身已是负值，不能再加一元负号——
     * 加上之后会变成正值，断言永远失败，而且掩盖真实的错误码。
     */
    CHECK(capability_render_matrix_from_json("{ broken", &sb) ==
              KM_ERR_PARSE,
          "非法 JSON 返回解析错误");
    CHECK(capability_render_matrix_from_json(NULL, &sb) ==
              KM_ERR_INVALID_ARG,
          "NULL 输入被拒绝");
    CHECK(capability_render_matrix_from_json(k_json, NULL) ==
              KM_ERR_INVALID_ARG,
          "NULL 输出被拒绝");

    strbuf_free(&sb);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 0 单元测试\n");
    printf("====================================\n");

    test_buddy_parse_multi_zone();
    test_buddy_parse_bad_lines();
    test_buddy_parse_missing_file();
    test_buddy_metrics();
    test_meminfo_lookup();
    test_tracepoint_format_parse();
    test_tracepoint_format_invalid();
    test_event_kind_semantics();
    test_strbuf_json_escape();
    test_utf8_trim_incomplete();
    test_strbuf_helpers();
    test_fsutil_helpers();
    test_cma_state();
    test_str_utils();
    test_capability_matrix_replay();

    printf("\n------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
