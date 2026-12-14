/*
 * test_phase13.c - 阶段 13 单元测试：Buddy 一次性快照渲染
 *
 * 设计依据：设计文档 V1.1 §12.2 / §12.3 / §18.1
 *
 * 覆盖范围：
 *   - 等效页数与字节计算（Σ N_k × 2^k × 页大小）
 *   - 文本输出的关键字段与表格行
 *   - JSON 输出可被项目自带解析器解析，且数值正确
 *   - 数据源字符串的 JSON 转义
 *   - 异常行必须显式提示，不能静默丢弃
 *   - 空 Zone 集合不崩溃
 *   - 参数校验
 */
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "json.h"
#include "pagetypeinfo.h"
#include "snapshot_report.h"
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
        unsigned long long a_ = (unsigned long long)(actual);         \
        unsigned long long e_ = (unsigned long long)(expected);       \
        g_checks++;                                                   \
        if (a_ != e_) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu (%s:%d)\n", \
                    msg, e_, a_, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

/*
 * 固定测试数据：
 *   DMA    : Order 0/1/2 = 1/2/3 → 1 + 4 + 12 = 17 等效页
 *   Normal : Order 0/1/2 = 4/0/1 → 4 + 0 + 4  =  8 等效页
 *   合计   : 25 等效页 = 102400 字节（页大小 4096）
 */
struct fixture {
    struct buddy_order_stat orders[2][3];
    struct buddy_zone_snapshot zones[2];
    struct buddy_snapshot snap;
};

static void fixture_init(struct fixture *f)
{
    int i;

    memset(f, 0, sizeof(*f));

    for (i = 0; i < 3; i++) {
        f->orders[0][i].order = (uint32_t)i;
        f->orders[1][i].order = (uint32_t)i;
    }

    f->orders[0][0].free_blocks = 1;
    f->orders[0][1].free_blocks = 2;
    f->orders[0][2].free_blocks = 3;
    f->orders[1][0].free_blocks = 4;
    f->orders[1][1].free_blocks = 0;
    f->orders[1][2].free_blocks = 1;

    km_strlcpy(f->zones[0].node_name, "0", sizeof(f->zones[0].node_name));
    km_strlcpy(f->zones[0].zone_name, "DMA", sizeof(f->zones[0].zone_name));
    f->zones[0].order_count = 3;
    f->zones[0].orders = f->orders[0];

    km_strlcpy(f->zones[1].node_name, "0", sizeof(f->zones[1].node_name));
    km_strlcpy(f->zones[1].zone_name, "Normal",
               sizeof(f->zones[1].zone_name));
    f->zones[1].order_count = 3;
    f->zones[1].orders = f->orders[1];

    f->snap.timestamp_ns = 123456789ULL;
    f->snap.zone_count = 2;
    f->snap.zones = f->zones;
    f->snap.line_count = 2;
    f->snap.bad_line_count = 0;
}

static void test_text_basic(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct strbuf sb;
    const char *t;

    printf("快照：文本输出的关键字段与合计\n");

    fixture_init(&f);
    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_OK, "文本渲染成功");

    t = strbuf_cstr(&sb);
    CHECK(strstr(t, "Buddy 空闲页快照") != NULL, "标题");
    CHECK(strstr(t, "/proc/buddyinfo") != NULL, "数据源");
    CHECK(strstr(t, "4096 字节") != NULL, "页大小");
    CHECK(strstr(t, "DMA") != NULL, "包含 DMA Zone");
    CHECK(strstr(t, "Normal") != NULL, "包含 Normal Zone");
    /* 合计：25 等效页；文本必须给出合计而不是只列明细 */
    CHECK(strstr(t, "等效页数 25") != NULL, "合计等效页数 25");
    CHECK(strstr(t, "0.10 MiB") != NULL, "合计空闲 MiB");

    strbuf_free(&sb);
}

static void test_json_values(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct strbuf sb;
    struct json_doc doc;
    const struct json_node *root;
    const struct json_node *zones;
    const struct json_node *dma;

    printf("快照：JSON 可解析且数值正确\n");

    fixture_init(&f);
    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "JSON 渲染成功");

    memset(&doc, 0, sizeof(doc));
    /*
     * 用项目自己的解析器回读：这比字符串匹配更严格，
     * 能发现逗号、括号、转义等结构性错误。
     */
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "JSON 结构合法");

    root = json_root(&doc);
    CHECK_EQ_U64(json_uint(json_get(root, "schema_version"), 0),
                 KMSCOPE_SCHEMA_VERSION, "schema_version");
    CHECK(strcmp(json_string(json_get(root, "source"), ""),
                 "/proc/buddyinfo") == 0,
          "source 正确");
    CHECK_EQ_U64(json_uint(json_get(root, "page_size"), 0), 4096,
                 "page_size");
    CHECK_EQ_U64(json_uint(json_get(root, "parse.lines"), 0), 2,
                 "parse.lines");
    CHECK_EQ_U64(json_uint(json_get(root, "parse.bad_lines"), 0), 0,
                 "parse.bad_lines");

    zones = json_get(root, "zones");
    CHECK_EQ_U64(json_array_size(zones), 2, "zones 数量");

    dma = json_array_at(zones, 0);
    CHECK(strcmp(json_string(json_member(dma, "zone"), ""), "DMA") == 0,
          "第 1 个 Zone 是 DMA");
    CHECK_EQ_U64(json_uint(json_member(dma, "equivalent_pages"), 0), 17,
                 "DMA 等效页数 17");
    CHECK_EQ_U64(json_uint(json_member(dma, "free_bytes"), 0), 17 * 4096,
                 "DMA 空闲字节");
    CHECK_EQ_U64(json_array_size(json_member(dma, "orders")), 3,
                 "DMA 的 orders 数量");
    CHECK_EQ_U64(
        json_uint(json_member(json_array_at(json_member(dma, "orders"), 2),
                              "free_blocks"),
                  0),
        3, "DMA Order 2 的块数");

    CHECK_EQ_U64(json_uint(json_get(root, "totals.equivalent_pages"), 0), 25,
                 "合计等效页数");
    CHECK_EQ_U64(json_uint(json_get(root, "totals.free_bytes"), 0), 25 * 4096,
                 "合计空闲字节");

    json_destroy(&doc);
    strbuf_free(&sb);
}

static void test_json_escaping(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct strbuf sb;
    struct json_doc doc;
    const char *source = "/tmp/a\"b\\c";

    printf("快照：数据源字符串转义\n");

    fixture_init(&f);
    rep.snap = &f.snap;
    rep.source = source;
    rep.page_size = 4096;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "渲染成功");

    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "转义后 JSON 仍合法");
    CHECK(strcmp(json_string(json_get(json_root(&doc), "source"), ""),
                 source) == 0,
          "转义往返一致");

    json_destroy(&doc);
    strbuf_free(&sb);
}

static void test_bad_lines_and_empty(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct strbuf sb;
    struct json_doc doc;

    printf("快照：异常行提示与空 Zone\n");

    fixture_init(&f);
    f.snap.bad_line_count = 2;
    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_OK, "文本渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "有 2 行无法解析") != NULL,
          "文本明确提示异常行");

    strbuf_free(&sb);
    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "JSON 渲染成功");
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "JSON 合法");
    CHECK_EQ_U64(json_uint(json_get(json_root(&doc), "parse.bad_lines"), 0), 2,
                 "JSON 报告 bad_lines");
    json_destroy(&doc);
    strbuf_free(&sb);

    /* 空 Zone 集合：渲染器不能崩溃，JSON 输出空数组 */
    fixture_init(&f);
    f.snap.zone_count = 0;
    rep.snap = &f.snap;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_OK, "空集合文本渲染");
    CHECK(strstr(strbuf_cstr(&sb), "没有可显示的 Zone") != NULL,
          "空集合给出明确提示");
    strbuf_free(&sb);

    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "空集合 JSON 渲染");
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "空集合 JSON 合法");
    CHECK_EQ_U64(json_array_size(json_get(json_root(&doc), "zones")), 0,
                 "空集合输出 zones: []");
    CHECK_EQ_U64(json_uint(json_get(json_root(&doc), "totals.equivalent_pages"),
                           99),
                 0, "空集合合计为 0");
    json_destroy(&doc);
    strbuf_free(&sb);
}

/*
 * 迁移类型分布段（§12.1）。
 *
 * 两组数据：
 *   Unmovable: Order 0=419, 3=43, 4=2
 *              → Order>=4: 块 2，等效页 2<<4 = 32
 *   Movable  : Order 4=5, 5=1
 *              → Order>=4: 块 6，等效页 5<<4 + 1<<5 = 80 + 32 = 112
 *
 * 验证要点：
 *   - 只汇总 Order>=4（文本表口径）
 *   - JSON 保留逐 Order 明细
 *   - pti 为 NULL 且给了 pti_error 时，两种格式都要明确写"不可用"
 */
static void test_pagetypeinfo_section(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct pagetypeinfo_snapshot pt;
    struct strbuf sb;
    struct json_doc doc;
    const struct json_node *mt;
    const struct json_node *zones;
    const struct json_node *zone0;
    const struct json_node *types;
    const struct json_node *unmovable;

    printf("快照：迁移类型分布段\n");

    fixture_init(&f);
    memset(&pt, 0, sizeof(pt));
    pt.have_header = 1;
    pt.complete = 1;
    pt.data_line_count = 2;
    pt.zone_count = 1;
    km_strlcpy(pt.zones[0].node_name, "0", sizeof(pt.zones[0].node_name));
    km_strlcpy(pt.zones[0].zone_name, "Normal",
               sizeof(pt.zones[0].zone_name));
    pt.zones[0].type_count = 2;

    km_strlcpy(pt.zones[0].types[0].type_name, "Unmovable",
               sizeof(pt.zones[0].types[0].type_name));
    pt.zones[0].types[0].order_count = 3;
    pt.zones[0].types[0].orders[0].order = 0;
    pt.zones[0].types[0].orders[0].free_blocks = 419;
    pt.zones[0].types[0].orders[1].order = 3;
    pt.zones[0].types[0].orders[1].free_blocks = 43;
    pt.zones[0].types[0].orders[2].order = 4;
    pt.zones[0].types[0].orders[2].free_blocks = 2;

    km_strlcpy(pt.zones[0].types[1].type_name, "Movable",
               sizeof(pt.zones[0].types[1].type_name));
    pt.zones[0].types[1].order_count = 2;
    pt.zones[0].types[1].orders[0].order = 4;
    pt.zones[0].types[1].orders[0].free_blocks = 5;
    pt.zones[0].types[1].orders[1].order = 5;
    pt.zones[0].types[1].orders[1].free_blocks = 1;

    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;
    rep.pti = &pt;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_OK, "文本渲染成功");
    CHECK(strstr(strbuf_cstr(&sb), "迁移类型分布") != NULL, "文本含该段");
    CHECK(strstr(strbuf_cstr(&sb), "Unmovable") != NULL, "文本含 Unmovable");
    CHECK(strstr(strbuf_cstr(&sb), "Movable") != NULL, "文本含 Movable");
    /*
     * 精确核对两行：值必须落在正确的列里。
     * 期望行按渲染格式构造（Node/Zone/类型/块/页），避免"数字出现过"式弱断言。
     */
    {
        char line_u[128];
        char line_m[128];

        snprintf(line_u, sizeof(line_u), "  %-8s%-14s%-14s%-12llu%-12llu%s\n",
                 "0", "Normal", "Unmovable", 2ULL, 32ULL, "");
        snprintf(line_m, sizeof(line_m), "  %-8s%-14s%-14s%-12llu%-12llu%s\n",
                 "0", "Normal", "Movable", 6ULL, 112ULL, "");
        CHECK(strstr(strbuf_cstr(&sb), line_u) != NULL,
              "Unmovable 行：块 2 / 等效页 32");
        CHECK(strstr(strbuf_cstr(&sb), line_m) != NULL,
              "Movable 行：块 6 / 等效页 112");
    }
    strbuf_free(&sb);

    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "JSON 渲染成功");
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "含迁移类型段的 JSON 合法");

    mt = json_get(json_root(&doc), "migrate_types");
    CHECK(mt != NULL, "JSON 含 migrate_types");
    CHECK(json_bool(json_member(mt, "available"), 0) == 1, "available=true");
    CHECK_EQ_U64(json_uint(json_member(mt, "data_lines"), 0), 2,
                 "data_lines");

    zones = json_member(mt, "zones");
    CHECK_EQ_U64(json_array_size(zones), 1, "1 个 Zone");
    zone0 = json_array_at(zones, 0);
    CHECK(strcmp(json_string(json_member(zone0, "zone"), ""), "Normal") == 0,
          "Zone 名 Normal");

    types = json_member(zone0, "types");
    CHECK_EQ_U64(json_array_size(types), 2, "2 个迁移类型");
    unmovable = json_array_at(types, 0);
    CHECK(strcmp(json_string(json_member(unmovable, "type"), ""),
                 "Unmovable") == 0,
          "第 1 个类型是 Unmovable");
    CHECK_EQ_U64(json_array_size(json_member(unmovable, "orders")), 3,
                 "逐 Order 明细保留 3 项");
    CHECK_EQ_U64(
        json_uint(json_member(json_array_at(json_member(unmovable, "orders"), 2),
                              "free_blocks"),
                  0),
        2, "Unmovable Order 4 块数 = 2");

    json_destroy(&doc);
    strbuf_free(&sb);

    /* 不可用路径：pti 为 NULL，必须给出原因而不是静默省略 */
    memset(&rep, 0, sizeof(rep));
    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;
    rep.pti = NULL;
    rep.pti_error = "文件不存在";

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_OK, "不可用文本渲染");
    CHECK(strstr(strbuf_cstr(&sb), "不可用") != NULL, "文本标明不可用");
    CHECK(strstr(strbuf_cstr(&sb), "文件不存在") != NULL, "文本给出原因");
    strbuf_free(&sb);

    strbuf_init(&sb);
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_OK, "不可用 JSON 渲染");
    memset(&doc, 0, sizeof(doc));
    CHECK(json_parse(&doc, strbuf_cstr(&sb), strbuf_len(&sb)) == 0,
          "不可用路径 JSON 合法");
    mt = json_get(json_root(&doc), "migrate_types");
    CHECK(mt != NULL, "JSON 含 migrate_types（不可用）");
    CHECK(json_bool(json_member(mt, "available"), 1) == 0, "available=false");
    CHECK(strcmp(json_string(json_member(mt, "error"), ""), "文件不存在") == 0,
          "JSON 给出原因");
    json_destroy(&doc);
    strbuf_free(&sb);
}

static void test_invalid_args(void)
{
    struct fixture f;
    struct snapshot_report rep = {0};
    struct strbuf sb;

    printf("快照：参数校验\n");

    fixture_init(&f);
    rep.snap = &f.snap;
    rep.source = "/proc/buddyinfo";
    rep.page_size = 4096;

    strbuf_init(&sb);
    CHECK(snapshot_report_render_text(NULL, &sb) == KM_ERR_INVALID_ARG,
          "report 为 NULL");
    CHECK(snapshot_report_render_json(NULL, &sb) == KM_ERR_INVALID_ARG,
          "report 为 NULL（JSON）");

    rep.snap = NULL;
    CHECK(snapshot_report_render_text(&rep, &sb) == KM_ERR_INVALID_ARG,
          "snap 为 NULL");
    CHECK(snapshot_report_render_json(&rep, &sb) == KM_ERR_INVALID_ARG,
          "snap 为 NULL（JSON）");

    rep.snap = &f.snap;
    CHECK(snapshot_report_render_text(&rep, NULL) == KM_ERR_INVALID_ARG,
          "out 为 NULL");
    CHECK(snapshot_report_render_json(&rep, NULL) == KM_ERR_INVALID_ARG,
          "out 为 NULL（JSON）");

    strbuf_free(&sb);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 13 单元测试（Buddy 快照渲染）\n");
    printf("=====================================================\n\n");

    test_text_basic();
    test_json_values();
    test_json_escaping();
    test_bad_lines_and_empty();
    test_pagetypeinfo_section();
    test_invalid_args();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }
    printf("结果: 存在失败\n");
    return 1;
}
