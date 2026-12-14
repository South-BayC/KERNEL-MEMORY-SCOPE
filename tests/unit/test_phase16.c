/*
 * test_phase16.c - 阶段 16 单元测试：/proc/pagetypeinfo 解析
 *
 * 设计依据：设计文档 V1.1 §12.1（数据源，条件式）、§12.2（快照结构）、
 *           §20.3（解析器必须处理空行、字段变化、读取失败和不完整内容）
 *
 * 为什么先写解析再谈可用性
 * ======================
 * §12.1 的原文是"存在且解析实现经过验证时"才作为数据源。
 * 因此本测试的重点不是"能不能解析"，而是"解析错了会不会被发现"：
 *   - 列数不符必须拒绝该行，而不是把数值贴到错误的 Order
 *   - 表头缺失必须整体失败，而不是猜一个默认顺序
 *   - 迁移类型按名称匹配，不按出现顺序
 *   - 空行/CRLF/超长行都必须安全
 */
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "pagetypeinfo.h"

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

/* 与真实内核输出同构的样本（取自内核 7.0 实测，缩写到 4 个 Order） */
static const char k_sample[] =
    "Page block order: 9\n"
    "Pages per block:  512\n"
    "\n"
    "Free pages count per migrate type at order       0      1      2      3 \n"
    "Node    0, zone      DMA, type    Unmovable      0      0      0      0 \n"
    "Node    0, zone      DMA, type      Movable      0      0      0      1 \n"
    "Node    0, zone    DMA32, type    Unmovable      1      0      1      1 \n"
    "Node    0, zone    DMA32, type      Movable      0      1      1      2 \n"
    "Node    0, zone   Normal, type    Unmovable    419    299    181     43 \n"
    "Node    0, zone   Normal, type      Movable   2005    703    249    124 \n"
    "Node    0, zone   Normal, type  Reclaimable      2      2      3      5 \n";

static void test_basic_parse(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("基础解析：表头 + 多个 Zone / 迁移类型\n");

    CHECK(pagetypeinfo_parse_text(k_sample, &s, err, sizeof(err)) == KM_OK,
          "解析成功");

    CHECK_EQ_U64(s.page_block_order, 9, "Page block order");
    CHECK_EQ_U64(s.pages_per_block, 512, "Pages per block");
    CHECK(s.have_header, "表头已识别");
    CHECK_EQ_U64(s.zone_count, 3, "3 个 Zone（DMA / DMA32 / Normal）");
    CHECK_EQ_U64(s.bad_line_count, 0, "无格式错误行");
    CHECK_EQ_U64(s.order_mismatch_count, 0, "无列数不符行");
    CHECK(s.complete, "标记为完整");

    /* DMA 有 2 个类型，Normal 有 3 个 */
    CHECK_EQ_U64(s.zones[0].type_count, 2, "DMA 有 2 个迁移类型");
    CHECK_EQ_U64(s.zones[2].type_count, 3, "Normal 有 3 个迁移类型");

    /* 名称必须精确 */
    CHECK(strcmp(s.zones[0].node_name, "0") == 0, "Node 名为 0");
    CHECK(strcmp(s.zones[0].zone_name, "DMA") == 0, "Zone 名为 DMA");
    CHECK(strcmp(s.zones[2].zone_name, "Normal") == 0, "第 3 个是 Normal");
    CHECK(strcmp(s.zones[2].types[0].type_name, "Unmovable") == 0,
          "类型名为 Unmovable");
}

static void test_order_values(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";
    int found = 0;
    const struct pti_migrate_type *t;

    printf("Order 数值与列映射\n");

    CHECK(pagetypeinfo_parse_text(k_sample, &s, err, sizeof(err)) == KM_OK,
          "解析成功");

    /* Normal / Unmovable: 419 299 181 43 */
    t = &s.zones[2].types[0];
    CHECK_EQ_U64(t->order_count, 4, "4 个 Order");
    CHECK_EQ_U64(t->orders[0].order, 0, "第 1 列是 Order 0");
    CHECK_EQ_U64(t->orders[0].free_blocks, 419, "Order 0 = 419");
    CHECK_EQ_U64(t->orders[1].order, 1, "第 2 列是 Order 1");
    CHECK_EQ_U64(t->orders[1].free_blocks, 299, "Order 1 = 299");
    CHECK_EQ_U64(t->orders[3].order, 3, "第 4 列是 Order 3");
    CHECK_EQ_U64(t->orders[3].free_blocks, 43, "Order 3 = 43");

    /* Order>=2 的块数和：181 + 43 = 224 */
    CHECK_EQ_U64(pagetypeinfo_blocks_of_type(&s.zones[2], "Unmovable", 2,
                                             &found),
                 224, "Order>=2 的 Unmovable 块数");
    CHECK_EQ_U64(found, 1, "找到该类型");

    /* 等效页数：181*4 + 43*8 = 724 + 344 = 1068 */
    CHECK_EQ_U64(pagetypeinfo_pages_of_type(&s.zones[2], "Unmovable", 2,
                                            &found),
                 1068, "Order>=2 的等效页数");
}

static void test_summarize(void)
{
    struct pagetypeinfo_snapshot s;
    struct pti_ge4_summary sum;
    char err[256] = "";

    printf("Order>=N 迁移类型汇总（供 start 首末对比）\n");

    CHECK(pagetypeinfo_parse_text(k_sample, &s, err, sizeof(err)) == KM_OK,
          "解析成功");

    CHECK(pagetypeinfo_summarize(&s, 2, &sum) == KM_OK, "汇总成功");
    CHECK(sum.valid, "标记为已汇总");
    CHECK_EQ_U64(sum.min_order, 2, "口径为 Order>=2");
    CHECK(sum.complete, "完整性随源快照");
    CHECK_EQ_U64(sum.timestamp_ns, 0, "时间戳由调用方填写，本模块不读时钟");
    CHECK_EQ_U64(sum.zone_count, 3, "3 个 Zone");

    /* Normal 是第 3 个 Zone，3 个类型，顺序与源快照一致 */
    CHECK_EQ_U64(sum.zones[2].type_count, 3, "Normal 有 3 个类型");
    CHECK(strcmp(sum.zones[2].zone_name, "Normal") == 0, "Zone 名保留");
    CHECK(strcmp(sum.zones[2].types[0].type_name, "Unmovable") == 0,
          "类型名保留");

    /*
     * Normal / Unmovable: 419 299 181 43
     *   Order>=2 块数 = 181 + 43 = 224
     *   等效页 = 181*4 + 43*8 = 1068
     * 与 pagetypeinfo_blocks_of_type/pages_of_type 直接调用必须一致。
     */
    CHECK_EQ_U64(sum.zones[2].types[0].free_blocks, 224,
                 "Order>=2 块数 = 224");
    CHECK_EQ_U64(sum.zones[2].types[0].free_pages, 1068,
                 "等效页 = 1068");

    /* Normal / Movable: 2005 703 249 124 */
    CHECK_EQ_U64(sum.zones[2].types[1].free_blocks, 249 + 124,
                 "Movable Order>=2 块数");
    CHECK_EQ_U64(sum.zones[2].types[1].free_pages,
                 (uint64_t)249 * 4 + (uint64_t)124 * 8, "Movable 等效页");

    /* 全部为 0 的类型也要保留，否则读者无法区分"没有该类型"与"确实是 0" */
    {
        struct pagetypeinfo_snapshot z;
        struct pti_ge4_summary zs;

        memset(&z, 0, sizeof(z));
        z.complete = 1;
        z.zone_count = 1;
        km_strlcpy(z.zones[0].node_name, "0", sizeof(z.zones[0].node_name));
        km_strlcpy(z.zones[0].zone_name, "DMA", sizeof(z.zones[0].zone_name));
        z.zones[0].type_count = 1;
        km_strlcpy(z.zones[0].types[0].type_name, "Isolate",
                   sizeof(z.zones[0].types[0].type_name));

        CHECK(pagetypeinfo_summarize(&z, 4, &zs) == KM_OK, "空类型汇总成功");
        CHECK_EQ_U64(zs.zones[0].type_count, 1, "全零类型仍被保留");
        CHECK_EQ_U64(zs.zones[0].types[0].free_blocks, 0, "块数为 0");
        CHECK_EQ_U64(zs.zones[0].types[0].free_pages, 0, "页数为 0");
    }

    CHECK(pagetypeinfo_summarize(NULL, 4, &sum) == -KM_ERR_INVALID_ARG,
          "snap=NULL 返回参数错误");
    CHECK(pagetypeinfo_summarize(&s, 4, NULL) == -KM_ERR_INVALID_ARG,
          "out=NULL 返回参数错误");
}

static void test_type_by_name_not_order(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";
    int found = 1;

    printf("迁移类型按名称匹配（不按出现顺序）\n");

    /*
     * 样本里 Movable 排第 2、Unmovable 排第 1。
     * 若实现按顺序取值，把 Movable 排在前面就会读错。
     * 这里故意查 Movable，验证拿到的是它自己的数值。
     */
    CHECK(pagetypeinfo_parse_text(k_sample, &s, err, sizeof(err)) == KM_OK,
          "解析成功");

    /* Normal / Movable: 2005 703 249 124 */
    CHECK_EQ_U64(pagetypeinfo_blocks_of_type(&s.zones[2], "Movable", 0,
                                             &found),
                 2005 + 703 + 249 + 124, "Movable 全部块数");

    /* 不存在的类型：必须 found=0，且返回 0（不能与"值是 0"混淆） */
    found = 1;
    CHECK_EQ_U64(pagetypeinfo_blocks_of_type(&s.zones[2], "NoSuchType", 0,
                                             &found),
                 0, "不存在的类型返回 0");
    CHECK_EQ_U64(found, 0, "found 标记为 0");
}

static void test_header_defines_columns(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("列顺序由表头决定，不假设从 0 连续\n");

    /*
     * 内核可能只输出部分 Order（如 2 4 6）。
     * 若实现假设 0,1,2,3 就会把数值贴错。
     */
    {
        static const char k_sparse[] =
            "Free pages count per migrate type at order       2      4      6 \n"
            "Node    0, zone   Normal, type    Unmovable     10     20     30 \n";

        CHECK(pagetypeinfo_parse_text(k_sparse, &s, err, sizeof(err)) ==
                  KM_OK,
              "稀疏 Order 解析成功");
        CHECK_EQ_U64(s.zones[0].types[0].orders[0].order, 2,
                     "第 1 列映射到 Order 2");
        CHECK_EQ_U64(s.zones[0].types[0].orders[0].free_blocks, 10,
                     "Order 2 = 10");
        CHECK_EQ_U64(s.zones[0].types[0].orders[2].order, 6,
                     "第 3 列映射到 Order 6");
        CHECK_EQ_U64(s.zones[0].types[0].orders[2].free_blocks, 30,
                     "Order 6 = 30");

        /* Order>=4 只有 20 + 30 = 50（Order 2 不计入） */
        {
            int found = 0;

            CHECK_EQ_U64(pagetypeinfo_blocks_of_type(&s.zones[0],
                                                     "Unmovable", 4, &found),
                         50, "Order>=4 只累加 4 和 6 两列");
        }
    }
}

static void test_column_mismatch_rejected(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("列数不符必须拒绝该行（不能把数值贴错 Order）\n");

    {
        static const char k_bad[] =
            "Free pages count per migrate type at order       0      1      2 \n"
            "Node    0, zone   Normal, type    Unmovable      1      2 \n"
            "Node    0, zone   Normal, type      Movable      3      4      5 \n";

        CHECK(pagetypeinfo_parse_text(k_bad, &s, err, sizeof(err)) == KM_OK,
              "仍有可用数据行");
        CHECK_EQ_U64(s.order_mismatch_count, 1, "1 行列数不符");
        CHECK_EQ_U64(s.zones[0].type_count, 1, "只有 1 个类型被接受");
        CHECK(strcmp(s.zones[0].types[0].type_name, "Movable") == 0,
              "被接受的是列数正确的 Movable");
        CHECK(!s.complete, "标记为不完整");
    }
}

static void test_missing_header_fails(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("表头缺失必须整体失败（不能猜默认顺序）\n");

    {
        static const char k_no_header[] =
            "Node    0, zone   Normal, type    Unmovable      1      2      3 \n";

        CHECK(pagetypeinfo_parse_text(k_no_header, &s, err, sizeof(err)) ==
                  -KM_ERR_PARSE,
              "无表头返回解析失败");
        CHECK(err[0] != '\0', "给出失败原因");
    }
}

static void test_empty_and_garbage(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("空输入 / 全垃圾 / 空行 / CRLF\n");

    CHECK(pagetypeinfo_parse_text("", &s, err, sizeof(err)) == -KM_ERR_PARSE,
          "空文本失败");

    CHECK(pagetypeinfo_parse_text("\n\n\n", &s, err, sizeof(err)) ==
              -KM_ERR_PARSE,
          "只有空行失败");

    {
        static const char k_garbage[] =
            "hello world\n"
            "this is not pagetypeinfo\n";

        CHECK(pagetypeinfo_parse_text(k_garbage, &s, err, sizeof(err)) ==
                  -KM_ERR_PARSE,
              "全垃圾失败");
        CHECK_EQ_U64(s.bad_line_count, 2, "两行都计入可疑行");
    }

    /* CRLF 文本：表头与数据行都要能解析 */
    {
        static const char k_crlf[] =
            "Free pages count per migrate type at order       0      1 \r\n"
            "Node    0, zone   Normal, type    Unmovable      7      9 \r\n";

        CHECK(pagetypeinfo_parse_text(k_crlf, &s, err, sizeof(err)) == KM_OK,
              "CRLF 文本解析成功");
        CHECK_EQ_U64(s.zones[0].types[0].orders[0].free_blocks, 7,
                     "CRLF 下数值正确");
    }

    /* 空行夹在中间：不计数为 bad */
    {
        static const char k_blank[] =
            "Free pages count per migrate type at order       0 \n"
            "\n"
            "Node    0, zone   Normal, type    Unmovable      5 \n"
            "\n";

        CHECK(pagetypeinfo_parse_text(k_blank, &s, err, sizeof(err)) ==
                  KM_OK,
              "含空行的文本解析成功");
        CHECK_EQ_U64(s.bad_line_count, 0, "空行不算可疑行");
    }
}

static void test_all_zero_zone(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("全零 Zone 不是解析失败\n");

    {
        static const char k_zero[] =
            "Free pages count per migrate type at order       0      1 \n"
            "Node    0, zone      DMA, type    Unmovable      0      0 \n";

        CHECK(pagetypeinfo_parse_text(k_zero, &s, err, sizeof(err)) == KM_OK,
              "全零仍解析成功");
        CHECK_EQ_U64(s.zones[0].all_zero, 1, "标记为该 Zone 全零");
        CHECK(s.complete, "全零不影响完整性");
    }
}

static void test_type_overflow(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";
    char buf[8192];
    size_t off = 0;
    int i;

    printf("迁移类型超过上限时计数，不静默丢弃\n");

    /*
     * 构造一个 Zone 下超过 KM_PTI_MAX_TYPES 个类型。
     * 溢出必须计入 dropped_type_count，且 complete=0。
     *
     * 类型名用纯字母：真实内核的迁移类型名（Unmovable/Movable/
     * Reclaimable/HighAtomic/CMA/Isolate）都不含数字。
     * 若用 "T0" 这类名字，解析器会把数字当成数值起始，
     * 导致类型名被截断——那是数据不真实，不是解析器缺陷。
     */
    off += (size_t)snprintf(buf + off, sizeof(buf) - off,
                            "Free pages count per migrate type at order  0 \n");
    for (i = 0; i < KM_PTI_MAX_TYPES + 2 && off < sizeof(buf); i++)
        off += (size_t)snprintf(
            buf + off, sizeof(buf) - off,
            "Node    0, zone   Normal, type    Type%c      1 \n",
            'A' + i);

    CHECK(pagetypeinfo_parse_text(buf, &s, err, sizeof(err)) == KM_OK,
          "解析成功");
    CHECK_EQ_U64(s.dropped_type_count, 2, "2 个类型因上限被丢弃");
    CHECK_EQ_U64(s.zones[0].type_count, KM_PTI_MAX_TYPES, "接受上限个类型");
    CHECK(!s.complete, "有丢弃时标记为不完整");
}

static void test_two_tables(void)
{
    struct pagetypeinfo_snapshot s;
    char err[256] = "";

    printf("双表：Number of blocks 段不得计入可疑行\n");

    /*
     * 真实 /proc/pagetypeinfo 有两张表：
     *   1) Free pages count per migrate type at order ...
     *   2) Number of blocks type ...（zone 名后直接跟数字，没有 type）
     *
     * 早期实现只认第一张表，把第二张表的 4 行（1 表头 + 3 Zone）
     * 当成格式错误，导致 complete=false、能力探测误降级为 DEGRADED。
     */
    {
        static const char k_two[] =
            "Page block order: 9\n"
            "Pages per block:  512\n"
            "\n"
            "Free pages count per migrate type at order       0      1 \n"
            "Node    0, zone      DMA, type    Unmovable      1      0 \n"
            "Node    0, zone      DMA, type      Movable      0      2 \n"
            "Node    0, zone   Normal, type    Unmovable    419    299 \n"
            "\n"
            "Number of blocks type     Unmovable      Movable \n"
            "Node    0, zone      DMA            1           18 \n"
            "Node    0, zone   Normal          100          200 \n";

        CHECK(pagetypeinfo_parse_text(k_two, &s, err, sizeof(err)) == KM_OK,
              "双表解析成功");
        CHECK_EQ_U64(s.data_line_count, 3, "第一张表 3 行");
        CHECK_EQ_U64(s.bad_line_count, 0, "第二张表不计可疑行");
        CHECK_EQ_U64(s.have_block_count_section, 1, "识别出第二张表");
        CHECK_EQ_U64(s.block_count_line_count, 2, "第二张表 2 个数据行");
        CHECK(s.complete, "第一张表完整 -> complete=1");
        CHECK_EQ_U64(s.zone_count, 2, "2 个 Zone");

        /* 第一张表数值不受第二张表影响 */
        CHECK_EQ_U64(s.zones[0].types[0].orders[0].free_blocks, 1,
                     "DMA/Unmovable Order0 = 1");
        CHECK_EQ_U64(s.zones[1].types[0].orders[0].free_blocks, 419,
                     "Normal/Unmovable Order0 = 419");
    }

    /*
     * 反向保护：进入第二张表后，仍无法识别的行必须计入 bad，
     * 不能被"已在第二张表"这一状态静默吞掉。
     */
    {
        static const char k_bad_tail[] =
            "Free pages count per migrate type at order       0 \n"
            "Node    0, zone   Normal, type    Unmovable      5 \n"
            "Number of blocks type     Unmovable \n"
            "Node    0, zone   Normal  garbage \n";

        CHECK(pagetypeinfo_parse_text(k_bad_tail, &s, err, sizeof(err)) ==
                  KM_OK,
              "解析成功（第一张表有效）");
        CHECK_EQ_U64(s.bad_line_count, 1, "损坏的第二张表行仍计 bad");
        CHECK(!s.complete, "有 bad -> 不完整");
    }
}

static void test_null_and_invalid(void)
{
    struct pagetypeinfo_snapshot s;
    char err[64] = "";
    int found = 1;

    printf("NULL / 非法参数\n");

    CHECK(pagetypeinfo_parse_text(NULL, &s, err, sizeof(err)) ==
              -KM_ERR_INVALID_ARG,
          "text=NULL 返回参数错误");
    CHECK(pagetypeinfo_parse_text(k_sample, NULL, err, sizeof(err)) ==
              -KM_ERR_INVALID_ARG,
          "out=NULL 返回参数错误");

    CHECK(pagetypeinfo_parse_file("/nonexistent/pagetypeinfo", &s, err,
                                  sizeof(err)) == -KM_ERR_IO,
          "文件不存在返回 IO 错误");
    CHECK(err[0] != '\0', "给出失败原因");
    CHECK(strstr(err, "无法打开") != NULL,
          "非权限错误保留路径与 errno（便于诊断）");

    found = 1;
    CHECK_EQ_U64(pagetypeinfo_blocks_of_type(NULL, "Movable", 0, &found), 0,
                 "zone=NULL 返回 0");
    CHECK_EQ_U64(found, 0, "zone=NULL 时 found=0");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 16 单元测试（pagetypeinfo 解析）\n");
    printf("=========================================================\n\n");

    test_basic_parse();
    test_order_values();
    test_summarize();
    test_type_by_name_not_order();
    test_header_defines_columns();
    test_column_mismatch_rejected();
    test_missing_header_fails();
    test_empty_and_garbage();
    test_all_zero_zone();
    test_type_overflow();
    test_two_tables();
    test_null_and_invalid();

    printf("\n---------------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
