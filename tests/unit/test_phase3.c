/*
 * test_phase3.c - 阶段 3 单元测试：Buddy Analyzer
 *
 * 设计依据：设计文档 V1.1 §20.3（Buddy 解析测试）、§23 阶段 3（验收标准）
 *
 * 覆盖范围：
 *   - 公式正确性：B_k、B_zone、C_m（逐个手算验证）
 *   - 环形缓冲：容量上限、覆盖计数、逻辑顺序
 *   - 趋势计算：正常下降、上升、波动、缺帧、不完整帧
 *   - 风险判定：三态（NONE / SIGNAL / INSUFFICIENT）都必须能走到
 *   - 边界：Order 超范围、页大小为 0、单帧、空序列
 *
 * 测试全部为纯内存操作，不读取 /proc，不依赖内核版本。
 */
#include <stdio.h>
#include <string.h>

#include "buddy_analyzer.h"
#include "common.h"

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

#define CHECK_EQ_I64(actual, expected, msg)                           \
    do {                                                              \
        long long a_ = (long long)(actual);                           \
        long long e_ = (long long)(expected);                         \
        g_checks++;                                                   \
        if (a_ != e_) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %lld，实际 %lld (%s:%d)\n", \
                    msg, e_, a_, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

/* ------------------------------------------------------------------ */
/* 构造辅助                                                            */
/* ------------------------------------------------------------------ */

/* 在帧中设置一个 Zone 的 Order 分布。values[k] = Order k 的块数
 * 返回 1 表示成功写入，0 表示因容量上限被拒绝。 */
static int set_zone(struct buddy_frame *f, const char *node, const char *zone,
                    const uint64_t *values, uint32_t order_count)
{
    struct buddy_zone_sample *z;
    uint32_t k;

    if (f->zone_count >= KM_BUDDY_MAX_ZONES)
        return 0;

    z = &f->zones[f->zone_count++];
    memset(z, 0, sizeof(*z));
    km_strlcpy(z->node_name, node, sizeof(z->node_name));
    km_strlcpy(z->zone_name, zone, sizeof(z->zone_name));
    z->order_count = order_count;
    z->max_order = order_count > 0 ? order_count - 1 : 0;
    z->complete = 1;

    for (k = 0; k < order_count && k < KM_BUDDY_MAX_ORDERS; k++)
        z->blocks[k] = values[k];

    return 1;
}

static void init_frame(struct buddy_frame *f, uint64_t ts)
{
    memset(f, 0, sizeof(*f));
    f->timestamp_ns = ts;
    f->page_size = 4096;
    f->complete = 1;
}

/* ------------------------------------------------------------------ */
/* 公式测试（手算验证）                                                */
/* ------------------------------------------------------------------ */

static void test_order_free_bytes(void)
{
    printf("公式：B_k = N_k × 2^k × P\n");

    /*
     * Order 0, 1 块, 页 4096  => 1 × 1 × 4096 = 4096
     * Order 1, 2 块, 页 4096  => 2 × 2 × 4096 = 16384
     * Order 4, 3 块, 页 4096  => 3 × 16 × 4096 = 196608
     */
    CHECK_EQ_U64(buddy_order_free_bytes(1, 0, 4096), 4096, "Order 0");
    CHECK_EQ_U64(buddy_order_free_bytes(2, 1, 4096), 16384, "Order 1");
    CHECK_EQ_U64(buddy_order_free_bytes(3, 4, 4096), 196608, "Order 4");

    /* 边界 */
    CHECK_EQ_U64(buddy_order_free_bytes(0, 4, 4096), 0, "块数为 0");
    CHECK_EQ_U64(buddy_order_free_bytes(5, 4, 0), 0, "页大小为 0");
    /* order >= 63 必须安全返回，不能触发未定义行为 */
    CHECK_EQ_U64(buddy_order_free_bytes(1, 63, 4096), 0, "order=63 安全处理");
    CHECK_EQ_U64(buddy_order_free_bytes(1, 200, 4096), 0, "order=200 安全处理");
}

static void test_zone_free_bytes_pages(void)
{
    struct buddy_frame f;
    struct buddy_zone_sample *z;
    const uint64_t values[] = {1, 2, 3, 4, 5};

    printf("公式：B_zone = Σ N_k × 2^k（等效页数）\n");

    init_frame(&f, 1000);
    set_zone(&f, "0", "Normal", values, 5);
    z = &f.zones[0];

    /*
     * 1×1 + 2×2 + 3×4 + 4×8 + 5×16
     * = 1 + 4 + 12 + 32 + 80 = 129 页
     */
    CHECK_EQ_U64(buddy_zone_free_pages(z), 129, "等效页数 129");

    /* 带页大小的字节数版本 */
    CHECK_EQ_U64(buddy_zone_free_bytes_of(z, 4096), 129 * 4096,
                 "字节数 528384");
    CHECK_EQ_U64(buddy_zone_free_bytes_of(z, 0), 0, "页大小为 0 返回 0");
}

static void test_split_capacity(void)
{
    struct buddy_frame f;
    struct buddy_zone_sample *z;
    /*
     * Order 0..5 的块数全为 0，只有 Order 4=1、Order 5=1
     * C_4 = N_4 × 2^0 + N_5 × 2^1 = 1 + 2 = 3
     * C_5 = N_5 × 2^0 = 1
     * C_0 = N_0..N_3 全 0 + N_4×2^4 + N_5×2^5 = 16 + 32 = 48
     */
    const uint64_t values[] = {0, 0, 0, 0, 1, 1};

    printf("公式：C_m = Σ_{k>=m} N_k × 2^(k-m)\n");

    init_frame(&f, 1000);
    set_zone(&f, "0", "Normal", values, 6);
    z = &f.zones[0];

    CHECK_EQ_U64(buddy_split_capacity(z, 4), 3, "C_4 = 3");
    CHECK_EQ_U64(buddy_split_capacity(z, 5), 1, "C_5 = 1");
    CHECK_EQ_U64(buddy_split_capacity(z, 0), 48, "C_0 = 48");
    /* 目标 Order 高于所有实际 Order */
    CHECK_EQ_U64(buddy_split_capacity(z, 6), 0, "C_6 = 0（无此 Order）");
}

/* ------------------------------------------------------------------ */
/* 环形缓冲                                                            */
/* ------------------------------------------------------------------ */

static void test_series_ring_buffer(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    int i;

    printf("环形缓冲：容量上限与逻辑顺序\n");

    buddy_series_init(&s);
    CHECK_EQ_U64(s.count, 0, "初始为空");
    CHECK(buddy_series_latest(&s) == NULL, "空序列无最新帧");
    CHECK(buddy_series_at(&s, 0) == NULL, "空序列取帧返回 NULL");

    /* 追加 3 帧 */
    for (i = 0; i < 3; i++) {
        init_frame(&f, (uint64_t)(1000 + i));
        CHECK(buddy_series_append(&s, &f) == 0, "追加成功");
    }

    CHECK_EQ_U64(s.count, 3, "计数 3");
    CHECK_EQ_U64(s.overwritten, 0, "无覆盖");

    /* 逻辑顺序：0 最旧 */
    CHECK_EQ_U64(buddy_series_at(&s, 0)->timestamp_ns, 1000, "最旧帧");
    CHECK_EQ_U64(buddy_series_at(&s, 2)->timestamp_ns, 1002, "最新帧");
    CHECK_EQ_U64(buddy_series_latest(&s)->timestamp_ns, 1002, "latest 正确");

    buddy_series_init(&s);
}

static void test_series_overflow(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    int i;

    printf("环形缓冲：满后覆盖最旧帧\n");

    buddy_series_init(&s);

    /* 追加超出容量的帧数 */
    for (i = 0; i < KM_BUDDY_MAX_SNAPSHOTS + 100; i++) {
        init_frame(&f, (uint64_t)(10000 + i));
        buddy_series_append(&s, &f);
    }

    CHECK_EQ_U64(s.count, KM_BUDDY_MAX_SNAPSHOTS, "计数停在上限");
    CHECK_EQ_U64(s.overwritten, 100, "覆盖 100 帧");

    /* 最旧帧应是第 100 帧（前 100 帧被覆盖） */
    CHECK_EQ_U64(buddy_series_at(&s, 0)->timestamp_ns, 10100,
                 "最旧帧已被覆盖");
    /* 最新帧应是最后一帧 */
    CHECK_EQ_U64(buddy_series_latest(&s)->timestamp_ns,
                 10000 + KM_BUDDY_MAX_SNAPSHOTS + 99, "最新帧正确");

    buddy_series_init(&s);
}

/* ------------------------------------------------------------------ */
/* 趋势计算                                                            */
/* ------------------------------------------------------------------ */

static void test_trend_declining(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;
    /* Order 4 的块数：100 -> 80 -> 60 -> 40 */
    const uint64_t seq[] = {100, 80, 60, 40};
    size_t i;

    printf("趋势：持续下降\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t values[6] = {10, 10, 10, 10, seq[i], 5};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", values, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) == 0,
          "趋势计算成功");
    CHECK_EQ_U64(t.start_blocks, 100, "起始 100");
    CHECK_EQ_U64(t.end_blocks, 40, "结束 40");
    CHECK_EQ_I64(t.delta, -60, "Δ = -60");
    CHECK(t.has_ratio == 1, "有变化比例");
    CHECK(t.delta_ratio < -0.59 && t.delta_ratio > -0.61, "比例约 -0.6");
    CHECK_EQ_U64(t.consecutive_declines, 3, "连续下降 3 次");
    CHECK_EQ_U64(t.comparable_steps, 3, "3 次相邻比较");
    CHECK_EQ_U64(t.min_blocks, 40, "最小值 40");
    CHECK_EQ_U64(t.max_blocks, 100, "最大值 100");

    buddy_series_init(&s);
}

static void test_trend_rising(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;
    const uint64_t seq[] = {20, 40, 60};
    size_t i;

    printf("趋势：持续上升（应无连续下降）\n");

    buddy_series_init(&s);

    for (i = 0; i < 3; i++) {
        uint64_t values[6] = {10, 10, 10, 10, seq[i], 5};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", values, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) == 0,
          "趋势计算成功");
    CHECK_EQ_I64(t.delta, 40, "Δ = +40");
    CHECK_EQ_U64(t.consecutive_declines, 0, "无连续下降");

    buddy_series_init(&s);
}

static void test_trend_fluctuating(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;
    /* 100 -> 50 -> 80 -> 30：反复波动，连续下降应被重置 */
    const uint64_t seq[] = {100, 50, 80, 30};
    size_t i;

    printf("趋势：波动（下降计数必须被重置）\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t values[6] = {10, 10, 10, 10, seq[i], 5};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", values, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) == 0,
          "趋势计算成功");
    CHECK_EQ_I64(t.delta, -70, "Δ = -70");
    /* 最后一步是下降（80->30），但前一步是上升，故连续计数为 1 */
    CHECK_EQ_U64(t.consecutive_declines, 1, "连续下降被重置为 1");

    buddy_series_init(&s);
}

static void test_trend_incomplete_frames_ignored(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;

    printf("趋势：不完整帧必须被忽略\n");

    buddy_series_init(&s);

    /* 帧 0：Order4 = 100 */
    {
        uint64_t v[6] = {10, 10, 10, 10, 100, 5};

        init_frame(&f, 1000);
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    /* 帧 1：解析不完整（complete=0），值写成 0 模拟读取失败 */
    {
        uint64_t v[6] = {0, 0, 0, 0, 0, 0};

        init_frame(&f, 1001);
        set_zone(&f, "0", "Normal", v, 6);
        f.complete = 0; /* 关键 */
        buddy_series_append(&s, &f);
    }

    /* 帧 2：Order4 = 80 */
    {
        uint64_t v[6] = {10, 10, 10, 10, 80, 5};

        init_frame(&f, 1002);
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) == 0,
          "趋势计算成功");
    /*
     * 若忽略不完整帧，比较序列是 100 -> 80，下降 1 次。
     * 若不忽略，会变成 100 -> 0 -> 80，产生虚假的大幅下降。
     */
    CHECK_EQ_U64(t.start_blocks, 100, "起始取首个完整帧");
    CHECK_EQ_U64(t.end_blocks, 80, "结束取末个完整帧");
    CHECK_EQ_U64(t.consecutive_declines, 1, "只比较了 1 次（跳过不完整帧）");

    buddy_series_init(&s);
}

static void test_trend_zone_incomplete_ignored(void)
{
    /*
     * 回归测试：整帧 complete=1，但单个 Zone 的 complete=0。
     *
     * 历史缺陷：struct buddy_frame 缺少 complete 字段，且趋势函数
     * 只检查帧级完整性。若某帧读取成功但某个 Zone 解析异常，
     * 会把该 Zone 的 0 值当真值，算出虚假暴降。
     *
     * 构造：Normal 稳定在 100，但中间一帧 Normal 的 complete=0；
     * 期望：该帧被跳过，趋势仍是 100 → 100（无下降）。
     */
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;

    printf("趋势：单 Zone 不完整时必须跳过该 Zone（帧仍可用）\n");

    buddy_series_init(&s);

    /* 帧 0：两个 Zone 都完整 */
    {
        uint64_t nv[6] = {10, 10, 10, 10, 100, 0};
        uint64_t dv[6] = {5, 5, 5, 5, 7, 0};

        init_frame(&f, 1000);
        set_zone(&f, "0", "Normal", nv, 6);
        set_zone(&f, "0", "DMA", dv, 6);
        buddy_series_append(&s, &f);
    }

    /* 帧 1：帧完整，但 Normal 这个 Zone 不完整 */
    {
        uint64_t nv[6] = {0, 0, 0, 0, 1, 0}; /* 错误值 */
        uint64_t dv[6] = {5, 5, 5, 5, 8, 0};

        init_frame(&f, 1001);
        set_zone(&f, "0", "Normal", nv, 6);
        f.zones[0].complete = 0; /* 关键：Zone 级不完整 */
        set_zone(&f, "0", "DMA", dv, 6);
        buddy_series_append(&s, &f);
    }

    /* 帧 2：都完整 */
    {
        uint64_t nv[6] = {10, 10, 10, 10, 100, 0};
        uint64_t dv[6] = {5, 5, 5, 5, 9, 0};

        init_frame(&f, 1002);
        set_zone(&f, "0", "Normal", nv, 6);
        set_zone(&f, "0", "DMA", dv, 6);
        buddy_series_append(&s, &f);
    }

    /* Normal：中间帧被跳过，应为 100 → 100，无下降 */
    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) == 0,
          "趋势计算成功");
    CHECK_EQ_U64(t.start_blocks, 100, "起始 100");
    CHECK_EQ_U64(t.end_blocks, 100, "结束 100（中间错误帧被跳过）");
    CHECK_EQ_U64(t.consecutive_declines, 0, "无下降（未被 0 值误导）");
    CHECK_EQ_U64(t.comparable_steps, 1, "只比较了 1 次");

    /* DMA：三帧都完整，应为 7 → 9 上升 */
    CHECK(buddy_compute_order_trend(&s, "0", "DMA", 4, &t) == 0,
          "DMA 趋势计算成功");
    CHECK_EQ_U64(t.start_blocks, 7, "DMA 起始 7");
    CHECK_EQ_U64(t.end_blocks, 9, "DMA 结束 9");
    CHECK_EQ_U64(t.comparable_steps, 2, "DMA 比较了 2 次");

    buddy_series_init(&s);
}

static void test_trend_errors(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_order_trend t;

    printf("趋势：错误路径\n");

    /* 空序列 */
    buddy_series_init(&s);
    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) != 0,
          "空序列返回失败");

    /* 单帧无法形成趋势 */
    init_frame(&f, 1000);
    {
        uint64_t v[6] = {1, 1, 1, 1, 1, 1};

        set_zone(&f, "0", "Normal", v, 6);
    }
    buddy_series_append(&s, &f);
    CHECK(buddy_compute_order_trend(&s, "0", "Normal", 4, &t) != 0,
          "单帧返回失败");

    /* Zone 不存在 */
    {
        struct buddy_frame f2;

        init_frame(&f2, 1001);
        {
            uint64_t v[6] = {1, 1, 1, 1, 1, 1};

            set_zone(&f2, "0", "Normal", v, 6);
        }
        buddy_series_append(&s, &f2);
    }
    CHECK(buddy_compute_order_trend(&s, "0", "NoSuchZone", 4, &t) != 0,
          "不存在的 Zone 返回失败");

    /* Order 越界 */
    CHECK(buddy_compute_order_trend(&s, "0", "Normal", KM_BUDDY_MAX_ORDERS,
                                    &t) != 0,
          "Order 越界返回失败");

    buddy_series_init(&s);
}

/* ------------------------------------------------------------------ */
/* 高阶页风险判定（三态必须全部覆盖）                                  */
/* ------------------------------------------------------------------ */

static void test_risk_insufficient(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;

    printf("风险：数据不足 -> INSUFFICIENT\n");

    buddy_series_init(&s);

    /* 只有 1 帧，低于 min_frames=3 */
    init_frame(&f, 1000);
    {
        uint64_t v[6] = {10, 10, 10, 10, 10, 10};

        set_zone(&f, "0", "Normal", v, 6);
    }
    buddy_series_append(&s, &f);

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_INSUFFICIENT, "判定为数据不足");
    CHECK(strlen(r.limitation) > 0, "给出限制说明");
    CHECK(strlen(r.rationale) > 0, "给出判读依据（即使数据不足）");

    buddy_series_init(&s);
}

static void test_risk_none_stable(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    size_t i;

    printf("风险：稳定 -> NONE\n");

    buddy_series_init(&s);

    /* 5 帧，Order>=4 始终为 50 */
    for (i = 0; i < 5; i++) {
        uint64_t v[6] = {100, 100, 100, 100, 50, 50};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_NONE, "无风险信号");
    /*
     * 关键回归：NONE 也必须给出依据与总空闲页变化方向。
     * 只输出"未发现风险"会让使用者无法判断
     * 是真的没有风险，还是判定维度选错了。
     */
    CHECK(strlen(r.rationale) > 0, "NONE 也给出判读依据");
    CHECK(strstr(r.rationale, "空闲页") != NULL,
          "依据中包含总空闲页变化");

    buddy_series_init(&s);
}

static void test_risk_signal_declining(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    /* Order>=4 的块数：200 -> 150 -> 100 -> 50，连续 3 次下降 */
    const uint64_t seq[] = {200, 150, 100, 50};
    size_t i;

    printf("风险：连续下降 -> SIGNAL\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t v[6];
        uint64_t half = seq[i] / 2;

        /* 拆成 Order4 与 Order5 各一半，总数 = seq[i] */
        v[0] = 500; /* 低阶充裕，用于说明"低阶不紧张" */
        v[1] = 500;
        v[2] = 500;
        v[3] = 500;
        v[4] = half;
        v[5] = seq[i] - half;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_SIGNAL, "触发风险信号");
    CHECK(strcmp(r.zone_name, "Normal") == 0, "Zone 名称正确");
    CHECK_EQ_U64(r.start_blocks, 200, "起始 200");
    CHECK_EQ_U64(r.end_blocks, 50, "结束 50");
    CHECK_EQ_I64(r.delta, -150, "Δ = -150");
    CHECK_EQ_U64(r.consecutive_declines, 3, "连续下降 3 次");

    /*
     * 关键：限制说明必须明确"这不是因果证据"。
     * 这是设计文档 §12.5 的硬性要求。
     */
    CHECK(strstr(r.limitation, "不构成") != NULL,
          "限制说明声明不构成因果证据");
    CHECK(strstr(r.limitation, "分配请求") != NULL,
          "限制说明指出需要分配证据");
    CHECK(strlen(r.rationale) > 0, "SIGNAL 给出判读依据");
    CHECK(strstr(r.rationale, "连续下降") != NULL,
          "依据中说明连续下降步数");

    /* 理论可拆分能力应随高阶块减少而下降 */
    CHECK(r.end_split_capacity < r.start_split_capacity,
          "理论可拆分能力下降");

    buddy_series_init(&s);
}

static void test_risk_single_decline_not_enough(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    /* 先降一次后持平：连续下降只有 1 次，未达 min_declines=2 */
    const uint64_t seq[] = {200, 100, 100, 100};
    size_t i;

    printf("风险：仅单次下降不触发（反例）\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t v[6] = {500, 500, 500, 500, seq[i], 0};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_NONE, "单次下降不触发风险信号");

    buddy_series_init(&s);
}

static void test_risk_rising_not_triggered(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    const uint64_t seq[] = {50, 100, 150, 200};
    size_t i;

    printf("风险：上升不触发（反例）\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t v[6] = {500, 500, 500, 500, seq[i], 0};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_NONE, "上升趋势不触发");

    buddy_series_init(&s);
}

static void test_risk_multi_zone(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    const uint64_t dma_seq[] = {10, 10, 10, 10};   /* DMA 稳定 */
    const uint64_t norm_seq[] = {300, 200, 100, 20}; /* Normal 剧降 */
    size_t i;

    printf("风险：多 Zone 时选择下降最明显者\n");

    buddy_series_init(&s);

    for (i = 0; i < 4; i++) {
        uint64_t dv[6] = {5, 5, 5, 5, dma_seq[i], 0};
        uint64_t nv[6] = {500, 500, 500, 500, norm_seq[i], 0};

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "DMA", dv, 6);
        set_zone(&f, "0", "Normal", nv, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析执行成功");
    CHECK(r.level == BUDDY_RISK_SIGNAL, "触发信号");
    CHECK(strcmp(r.zone_name, "Normal") == 0, "选中下降最明显的 Normal");

    buddy_series_init(&s);
}

/* ------------------------------------------------------------------ */
/* 容量边界                                                            */
/* ------------------------------------------------------------------ */

static void test_zone_capacity_bound(void)
{
    struct buddy_frame f;
    int i;
    int accepted = 0;
    int rejected = 0;

    printf("边界：Zone 数超过上限时安全拒绝\n");

    init_frame(&f, 1000);
    for (i = 0; i < KM_BUDDY_MAX_ZONES + 5; i++) {
        uint64_t v[6] = {1, 1, 1, 1, 1, 1};
        char name[16];

        snprintf(name, sizeof(name), "Z%d", i);
        if (set_zone(&f, "0", name, v, 6))
            accepted++;
        else
            rejected++;
    }

    CHECK_EQ_U64(f.zone_count, KM_BUDDY_MAX_ZONES, "Zone 数停在上限");
    CHECK_EQ_U64(accepted, KM_BUDDY_MAX_ZONES, "接受上限个数的 Zone");
    CHECK_EQ_U64(rejected, 5, "超出的 5 个被明确拒绝（不是静默丢弃）");
}

/*
 * 回归测试：噪声数据下的趋势检出（路径 B）。
 *
 * 历史缺陷：仅有"连续下降 >= 2 帧"判据时，真实数据无法检出。
 * 实测 30 秒负载下 Order>=4 从 670 降到 602（-10.1%），
 * 但因 Buddy 块数抖动，连续下降帧数不足 2，漏检。
 *
 * 关键：本测试必须模拟【真实碎片化特征】——
 *   高阶块减少的同时，低阶块等量增加，使总空闲页基本不变。
 *   这是"大块被拆成小块"的直接体现，也是 §12.5 定义的碎片化。
 *
 * 若让低阶块保持不变，总空闲页会随高阶一起下降，
 * 那属于"内存被消耗"，路径 B 会（正确地）拒绝触发。
 */
static void test_risk_noisy_decline_path_b(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    /*
     * Order>=4 的块数：整体从 700 降到 500（-28.6%），
     * 但中间反复（700→620→720→580→...），
     * 使得任何相邻两帧都不构成"连续下降"。
     */
    const uint64_t seq[] = {700, 620, 720, 580, 680, 540, 640, 500};
    const size_t n = sizeof(seq) / sizeof(seq[0]);
    size_t i;

    printf("风险：噪声数据整体下降 -> 路径 B 检出\n");

    buddy_series_init(&s);

    for (i = 0; i < n; i++) {
        uint64_t v[6];
        uint64_t high_pages;
        /*
         * 碎片化模拟：每一帧都保持总空闲页恒定。
         *
         * 做法：先算出该帧 Order>=4 占用的等效页数，
         * 再用低阶块把差额补齐到固定的目标总量。
         *
         * 目标总量取起始帧的值：3000×1 + 3000×2 + 3000×4 + T×8 + ...
         * 这里简化为：低阶 0/1/2 固定，用 Order 3 吸收全部差额。
         * 这样无论 seq 如何波动，总页数始终等于 target_pages。
         */
        const uint64_t target_pages = 61800; /* 任意固定值，只需恒定 */

        v[0] = 3000;
        v[1] = 2000;
        v[2] = 1000;
        v[4] = seq[i] / 2;
        v[5] = seq[i] - (seq[i] / 2);

        /* 低阶 0/1/2 占用页数 */
        high_pages = v[0] * 1 + v[1] * 2 + v[2] * 4 +
                     v[4] * 16 + v[5] * 32;

        /*
         * Order 3 吸收差额：每块 8 页。
         * 若差额无法被 8 整除，向上取整会让总页数略增，
         * 但相对 61800 的偏差远小于 1%，不影响容差判定。
         */
        if (high_pages >= target_pages) {
            v[3] = 1; /* 兜底，理论上不会走到 */
        } else {
            v[3] = (target_pages - high_pages) / 8;
        }

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.level == BUDDY_RISK_SIGNAL, "路径 B 检出整体下降");
    CHECK_EQ_U64(r.start_blocks, 700, "起始 700");
    CHECK_EQ_U64(r.end_blocks, 500, "结束 500");
    CHECK_EQ_I64(r.delta, -200, "Δ = -200");
    /*
     * 关键：连续下降帧数应当很少（因为序列反复），
     * 说明检出靠的是路径 B 而非路径 A。
     */
    CHECK(r.consecutive_declines < 2, "连续下降不足 2 帧（路径 A 不成立）");
    CHECK(r.decline_steps > 0, "累计下降步数 > 0");
    CHECK(r.total_steps > 0, "总步数 > 0");
    /* 下降步数应占多数 */
    CHECK((uint64_t)r.decline_steps * 2 >= (uint64_t)r.total_steps,
          "下降步数占多数");
    /* 总空闲页应被判为基本不变（碎片化特征） */
    CHECK(r.total_trend == BUDDY_TOTAL_STABLE,
          "总空闲页在容差内基本不变");

    buddy_series_init(&s);
}

static void test_risk_total_decreasing_not_fragmentation(void)
{
    /*
     * 反例：高阶块下降，但总空闲页也明显减少。
     * 这更像"内存被消耗"，不应触发路径 B 的碎片化信号。
     */
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    const uint64_t seq[] = {700, 620, 720, 580, 680, 540, 640, 500};
    const size_t n = sizeof(seq) / sizeof(seq[0]);
    size_t i;

    printf("风险：总空闲同时大幅减少 -> 不判为碎片化\n");

    buddy_series_init(&s);

    for (i = 0; i < n; i++) {
        uint64_t v[6];
        uint64_t half = seq[i] / 2;

        /*
         * 低阶块随高阶同步大幅减少，
         * 使总空闲页从约 12500 降到约 5000（-60%）。
         */
        uint64_t low = 3000 - (uint64_t)i * 350;

        v[0] = low;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[4] = half;
        v[5] = seq[i] - half;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.level == BUDDY_RISK_NONE,
          "总空闲明显减少时不触发碎片化信号");
    /* 限制说明应指出这是内存消耗 */
    CHECK(strstr(r.limitation, "内存被消耗") != NULL ||
              strstr(r.limitation, "空闲页明显减少") != NULL,
          "限制说明指出内存被消耗");

    buddy_series_init(&s);
}

/*
 * 回归测试：总空闲页的变化必须按相对量判定，不能用 delta 正负号。
 *
 * 历史缺陷：实测 836876 页变化 -1101 页（0.13%）被判为
 * "内存被消耗"。但碎片化的定义特征是"总空闲基本不变而高阶减少"，
 * 把 0.13% 的噪声判为"减少"会掩盖真正的碎片化信号（漏报）。
 *
 * 本测试构造三种情形，验证容差边界。
 */
static void test_total_trend_tolerance(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    size_t i;

    printf("风险：总空闲页变化按相对量判定（容差 5%%）\n");

    /* 情形 1：-0.13% 的微小波动，应判为"基本不变" */
    buddy_series_init(&s);
    for (i = 0; i < 4; i++) {
        /*
         * Order 4 的块数稳定（不触发风险），
         * 但总空闲页微降：通过调整 Order 0 的块数实现。
         * Order 0 块数：837977 → 836876 的近似（用 100000 → 99000）。
         */
        uint64_t v[6];
        uint64_t low = (i == 0) ? 100000 : 99000;

        v[0] = low;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[4] = 100;
        v[5] = 0;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.level == BUDDY_RISK_NONE, "无风险信号");
    CHECK(r.total_trend == BUDDY_TOTAL_STABLE,
          "1% 波动应判为「基本不变」而非「减少」");
    CHECK(strstr(r.limitation, "基本不变") != NULL,
          "限制说明指出总空闲基本不变");
    buddy_series_init(&s);

    /* 情形 2：-50% 明显减少，应判为"内存被消耗" */
    for (i = 0; i < 4; i++) {
        uint64_t v[6];
        uint64_t low = (i == 0) ? 100000 : 50000;

        v[0] = low;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[4] = 100;
        v[5] = 0;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.total_trend == BUDDY_TOTAL_DECREASING, "50% 减少应判为 DECREASING");
    CHECK(strstr(r.limitation, "内存被消耗") != NULL,
          "限制说明指出内存被消耗");
    buddy_series_init(&s);

    /* 情形 3：+50% 明显增加，应判为"内存被释放" */
    for (i = 0; i < 4; i++) {
        uint64_t v[6];
        uint64_t low = (i == 0) ? 50000 : 100000;

        v[0] = low;
        v[1] = 0;
        v[2] = 0;
        v[3] = 0;
        v[4] = 100;
        v[5] = 0;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.total_trend == BUDDY_TOTAL_INCREASING, "50% 增加应判为 INCREASING");
    CHECK(strstr(r.limitation, "内存释放") != NULL, "限制说明指出内存释放");

    buddy_series_init(&s);
}

/*
 * 回归测试：未触发时必须输出"最接近触发"的诊断信息。
 *
 * 历史缺陷：诊断信息被追加到 out->limitation 末尾，
 * 但该字段只有 512 字节，主说明已占约 300 字节，
 * 追加内容被 snprintf 截断而完全丢失。
 * 实测 49.5% 净下降未触发时，报告里看不到任何诊断——
 * 使用者无法区分"确实无趋势"与"判据过严漏检"。
 *
 * 修复：诊断改写入 rationale 字段（内容较短，有充足空间）。
 */
static void test_diag_output_not_truncated(void)
{
    struct buddy_series s;
    struct buddy_frame f;
    struct buddy_risk_report r;
    /*
     * 构造"净下降明显但步数不够"的场景：
     * 序列 500, 100, 100, 100, 100, 100
     * - 净下降 80%（远超 10% 阈值）
     * - 但只有 1 步下降，5 步持平 => 1*2 < 5，路径 B 不成立
     * - 总页数保持恒定（用高阶补偿低阶）
     */
    const uint64_t seq[] = {500, 100, 100, 100, 100, 100};
    const size_t n = sizeof(seq) / sizeof(seq[0]);
    const uint64_t target_pages = 61800;
    size_t i;

    printf("诊断：未触发时输出「最接近触发」信息（不截断）\n");

    buddy_series_init(&s);

    for (i = 0; i < n; i++) {
        uint64_t v[6];
        uint64_t high;

        v[0] = 3000;
        v[1] = 2000;
        v[2] = 1000;
        v[4] = seq[i] / 2;
        v[5] = seq[i] - (seq[i] / 2);

        high = v[0] * 1 + v[1] * 2 + v[2] * 4 + v[4] * 16 + v[5] * 32;
        v[3] = (high < target_pages) ? (target_pages - high) / 8 : 1;

        init_frame(&f, (uint64_t)(1000 + i));
        set_zone(&f, "0", "Normal", v, 6);
        buddy_series_append(&s, &f);
    }

    CHECK(buddy_analyze_high_order_risk(&s, 4, 3, 2, &r) == 0, "分析成功");
    CHECK(r.level == BUDDY_RISK_NONE, "步数不足，不触发");

    /* 关键断言：诊断信息必须实际出现在输出里 */
    CHECK(strstr(r.rationale, "最接近触发") != NULL,
          "rationale 含「最接近触发」诊断");
    CHECK(strstr(r.rationale, "净降") != NULL, "诊断含净降比例");
    CHECK(strstr(r.rationale, "下降步数") != NULL, "诊断含步数统计");
    CHECK(strstr(r.rationale, "路径A") != NULL, "诊断含路径 A 判定");
    CHECK(strstr(r.rationale, "路径B") != NULL, "诊断含路径 B 判定");

    /*
     * 内容不应被截断：检查结尾是否为完整句号的 UTF-8 字节序列。
     *
     * 注意：中文句号 '。' 是 3 字节 UTF-8（0xE3 0x80 0x82），
     * 不能用单引号字符常量比较——那会被编译器当作多字符常量，
     * 且结果与预期不符（这正是本测试最初写错的地方）。
     */
    {
        size_t len = strlen(r.rationale);
        const char *tail = "\xE3\x80\x82"; /* UTF-8 的中文句号 */

        CHECK(len >= 3, "诊断文本非空");
        CHECK(len >= 3 && memcmp(r.rationale + len - 3, tail, 3) == 0,
              "诊断文本完整（以中文句号结尾，未被截断）");
    }

    buddy_series_init(&s);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 3 单元测试（Buddy Analyzer）\n");
    printf("====================================================\n");
    printf("纯内存计算，不读取 /proc，不依赖内核版本\n\n");

    /* 公式 */
    test_order_free_bytes();
    test_zone_free_bytes_pages();
    test_split_capacity();

    /* 环形缓冲 */
    test_series_ring_buffer();
    test_series_overflow();

    /* 趋势 */
    test_trend_declining();
    test_trend_rising();
    test_trend_fluctuating();
    test_trend_incomplete_frames_ignored();
    test_trend_zone_incomplete_ignored();
    test_trend_errors();

    /* 风险判定（三态 + 反例） */
    test_risk_insufficient();
    test_risk_none_stable();
    test_risk_signal_declining();
    test_risk_single_decline_not_enough();
    test_risk_rising_not_triggered();
    test_risk_multi_zone();

    /* 容量边界 */
    test_zone_capacity_bound();

    /* 总空闲页变化的容差判定（防止把噪声当趋势） */
    test_total_trend_tolerance();

    /* 噪声数据下的趋势检出与反例（路径 B） */
    test_risk_noisy_decline_path_b();
    test_risk_total_decreasing_not_fragmentation();

    /* 诊断输出完整性（防止信息被截断） */
    test_diag_output_not_truncated();

    printf("\n----------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
