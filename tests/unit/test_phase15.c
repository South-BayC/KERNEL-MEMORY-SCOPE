/*
 * test_phase15.c - 阶段 15 单元测试：窗口序列与覆盖时长
 *
 * 设计依据：设计文档 V1.1 §14.3（窗口聚合）、§19.1（内存有界）
 *
 * 为什么需要这套测试
 * =================
 * 窗口逻辑原本在 cli_collect.c 的 static 函数里，缺陷只能靠真实采集发现。
 * 实际发生过（均在真实采集中暴露，单元测试无法触及）：
 *   - 末窗口被整个丢弃（5 秒采集得到 0 个窗口）
 *   - 事件跳跃多窗口时中间窗口全部丢失
 *   - 覆盖时长按 count × 窗口长度算，高估 2.54%
 *   - 改用 prev_end 后算出 9 秒（末窗口自身跨度），与账本 39 秒矛盾
 * 抽成本模块后，这些全部变成可测的纯函数行为。
 */
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "window_tracker.h"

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

#define NS 1000000000ULL
#define SPW (5ULL * NS)

/* 指纹回调桩：记录被调用的窗口序号 */
static uint64_t g_tick_last;
static int g_tick_count;

static void stub_tick(void *user, uint64_t index)
{
    (void)user;
    g_tick_last = index;
    g_tick_count++;
}

/* ------------------------------------------------------------------ */

static void test_init(void)
{
    struct window_tracker w;

    printf("初始化与默认窗口长度\n");

    window_tracker_init(&w, 12345, SPW);
    CHECK_EQ_U64(w.start_ns, 12345, "起点被保留");
    CHECK_EQ_U64(w.duration_ns, SPW, "窗口长度被保留");
    CHECK_EQ_U64(w.count, 0, "初始无窗口");

    /* duration 为 0 时回退到默认 5 秒，避免除零与零长窗口 */
    window_tracker_init(&w, 0, 0);
    CHECK_EQ_U64(w.duration_ns, SPW, "duration=0 时使用默认 5 秒");

    window_tracker_init(NULL, 0, SPW); /* 不应崩溃 */
    CHECK(1, "NULL 初始化不崩溃");
}

static void test_empty_window_not_recorded(void)
{
    struct window_tracker w;

    printf("空窗口不写入序列，但推进时间轴\n");

    window_tracker_init(&w, 0, SPW);

    /*
     * 没有任何 alloc/free 就提交：不写入序列。
     * 否则会造出"活动对象 0、分配 0 次"的假窗口，
     * 读者会以为那是一个真实观测区间。
     */
    CHECK_EQ_U64(window_tracker_close(&w, 100, 200, 0, SPW), 0,
                 "空窗口不写入序列");
    CHECK_EQ_U64(w.count, 0, "序列仍为空");

    /*
     * 但时间轴与序号必须推进。
     * 早期实现的缺陷：close 既不推进 start_ns 也不推进 seq，导致
     *   - 后续 advance 会把这段时间重走一遍，凭空产生 gap；
     *   - 指纹的 first/last_window_index 差值失真，window_growth 被压平。
     */
    CHECK_EQ_U64(w.seq, 1, "空窗口仍推进窗口序号");
    CHECK_EQ_U64(w.start_ns, SPW, "空窗口仍推进时间轴");
}

static void test_close_and_counts(void)
{
    struct window_tracker w;

    printf("窗口提交与字段写入\n");

    window_tracker_init(&w, 0, SPW);

    window_tracker_note_alloc(&w);
    window_tracker_note_alloc(&w);
    window_tracker_note_free(&w);

    CHECK_EQ_U64(window_tracker_close(&w, 10, 1000, 500, SPW), 1,
                 "有事件时提交成功");
    CHECK_EQ_U64(w.count, 1, "序列有 1 个窗口");
    CHECK_EQ_U64(w.slots[0].alloc_count, 2, "alloc 计数");
    CHECK_EQ_U64(w.slots[0].free_count, 1, "free 计数");
    CHECK_EQ_U64(w.slots[0].active_objects, 10, "活动对象");
    CHECK_EQ_U64(w.slots[0].active_bytes, 1000, "活动字节");
    CHECK_EQ_U64(w.slots[0].fp_active_bytes_total, 500, "指纹字节");
    CHECK_EQ_U64(w.slots[0].end_ns, SPW, "结束时刻");

    /* 提交后当前窗口计数被清零 */
    CHECK_EQ_U64(w.cur_alloc, 0, "提交后 alloc 计数清零");
    CHECK_EQ_U64(w.cur_free, 0, "提交后 free 计数清零");
}

static void test_advance_single_window(void)
{
    struct window_tracker w;

    printf("单窗口推进\n");

    window_tracker_init(&w, 0, SPW);
    window_tracker_note_alloc(&w);

    /* 恰好落在第一个边界：推进 0 个 gap，提交 1 个窗口 */
    CHECK_EQ_U64(window_tracker_advance(&w, SPW, 10, 100, 0), 0,
                 "恰在边界无 gap");
    CHECK_EQ_U64(w.count, 1, "提交 1 个窗口");
    CHECK_EQ_U64(w.slots[0].end_ns, SPW, "边界为 1 个窗口长度");
    CHECK_EQ_U64(w.gaps, 0, "无观测空洞");
}

static void test_advance_multi_window_gap(void)
{
    struct window_tracker w;

    printf("跨多窗口推进（关键回归）\n");

    window_tracker_init(&w, 0, SPW);
    window_tracker_note_alloc(&w);

    /*
     * 事件跳到第 10 个窗口：应提交 1 个窗口 + 9 个 gap。
     * 早期实现的错误是"推进 10 次但只记 1 个窗口"，中间 9 个完全丢失
     * 且不计入任何统计——连"丢了多少"都无从得知。
     *
     * 提交的是【第一个】窗口（start~start+dur），不是 ts 所在窗口：
     * 进入 advance 时 cur_alloc 已含该窗口内已处理的事件，
     * 而 ts 已越界说明该窗口结束了。cur_alloc 无法逐条拆分，
     * 因此整体记到第一个关闭的窗口，误差仅"触发跳跃的那 1 条"。
     */
    CHECK_EQ_U64(window_tracker_advance(&w, 10 * SPW + 1, 10, 100, 0), 9,
                 "跳过 9 个中间窗口");
    CHECK_EQ_U64(w.count, 1, "只提交 1 个窗口");
    CHECK_EQ_U64(w.gaps, 9, "空洞计数为 9");
    CHECK_EQ_U64(w.slots[0].end_ns, SPW,
                 "提交的是第一个窗口（end = 1 个窗口长度）");

    /* 不变量：提交窗口数 + gap 数 == 推进的窗口数 */
    CHECK_EQ_U64(w.count + w.gaps, 10, "写入 + gap == 推进窗口数");
}

static void test_advance_unbounded_jump(void)
{
    struct window_tracker w;

    printf("极端跳跃（100 个窗口）\n");

    window_tracker_init(&w, 0, SPW);
    window_tracker_note_alloc(&w);

    CHECK_EQ_U64(window_tracker_advance(&w, 100 * SPW + 1, 1, 1, 0), 99,
                 "跳过 99 个窗口");
    CHECK_EQ_U64(w.count, 1, "仍只提交 1 个");
    CHECK_EQ_U64(w.count + w.gaps, 100, "不变量成立");
}

static void test_covered_seconds(void)
{
    struct window_tracker w;

    printf("覆盖时长（关键回归：缺陷 8/9）\n");

    window_tracker_init(&w, 0, SPW);

    /* 8 个窗口，前 7 个完整，末窗 end = 39.097 秒（真实采集值） */
    {
        int i;

        for (i = 1; i <= 7; i++) {
            window_tracker_note_alloc(&w);
            window_tracker_close(&w, 10, 100, 0, (uint64_t)i * SPW);
        }
        window_tracker_note_alloc(&w);
        window_tracker_close(&w, 10, 100, 0, 39097000000ULL);
    }

    CHECK_EQ_U64(w.count, 8, "8 个窗口");

    /*
     * 正确值：5 + (39.097 - 5) = 39 秒
     * 错误值 A（count × 5）：40 秒，高估 2.54%
     * 错误值 B（末窗 - 倒数第二窗）：4 秒，低估 35 秒
     */
    CHECK_EQ_U64(window_tracker_covered_seconds(&w), 39,
                 "覆盖 39 秒（不是 40，也不是 4）");

    /* 末窗口不完整：跨度 4.097 秒 < 5 秒 */
    CHECK_EQ_U64(window_tracker_tail_partial(&w), 1,
                 "末窗口标记为不完整");
}

static void test_covered_exact_boundary(void)
{
    struct window_tracker w;
    int i;

    printf("覆盖时长：恰好整数个窗口\n");

    window_tracker_init(&w, 0, SPW);

    /* 8 个完整窗口，末窗 end 正好 40 秒 */
    for (i = 1; i <= 8; i++) {
        window_tracker_note_alloc(&w);
        window_tracker_close(&w, 10, 100, 0, (uint64_t)i * SPW);
    }

    CHECK_EQ_U64(window_tracker_covered_seconds(&w), 40,
                 "完整窗口时覆盖 40 秒");
    CHECK_EQ_U64(window_tracker_tail_partial(&w), 0,
                 "不误报末窗口不完整");
}

static void test_covered_single_window(void)
{
    struct window_tracker w;

    printf("覆盖时长：单个窗口\n");

    window_tracker_init(&w, 0, SPW);
    window_tracker_note_alloc(&w);
    window_tracker_close(&w, 10, 100, 0, SPW);

    CHECK_EQ_U64(window_tracker_covered_seconds(&w), 5,
                 "单窗口覆盖 5 秒");
    CHECK_EQ_U64(window_tracker_tail_partial(&w), 0,
                 "单窗口不算不完整");

    window_tracker_init(&w, 0, SPW);
    CHECK_EQ_U64(window_tracker_covered_seconds(&w), 0, "无窗口时为 0");
}

static void test_capacity_rollover(void)
{
    struct window_tracker w;
    int i;

    printf("容量满后左移（§19.1 内存有界）\n");

    window_tracker_init(&w, 0, SPW);

    for (i = 0; i < KM_WINDOW_CAPACITY + 3; i++) {
        window_tracker_note_alloc(&w);
        window_tracker_close(&w, (uint64_t)i, 100, 0,
                             (uint64_t)(i + 1) * SPW);
    }

    CHECK_EQ_U64(w.count, KM_WINDOW_CAPACITY, "不超过容量上限");
    CHECK_EQ_U64(w.skipped, 3, "丢弃 3 个最早窗口");

    /*
     * 保留的应是最近 KM_WINDOW_CAPACITY 个：首个窗口的 active_objects
     * 应为 3（被丢掉 3 个），末个为 CAPACITY+2。
     */
    CHECK_EQ_U64(w.slots[0].active_objects, 3, "首窗口为第 4 个");
    CHECK_EQ_U64(w.slots[KM_WINDOW_CAPACITY - 1].active_objects,
                 (uint64_t)(KM_WINDOW_CAPACITY + 2), "末窗口为最新");
}

static void test_seq_monotonic(void)
{
    struct window_tracker w;

    printf("窗口序号单调递增（不受容量丢弃影响）\n");

    window_tracker_init(&w, 0, SPW);
    window_tracker_set_fp_tick(&w, stub_tick, NULL);

    g_tick_count = 0;
    g_tick_last = 0;

    window_tracker_note_alloc(&w);
    window_tracker_close(&w, 1, 1, 0, SPW);
    CHECK_EQ_U64(g_tick_count, 1, "提交窗口触发一次指纹快照");
    CHECK_EQ_U64(g_tick_last, 1, "序号从 1 开始");

    window_tracker_note_alloc(&w);
    window_tracker_close(&w, 1, 1, 0, 2 * SPW);
    CHECK_EQ_U64(g_tick_last, 2, "序号递增到 2");

    /* 跨窗跳跃：每个被跳过的窗口也应推进序号 */
    window_tracker_note_alloc(&w);
    window_tracker_advance(&w, 10 * SPW, 1, 1, 0);
    CHECK_EQ_U64(g_tick_last, 10, "跳跃后序号到达 10");
    CHECK_EQ_U64(g_tick_count, 10, "每个窗口都触发过快照");
}

static void test_null_safety(void)
{
    struct window_tracker w;

    printf("NULL 安全\n");

    window_tracker_init(&w, 0, SPW);

    window_tracker_note_alloc(NULL);
    window_tracker_note_free(NULL);
    window_tracker_set_fp_tick(NULL, stub_tick, NULL);
    CHECK_EQ_U64(window_tracker_close(NULL, 0, 0, 0, 0), 0, "close(NULL)");
    CHECK_EQ_U64(window_tracker_advance(NULL, 0, 0, 0, 0), 0,
                 "advance(NULL)");
    CHECK_EQ_U64(window_tracker_covered_seconds(NULL), 0, "covered(NULL)");
    CHECK_EQ_U64(window_tracker_tail_partial(NULL), 0, "partial(NULL)");
    CHECK(1, "NULL 入参均不崩溃");
}

static void test_shared_helpers(void)
{
    printf("共用公式（采集侧与报告侧同一实现）\n");

    /*
     * 这段公式曾有两个独立实现，只改一处导致报告自相矛盾。
     * 现在两侧都调用 window_covered_seconds_from，
     * 这里直接验证该函数本身。
     */
    CHECK_EQ_U64(window_covered_seconds_from(0, 0, SPW), 5,
                 "首尾相同（单窗口）→ 一个完整窗口");
    CHECK_EQ_U64(window_covered_seconds_from(SPW, SPW, SPW), 5,
                 "单窗口边界 → 5 秒");

    /* 8 窗口、末窗 39.097 秒：5 + 34 = 39 */
    CHECK_EQ_U64(window_covered_seconds_from(SPW, 39097000000ULL, SPW), 39,
                 "末窗口不完整时按实际跨度");

    /* 8 个完整窗口：5 + 35 = 40 */
    CHECK_EQ_U64(window_covered_seconds_from(SPW, 40ULL * NS, SPW), 40,
                 "全部完整窗口");

    CHECK_EQ_U64(window_covered_seconds_from(SPW, 40ULL * NS, 0), 0,
                 "duration=0 时返回 0");

    /* 末窗口完整性 */
    CHECK_EQ_U64(window_tail_partial_from(SPW, 39097000000ULL, SPW), 1,
                 "39.097 秒的末窗不完整");
    CHECK_EQ_U64(window_tail_partial_from(SPW, 40ULL * NS, SPW), 0,
                 "整数窗口不算不完整");
    CHECK_EQ_U64(window_tail_partial_from(SPW, SPW, SPW), 0,
                 "单窗口不算不完整");
    CHECK_EQ_U64(window_tail_partial_from(SPW, 40ULL * NS, 0), 0,
                 "duration=0 不算不完整");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 15 单元测试（窗口序列与覆盖时长）\n");
    printf("=========================================================\n\n");

    test_init();
    test_empty_window_not_recorded();
    test_close_and_counts();
    test_advance_single_window();
    test_advance_multi_window_gap();
    test_advance_unbounded_jump();
    test_covered_seconds();
    test_covered_exact_boundary();
    test_covered_single_window();
    test_capacity_rollover();
    test_seq_monotonic();
    test_null_safety();
    test_shared_helpers();

    printf("\n---------------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
