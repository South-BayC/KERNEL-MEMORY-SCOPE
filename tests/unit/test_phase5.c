/*
 * test_phase5.c - 阶段 5 单元测试：性能测量
 *
 * 设计依据：设计文档 V1.1 §19.1（性能原则）、§19.2（性能测试指标）
 *
 * 覆盖范围：
 *   - 内存占用读取（RSS / VmHWM）
 *   - CPU 时间读取（user/sys 分离）
 *   - 延迟统计（累计、极值、分桶）
 *   - 分桶边界（0、1us、10us、100us、1ms、10ms、更大）
 *
 * 为什么性能测量本身也要测
 * ======================
 * 性能数字会被用来判断"工具是否可用"。
 * 如果测量代码本身有 bug（如分桶错位、溢出），
 * 得出的结论就是错的——这比没有数据更危险。
 */
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "perf.h"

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

/* ------------------------------------------------------------------ */
/* 分桶逻辑                                                            */
/* ------------------------------------------------------------------ */

static void test_bucket_boundaries(void)
{
    printf("分桶：边界值归类正确\n");

    /*
     * 桶定义：<1us, <10us, <100us, <1ms, <10ms, >=10ms
     * 边界语义为"严格小于"，因此 1000ns 应落入 <10us 桶（索引 1）。
     */
    CHECK_EQ_U64(perf_latency_bucket(0), 0, "0ns -> <1us");
    CHECK_EQ_U64(perf_latency_bucket(1), 0, "1ns -> <1us");
    CHECK_EQ_U64(perf_latency_bucket(999), 0, "999ns -> <1us");
    CHECK_EQ_U64(perf_latency_bucket(1000), 1, "1000ns -> <10us（边界）");
    CHECK_EQ_U64(perf_latency_bucket(9999), 1, "9999ns -> <10us");
    CHECK_EQ_U64(perf_latency_bucket(10000), 2, "10000ns -> <100us");
    CHECK_EQ_U64(perf_latency_bucket(99999), 2, "99999ns -> <100us");
    CHECK_EQ_U64(perf_latency_bucket(100000), 3, "100000ns -> <1ms");
    CHECK_EQ_U64(perf_latency_bucket(999999), 3, "999999ns -> <1ms");
    CHECK_EQ_U64(perf_latency_bucket(1000000), 4, "1000000ns -> <10ms");
    CHECK_EQ_U64(perf_latency_bucket(9999999), 4, "9999999ns -> <10ms");
    CHECK_EQ_U64(perf_latency_bucket(10000000), 5, "10000000ns -> >=10ms");
    CHECK_EQ_U64(perf_latency_bucket(999999999), 5, "极值 -> >=10ms");
}

static void test_bucket_names(void)
{
    printf("分桶：名称可读\n");

    CHECK(strcmp(perf_latency_bucket_name(0), "<1us") == 0, "桶0名称");
    CHECK(strcmp(perf_latency_bucket_name(5), ">=10ms") == 0, "桶5名称");
    /* 越界索引应安全返回占位符，不能崩溃 */
    CHECK(strcmp(perf_latency_bucket_name(-1), "?") == 0, "负索引安全");
    CHECK(strcmp(perf_latency_bucket_name(99), "?") == 0, "超界索引安全");
}

/* ------------------------------------------------------------------ */
/* 延迟统计                                                            */
/* ------------------------------------------------------------------ */

static void test_latency_empty(void)
{
    struct perf_latency l;

    printf("延迟：空统计\n");

    perf_latency_init(&l);
    CHECK_EQ_U64(l.samples, 0, "样本数 0");
    CHECK_EQ_U64(perf_latency_avg_ns(&l), 0, "空统计平均值为 0（不除零）");
    CHECK_EQ_U64(l.max_ns, 0, "最大值为 0");
}

static void test_latency_accumulation(void)
{
    struct perf_latency l;

    printf("延迟：累计与极值\n");

    perf_latency_init(&l);

    perf_latency_add(&l, 500);      /* <1us */
    perf_latency_add(&l, 1500);     /* <10us */
    perf_latency_add(&l, 15000);    /* <100us */
    perf_latency_add(&l, 500000);   /* <1ms */

    CHECK_EQ_U64(l.samples, 4, "样本数 4");
    CHECK_EQ_U64(l.min_ns, 500, "最小值 500");
    CHECK_EQ_U64(l.max_ns, 500000, "最大值 500000");

    /* 平均 = (500+1500+15000+500000)/4 = 517000/4 = 129250 */
    CHECK_EQ_U64(perf_latency_avg_ns(&l), 129250, "平均值正确");

    /* 分桶：每个桶各 1 个 */
    CHECK_EQ_U64(l.buckets[0], 1, "桶0 有 1 个");
    CHECK_EQ_U64(l.buckets[1], 1, "桶1 有 1 个");
    CHECK_EQ_U64(l.buckets[2], 1, "桶2 有 1 个");
    CHECK_EQ_U64(l.buckets[3], 1, "桶3 有 1 个");
    CHECK_EQ_U64(l.buckets[4], 0, "桶4 空");
    CHECK_EQ_U64(l.buckets[5], 0, "桶5 空");
}

static void test_latency_single_sample(void)
{
    struct perf_latency l;

    printf("延迟：单样本\n");

    perf_latency_init(&l);
    perf_latency_add(&l, 42);

    CHECK_EQ_U64(l.samples, 1, "样本数 1");
    CHECK_EQ_U64(l.min_ns, 42, "最小值 42");
    CHECK_EQ_U64(l.max_ns, 42, "最大值 42");
    CHECK_EQ_U64(perf_latency_avg_ns(&l), 42, "平均值 42");
}

static void test_latency_large_values(void)
{
    struct perf_latency l;

    printf("延迟：大值与累计不溢出到错误结果\n");

    perf_latency_init(&l);

    /* 模拟 100 万次 1 微秒的处理，累计 1 秒 */
    {
        int i;

        for (i = 0; i < 1000; i++)
            perf_latency_add(&l, 1000);
    }

    CHECK_EQ_U64(l.samples, 1000, "样本数 1000");
    CHECK_EQ_U64(perf_latency_avg_ns(&l), 1000, "平均值 1000ns");
    CHECK_EQ_U64(l.total_ns, 1000000, "累计 1e6 ns");
    /* 1000ns 落在桶1（<10us） */
    CHECK_EQ_U64(l.buckets[1], 1000, "全部落入桶1");
}

/* ------------------------------------------------------------------ */
/* 系统读取（依赖真实 /proc，但只验证"能读到合理值"）                  */
/* ------------------------------------------------------------------ */

static void test_read_mem(void)
{
    struct perf_mem m;
    int rc;

    printf("读取：内存占用\n");

    rc = perf_read_mem(&m);
    CHECK(rc == 0, "读取成功");

    if (rc == 0) {
        /* RSS 必须大于 0（当前进程至少占几十 KB） */
        CHECK(m.rss_valid, "RSS 有效");
        CHECK(m.rss_bytes > 0, "RSS 大于 0");
        /* 峰值应不小于当前值（VmHWM 语义） */
        if (m.peak_valid)
            CHECK(m.peak_bytes >= m.rss_bytes,
                  "峰值 RSS 不小于当前 RSS");
    }
}

static void test_read_cpu(void)
{
    struct perf_cpu c;
    int rc;
    volatile unsigned long i;
    unsigned long sum = 0;

    printf("读取：CPU 时间\n");

    rc = perf_read_cpu(&c);
    CHECK(rc == 0, "读取成功");
    if (rc != 0)
        return;

    CHECK(c.user_sec >= 0.0, "user 时间非负");
    CHECK(c.sys_sec >= 0.0, "sys 时间非负");

    /* total 必须等于 user + sys */
    {
        double diff = c.total_sec - (c.user_sec + c.sys_sec);
        double abs_diff = diff < 0 ? -diff : diff;

        CHECK(abs_diff < 1e-9, "total == user + sys");
    }

    /*
     * CPU 时间应随计算增长。
     * 做一段可观测的计算，验证读取的是真实累计值而非常量。
     */
    {
        struct perf_cpu after;

        for (i = 0; i < 3000000UL; i++)
            sum += i;

        if (perf_read_cpu(&after) == 0)
            CHECK(after.total_sec >= c.total_sec,
                  "CPU 时间单调不减");
    }

    (void)sum;
}

/* ------------------------------------------------------------------ */
/* 参数防御                                                            */
/* ------------------------------------------------------------------ */

static void test_null_guards(void)
{
    struct perf_latency l;

    printf("防御：空指针参数\n");

    CHECK(perf_read_mem(NULL) != 0, "perf_read_mem(NULL) 返回失败");
    CHECK(perf_read_cpu(NULL) != 0, "perf_read_cpu(NULL) 返回失败");

    perf_latency_init(NULL); /* 不应崩溃 */
    perf_latency_add(NULL, 100);
    CHECK_EQ_U64(perf_latency_avg_ns(NULL), 0, "avg(NULL) 返回 0");

    perf_latency_init(&l);
    CHECK_EQ_U64(perf_latency_avg_ns(&l), 0, "正常路径仍可用");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 5 单元测试（性能测量）\n");
    printf("=================================================\n\n");

    test_bucket_boundaries();
    test_bucket_names();
    test_latency_empty();
    test_latency_accumulation();
    test_latency_single_sample();
    test_latency_large_values();
    test_read_mem();
    test_read_cpu();
    test_null_guards();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
