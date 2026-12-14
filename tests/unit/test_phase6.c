/*
 * test_phase6.c - 阶段 6 单元测试：调用栈采集与分配路径指纹
 *
 * 设计依据：设计文档 V1.1 §11（Allocation Fingerprint）、§11.3（规范化原则）
 *
 * 覆盖范围：
 *   - 指纹集合的增删查、聚合正确性
 *   - 排序（按活动字节降序）
 *   - 无栈类别（stack_id = -1）必须独立统计，不与其他指纹混同
 *   - 下溢保护（active 不能变负）
 *   - 符号表加载与二分查找解析
 *   - 栈渲染：未解析帧必须保留原地址（§11.3）
 *   - 符号解析统计（§11.4 symbolization_rate 的分子分母）
 *   - 指纹窗口增长（§11.4 window_growth，跨窗口才有定义）
 *   - kptr_restrict 导致地址全 0 时明确标记
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "fingerprint.h"
#include "symtab.h"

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
 * 有符号比较专用。
 *
 * 不能拿 CHECK_EQ_U64 比较负数：它把两边都转成 unsigned long long，
 * -100 会变成 18446744073709551516，断言永远失败（或更糟：
 * 两个不同的负数"相等"）。
 */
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

static struct km_mem_event make_alloc(int32_t stack_id, uint64_t size,
                                      uint64_t ts)
{
    struct km_mem_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ns = ts;
    ev.address = 0x1000 + (uint64_t)(stack_id & 0xff);
    ev.size = size;
    ev.stack_id = stack_id;
    ev.type = KM_MEM_EVENT_ALLOC;
    return ev;
}

/* ------------------------------------------------------------------ */
/* 指纹集合基础                                                        */
/* ------------------------------------------------------------------ */

/*
 * 指纹窗口增长（§11.4 window_growth）。
 *
 * 这条测的是"口径"，不是算术：
 *   - 只在跨窗口时有定义（单窗口的快照无法表达时间变化）
 *   - 无定义时 has = 0，不能编一个 0 让调用方误读成"测到零增长"
 *   - 增长可以是负数（活动字节回落），调用方不能假设单调
 */
static void test_fp_window_growth(void)
{
    struct fingerprint_set *fs = NULL;
    struct km_mem_event ev;
    int64_t growth = 0;
    int has = 0;

    printf("指纹：窗口增长（window_growth 口径）\n");

    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    /* 窗口 1：分配 100 字节 */
    ev = make_alloc(7, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);
    fingerprint_window_tick(fs, 1);

    /*
     * 只有一个快照点：增长无定义。
     * 此时必须 has=0——否则"100 字节从未变过"与
     * "从 0 涨到 100"会被表达成同一个数字。
     */
    CHECK(fingerprint_window_growth(fs, 7, &growth, &has) == 0,
          "查询成功");
    CHECK(has == 0, "单快照时增长无定义");
    CHECK_EQ_U64(growth, 0, "无定义时数值保持 0");

    /* 窗口 2：再分配 150 字节，累计 250 */
    ev = make_alloc(7, 150, 2000);
    fingerprint_on_alloc(fs, &ev, 150);
    fingerprint_window_tick(fs, 2);

    CHECK(fingerprint_window_growth(fs, 7, &growth, &has) == 0,
          "查询成功");
    CHECK(has == 1, "跨两个窗口后增长有定义");
    CHECK_EQ_U64(growth, 150, "增长 = 末窗口 - 首窗口 = 150");

    /* 窗口 3：释放全部 250，活动字节归零 -> 增长为负 */
    fingerprint_on_free(fs, 7, 250, 3000);
    fingerprint_window_tick(fs, 3);

    CHECK(fingerprint_window_growth(fs, 7, &growth, &has) == 0,
          "查询成功");
    CHECK(has == 1, "仍有定义");
    CHECK_EQ_I64(growth, -100, "回落时增长为负（-100）");

    /* 不存在的指纹：返回 -1，且不写入输出 */
    growth = 12345;
    has = 1;
    CHECK(fingerprint_window_growth(fs, 999, &growth, &has) == -1,
          "不存在的指纹返回 -1");
    CHECK(has == 0, "失败时 has 被清零");
    CHECK_EQ_U64(growth, 0, "失败时 growth 被清零");

    /* NULL 集合不应崩溃 */
    CHECK(fingerprint_window_growth(NULL, 7, &growth, &has) == -1,
          "NULL 集合返回 -1");

    fingerprint_destroy(fs);
}

/* ------------------------------------------------------------------ */

static void test_fp_basic_aggregation(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[4];
    struct km_mem_event ev;
    size_t n;
    uint64_t objs, bytes;

    printf("指纹：同栈聚合\n");
    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    /* 同一栈 stack_id=42，分配 3 次共 300 字节 */
    ev = make_alloc(42, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);
    ev = make_alloc(42, 100, 2000);
    fingerprint_on_alloc(fs, &ev, 100);
    ev = make_alloc(42, 100, 3000);
    fingerprint_on_alloc(fs, &ev, 100);

    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 3, "活动对象 3");
    CHECK_EQ_U64(bytes, 300, "活动字节 300");

    n = fingerprint_top_by_bytes(fs, top, 4);
    CHECK_EQ_U64(n, 1, "只有 1 个指纹");
    if (n >= 1) {
        CHECK_EQ_U64(top[0].stack_id, 42, "stack_id 正确");
        CHECK_EQ_U64(top[0].alloc_count, 3, "alloc 计数 3");
        CHECK_EQ_U64(top[0].active_object_count, 3, "活动对象 3");
        CHECK_EQ_U64(top[0].active_bytes, 300, "活动字节 300");
        CHECK_EQ_U64(top[0].max_object_size, 100, "最大对象 100");
        CHECK_EQ_U64(top[0].first_seen_ns, 1000, "首次时间");
        CHECK_EQ_U64(top[0].last_seen_ns, 3000, "最后时间");
    }

    fingerprint_destroy(fs);
}

static void test_fp_free_decrements(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[4];
    struct km_mem_event ev;
    size_t n;
    uint64_t objs, bytes;

    printf("指纹：释放后活动量减少\n");
    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    ev = make_alloc(7, 64, 1000);
    fingerprint_on_alloc(fs, &ev, 64);
    ev = make_alloc(7, 64, 2000);
    fingerprint_on_alloc(fs, &ev, 64);
    fingerprint_on_alloc(fs, &ev, 64);

    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 3, "分配后 3 个");

    /* 释放 1 个 */
    fingerprint_on_free(fs, 7, 64, 3000);

    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 2, "释放后 2 个");
    CHECK_EQ_U64(bytes, 128, "释放后 128 字节");

    n = fingerprint_top_by_bytes(fs, top, 4);
    if (n >= 1) {
        CHECK_EQ_U64(top[0].free_count, 1, "free 计数 1");
        CHECK_EQ_U64(top[0].total_freed_bytes, 64, "累计释放 64");
    }

    fingerprint_destroy(fs);
}

static void test_fp_underflow_guard(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[4];
    struct km_mem_event ev;
    size_t n;

    printf("指纹：下溢保护（释放多于分配）\n");
    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    ev = make_alloc(9, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);

    /*
     * 连续释放 3 次，超过分配次数。
     * active 必须停在 0，不能回绕成巨大无符号值。
     */
    fingerprint_on_free(fs, 9, 100, 2000);
    fingerprint_on_free(fs, 9, 100, 3000);
    fingerprint_on_free(fs, 9, 100, 4000);

    n = fingerprint_top_by_bytes(fs, top, 4);
    CHECK_EQ_U64(n, 1, "指纹仍存在");
    if (n >= 1) {
        CHECK_EQ_U64(top[0].active_object_count, 0, "活动对象停 0，未下溢");
        CHECK_EQ_U64(top[0].active_bytes, 0, "活动字节停 0，未下溢");
    }

    fingerprint_destroy(fs);
}

static void test_fp_no_stack_is_separate(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[4];
    struct km_mem_event ev;
    size_t n;

    printf("指纹：无栈类别独立统计\n");
    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    /* 两条有栈的分配 + 两条无栈的分配 */
    ev = make_alloc(1, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);
    ev = make_alloc(2, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);
    ev = make_alloc(KM_FP_NO_STACK, 500, 1000);
    fingerprint_on_alloc(fs, &ev, 500);
    ev = make_alloc(KM_FP_NO_STACK, 500, 2000);
    fingerprint_on_alloc(fs, &ev, 500);

    n = fingerprint_top_by_bytes(fs, top, 4);
    /*
     * 关键：无栈是一个独立指纹，不是"被丢弃"。
     * 它占用 1000 字节，应排在首位。
     */
    CHECK_EQ_U64(n, 3, "三个独立指纹（含无栈）");
    if (n >= 1) {
        CHECK_EQ_U64(top[0].stack_id, KM_FP_NO_STACK, "无栈排第一");
        CHECK_EQ_U64(top[0].active_bytes, 1000, "无栈占 1000 字节");
        CHECK_EQ_U64(top[0].active_object_count, 2, "无栈 2 个对象");
    }

    /*
     * 无栈分配的释放也必须能扣减 -1 桶。
     *
     * 调用方用独立的 fp_have_alloc 标记“是否命中账本记录”，
     * 不能用 stack_id != -1 判断——否则“找到了记录但无栈”会被
     * 误当成“没找到记录”，-1 桶只增不减。
     */
    fingerprint_on_free(fs, KM_FP_NO_STACK, 500, 3000);
    n = fingerprint_top_by_bytes(fs, top, 4);
    CHECK_EQ_U64(n, 3, "无栈释放后仍是 3 个指纹");
    {
        size_t i;
        int found = 0;

        for (i = 0; i < n; i++) {
            if (top[i].stack_id == KM_FP_NO_STACK) {
                found = 1;
                CHECK_EQ_U64(top[i].active_object_count, 1,
                             "无栈对象减为 1");
                CHECK_EQ_U64(top[i].active_bytes, 500, "无栈字节减为 500");
            }
        }
        CHECK(found, "无栈指纹仍存在");
    }

    fingerprint_destroy(fs);
}

static void test_fp_sort_order(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[8];
    struct km_mem_event ev;
    size_t n;

    printf("指纹：按活动字节降序排序\n");
    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    /* 故意乱序插入：小、大、中 */
    ev = make_alloc(1, 10, 1000);
    fingerprint_on_alloc(fs, &ev, 10);
    ev = make_alloc(2, 1000, 1000);
    fingerprint_on_alloc(fs, &ev, 1000);
    ev = make_alloc(3, 100, 1000);
    fingerprint_on_alloc(fs, &ev, 100);

    n = fingerprint_top_by_bytes(fs, top, 8);
    CHECK_EQ_U64(n, 3, "3 个指纹");
    if (n == 3) {
        CHECK_EQ_U64(top[0].stack_id, 2, "第一是 1000 字节的");
        CHECK_EQ_U64(top[1].stack_id, 3, "第二是 100 字节的");
        CHECK_EQ_U64(top[2].stack_id, 1, "第三是 10 字节的");
    }

    /* 取前 N 个的截断行为 */
    n = fingerprint_top_by_bytes(fs, top, 2);
    CHECK_EQ_U64(n, 2, "只取前 2 个");

    fingerprint_destroy(fs);
}

static void test_fp_empty_and_null(void)
{
    struct fingerprint_set *fs = NULL;
    struct fingerprint_stat top[4];
    uint64_t objs, bytes;

    printf("指纹：空集合与空指针\n");

    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");
    CHECK_EQ_U64(fingerprint_top_by_bytes(fs, top, 4), 0, "空集合返回 0");

    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 0, "空集合对象 0");
    CHECK_EQ_U64(bytes, 0, "空集合字节 0");

    fingerprint_destroy(fs);

    /* 空指针不应崩溃 */
    fingerprint_on_alloc(NULL, NULL, 0);
    fingerprint_on_free(NULL, 0, 0, 0);
    CHECK_EQ_U64(fingerprint_top_by_bytes(NULL, top, 4), 0, "NULL 返回 0");
    fingerprint_destroy(NULL);
    CHECK_EQ_U64(fingerprint_memory_bytes(NULL), 0, "NULL 内存 0");
}

/*
 * 回归测试：超过初始容量必须自动扩容。
 *
 * 旧实现在装载因子达到 0.75 时直接拒绝写入，且检查位于查找之前，
 * 导致统计在某一刻“冻结”。本测试确保：
 *   1. 初始 16 槽位也能记录 100 条路径；
 *   2. 扩容后旧路径仍然命中，不会被当作新路径重复插入。
 */
static void test_fp_grows_beyond_initial(void)
{
    struct fingerprint_set *fs = NULL;
    struct km_mem_event ev;
    uint64_t objs, bytes;
    int i;

    printf("指纹：超过初始容量时自动扩容\n");

    CHECK(fingerprint_init(&fs, 16) == 0, "初始化 16 槽位");

    for (i = 0; i < 100; i++) {
        ev = make_alloc(i, 10, (uint64_t)(i + 1));
        fingerprint_on_alloc(fs, &ev, 10);
    }

    CHECK_EQ_U64(fs->used, 100, "100 条路径全部记录");
    CHECK_EQ_U64(fs->overflow, 0, "扩容过程中无溢出");

    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 100, "活动对象 100");
    CHECK_EQ_U64(bytes, 1000, "活动字节 1000");

    /* 扩容后旧路径必须仍然命中 */
    ev = make_alloc(0, 10, 9999);
    fingerprint_on_alloc(fs, &ev, 10);
    CHECK_EQ_U64(fs->used, 100, "旧路径不重复插入");
    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, 101, "旧路径继续累加");

    fingerprint_destroy(fs);
}

/*
 * 回归测试：路径数达到 KM_FP_MAX 后的行为。
 *
 * 必须同时满足两点：
 *   1. 新路径被拒绝并计入 overflow（报告要能告警）；
 *   2. 已有路径仍然可以继续累加（旧实现会把两者一起冻结）。
 */
static void test_fp_overflow_keeps_existing(void)
{
    struct fingerprint_set *fs = NULL;
    struct km_mem_event ev;
    uint64_t objs, bytes;
    int i;

    printf("指纹：达到路径上限时计溢出且已有路径仍更新\n");

    CHECK(fingerprint_init(&fs, 16) == 0, "初始化");

    for (i = 0; i < KM_FP_MAX; i++) {
        ev = make_alloc(i, 1, (uint64_t)(i + 1));
        fingerprint_on_alloc(fs, &ev, 1);
    }

    CHECK_EQ_U64(fs->used, KM_FP_MAX, "路径数达到上限");
    CHECK_EQ_U64(fs->overflow, 0, "填满过程中无溢出");

    /* 新路径被拒绝，并计入 overflow */
    ev = make_alloc(KM_FP_MAX, 1, 1000000);
    fingerprint_on_alloc(fs, &ev, 1);
    CHECK_EQ_U64(fs->used, KM_FP_MAX, "新路径不再插入");
    CHECK_EQ_U64(fs->overflow, 1, "溢出计数 +1");

    /* 已有路径必须继续累加 */
    ev = make_alloc(0, 1, 1000001);
    fingerprint_on_alloc(fs, &ev, 1);
    CHECK_EQ_U64(fs->overflow, 1, "已有路径不增加溢出");
    fingerprint_totals(fs, &objs, &bytes);
    CHECK_EQ_U64(objs, (uint64_t)KM_FP_MAX + 1, "已有路径仍累加");
    CHECK_EQ_U64(bytes, (uint64_t)KM_FP_MAX + 1, "已有路径字节仍累加");

    fingerprint_destroy(fs);
}

/* ------------------------------------------------------------------ */
/* 符号表                                                              */
/* ------------------------------------------------------------------ */

static int write_file(const char *content, char *path, size_t pathlen)
{
    FILE *fp;
    int fd;

    snprintf(path, pathlen, "/tmp/kmscope_sym_XXXXXX");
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

static void test_symtab_resolve(void)
{
    /*
     * 构造最小 kallsyms：三个函数符号 + 一条数据符号 + 一条模块符号。
     * 地址故意乱序，验证加载时会排序。
     */
    const char *content =
        "ffffffff81200000 T func_c\n"
        "ffffffff81100000 T func_a\n"
        "ffffffff81300000 t func_b\n"
        "ffffffff81400000 D global_var\n"
        "ffffffffc0001000 t mod_func\t[my_mod]\n";
    char path[256];
    struct ksymtab tab;
    char err[256];
    char name[64];
    char module[32];
    uint64_t offset;

    printf("符号表：加载与解析\n");

    CHECK(write_file(content, path, sizeof(path)) == 0, "创建临时 kallsyms");
    CHECK(ksymtab_load(&tab, path, err, sizeof(err)) == 0, "加载成功");

    /* 数据符号（D）应被过滤，只剩 4 个代码符号 */
    CHECK_EQ_U64(tab.count, 4, "只保留代码符号");

    /*
     * 解析 func_a 内部偏移 0x123。
     * 二分查找应找到"地址 <= 目标 的最后一个符号"。
     */
    CHECK(ksymtab_resolve(&tab, 0xffffffff81100123ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析 func_a 内部地址");
    CHECK(strcmp(name, "func_a") == 0, "命中的是 func_a");
    CHECK_EQ_U64(offset, 0x123, "偏移 0x123");
    CHECK(module[0] == '\0', "核心符号无模块名");

    /* 精确命中函数起始 */
    CHECK(ksymtab_resolve(&tab, 0xffffffff81300000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "精确命中 func_b");
    CHECK_EQ_U64(offset, 0, "偏移 0");

    /* 模块符号 */
    CHECK(ksymtab_resolve(&tab, 0xffffffffc0001050ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析模块符号");
    CHECK(strcmp(module, "my_mod") == 0, "模块名已去掉方括号");

    /* 低于所有符号的地址应解析失败 */
    CHECK(ksymtab_resolve(&tab, 0x1000, name, sizeof(name), &offset, module,
                          sizeof(module)) != 0,
          "过低地址解析失败");

    ksymtab_free(&tab);
    unlink(path);
}

static void test_symtab_zeroed_addresses(void)
{
    /*
     * 模拟 kptr_restrict 生效：所有地址为 0。
     * 必须明确标记 addresses_are_zeroed，不能静默当作正常。
     */
    const char *content =
        "0000000000000000 T func_a\n"
        "0000000000000000 T func_b\n";
    char path[256];
    struct ksymtab tab;
    char err[256];

    printf("符号表：地址被隐藏（kptr_restrict）\n");

    CHECK(write_file(content, path, sizeof(path)) == 0, "创建临时 kallsyms");
    CHECK(ksymtab_load(&tab, path, err, sizeof(err)) == 0,
          "加载仍返回成功（符号名可用）");
    CHECK(tab.addresses_are_zeroed == 1, "标记为地址已隐藏");
    CHECK(err[0] != '\0', "错误信息说明原因");

    ksymtab_free(&tab);
    unlink(path);
}

static void test_symtab_strpool(void)
{
    /*
     * 验证字符串池机制：名称通过偏移引用，而非内联数组。
     *
     * 这是为了把 20 万符号的内存从 20 MB 降到约 12 MB。
     * 关键风险：偏移算错会导致名称串位——必须验证多个不同长度的
     * 名称都能正确取回，且模块名与函数名互不干扰。
     */
    const char *content =
        "ffffffff81100000 T a\n"
        "ffffffff81200000 T a_very_long_function_name_here\n"
        "ffffffff81300000 t short\n"
        "ffffffffc0001000 t modone\t[mod_a]\n"
        "ffffffffc0010000 t modtwo\t[a_much_longer_module]\n";
    char path[256];
    struct ksymtab tab;
    char err[256];
    char name[64];
    char module[32];
    uint64_t offset;

    printf("符号表：字符串池偏移正确性\n");

    CHECK(write_file(content, path, sizeof(path)) == 0, "创建临时 kallsyms");
    CHECK(ksymtab_load(&tab, path, err, sizeof(err)) == 0, "加载成功");
    CHECK_EQ_U64(tab.count, 5, "5 个代码符号");
    CHECK(tab.strpool != NULL, "字符串池已分配");
    CHECK(tab.strpool_len > 1, "字符串池非空");

    /* 逐个验证名称未串位 */
    CHECK(ksymtab_resolve(&tab, 0xffffffff81100000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析第 1 个");
    CHECK(strcmp(name, "a") == 0, "短名正确");

    CHECK(ksymtab_resolve(&tab, 0xffffffff81200000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析第 2 个");
    CHECK(strcmp(name, "a_very_long_function_name_here") == 0,
          "长名正确，未串位");

    CHECK(ksymtab_resolve(&tab, 0xffffffff81300000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析第 3 个");
    CHECK(strcmp(name, "short") == 0, "第 3 个名正确");

    /* 模块名与函数名互不干扰 */
    CHECK(ksymtab_resolve(&tab, 0xffffffffc0001000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析模块符号 1");
    CHECK(strcmp(name, "modone") == 0, "模块内函数名正确");
    CHECK(strcmp(module, "mod_a") == 0, "模块名正确");

    CHECK(ksymtab_resolve(&tab, 0xffffffffc0010000ULL, name, sizeof(name),
                          &offset, module, sizeof(module)) == 0,
          "解析模块符号 2");
    CHECK(strcmp(name, "modtwo") == 0, "第 2 个模块内函数名正确");
    CHECK(strcmp(module, "a_much_longer_module") == 0, "长模块名正确");

    ksymtab_free(&tab);
    unlink(path);
}

static void test_symtab_render_keeps_unknown(void)
{
    const char *content =
        "ffffffff81100000 T known_func\n";
    char path[256];
    struct ksymtab tab;
    char err[256];
    char out[512];
    uint64_t frames[4];

    printf("符号表：渲染保留未解析帧（§11.3）\n");

    CHECK(write_file(content, path, sizeof(path)) == 0, "创建临时 kallsyms");
    CHECK(ksymtab_load(&tab, path, err, sizeof(err)) == 0, "加载成功");

    frames[0] = 0xffffffff81100010ULL; /* 可解析 */
    frames[1] = 0x1000ULL;             /* 低于所有符号，不可解析 */
    frames[2] = 0;                     /* 栈结束标记 */

    ksymtab_render_stack(&tab, frames, 3, out, sizeof(out));

    CHECK(strstr(out, "known_func") != NULL, "含已解析符号");
    /*
     * 关键：无法解析的帧必须保留地址，不能被丢弃。
     * 丢弃会让不同的未知栈被错误合并成同一路径。
     */
    CHECK(strstr(out, "0x1000") != NULL, "未解析帧保留原地址");
    CHECK(strstr(out, "未知") != NULL, "未解析帧标记为未知");

    /* 连接符表示调用方向 */
    CHECK(strstr(out, " <- ") != NULL, "帧之间用 <- 连接");

    ksymtab_free(&tab);
    unlink(path);
}

/*
 * 符号解析统计（§11.4 symbolization_rate）。
 *
 * 这条必须测，因为"解析率"很容易被算错：
 *   - 分母应是"实际渲染出的帧"，不是传入的帧数（含 0 结尾、截断）
 *   - 未解析帧仍要保留在文本里（§11.3），但必须在统计里记为 unknown
 * 若统计口径错了，报告会给出一个看似精确的百分比，
 * 而它对应的分子分母都不是使用者以为的东西。
 */
static void test_symtab_resolve_stat(void)
{
    const char *content =
        "ffffffff81100000 T known_func\n"
        "ffffffff81200000 T another_func\n";
    char path[256];
    struct ksymtab tab;
    char err[256];
    char out[512];
    uint64_t frames[4];
    struct ksym_resolve_stat st;

    printf("符号表：解析统计（symbolization_rate）\n");

    CHECK(write_file(content, path, sizeof(path)) == 0, "创建临时 kallsyms");
    CHECK(ksymtab_load(&tab, path, err, sizeof(err)) == 0, "加载成功");

    frames[0] = 0xffffffff81100010ULL; /* 可解析 */
    frames[1] = 0x1000ULL;             /* 不可解析 */
    frames[2] = 0xffffffff81200020ULL; /* 可解析 */
    frames[3] = 0;                     /* 栈结束标记，不计入统计 */

    memset(&st, 0, sizeof(st));
    ksymtab_render_stack_ex(&tab, frames, 4, out, sizeof(out), &st);

    CHECK_EQ_U64(st.total_frames, 3, "0 结尾不计入分母");
    CHECK_EQ_U64(st.resolved_frames, 2, "两个帧解析成功");
    CHECK_EQ_U64(st.unknown_frames, 1, "一个帧未解析");
    CHECK_EQ_U64(st.total_frames,
                 st.resolved_frames + st.unknown_frames,
                 "已解析 + 未解析 == 总数");

    /* stat 可为 NULL，行为应与不带统计的版本完全一致 */
    {
        char out2[512];
        size_t n1;
        size_t n2;

        n1 = (size_t)ksymtab_render_stack(&tab, frames, 4, out2,
                                          sizeof(out2));
        n2 = (size_t)ksymtab_render_stack_ex(&tab, frames, 4, out,
                                             sizeof(out), NULL);
        CHECK_EQ_U64(n1, n2, "stat=NULL 时返回长度一致");
        CHECK(strcmp(out, out2) == 0, "stat=NULL 时文本一致");
    }

    /* 空栈：分母为 0，调用方据此把解析率标为"无定义" */
    memset(&st, 0, sizeof(st));
    ksymtab_render_stack_ex(&tab, NULL, 0, out, sizeof(out), &st);
    CHECK_EQ_U64(st.total_frames, 0, "空栈分母为 0");

    ksymtab_free(&tab);
    unlink(path);
}

static void test_symtab_empty_stack(void)
{
    char out[128];
    uint64_t frames[1] = {0};

    printf("符号表：空栈处理\n");

    /* 空栈不应崩溃，应给出明确提示 */
    ksymtab_render_stack(NULL, frames, 0, out, sizeof(out));
    CHECK(strstr(out, "无栈帧") != NULL, "空栈给出提示");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 6 单元测试（调用栈与指纹）\n");
    printf("=================================================\n\n");

    /* 指纹 */
    test_fp_window_growth();
    test_fp_basic_aggregation();
    test_fp_free_decrements();
    test_fp_underflow_guard();
    test_fp_no_stack_is_separate();
    test_fp_sort_order();
    test_fp_empty_and_null();
    test_fp_grows_beyond_initial();
    test_fp_overflow_keeps_existing();

    /* 符号表 */
    test_symtab_resolve();
    test_symtab_strpool();
    test_symtab_zeroed_addresses();
    test_symtab_render_keeps_unknown();
    test_symtab_resolve_stat();
    test_symtab_empty_stack();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
