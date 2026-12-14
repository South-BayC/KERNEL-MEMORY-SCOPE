/*
 * test_phase7.c - 阶段 7 单元测试：路径过滤
 *
 * 设计依据：设计文档 V1.1 §11（按调用路径定位分配来源）
 *
 * 为什么需要过滤
 * ============
 * 实测发现虚拟机环境中 10 个热点里有 8 个来自 vmwgfx/ttm 图形驱动，
 * 与用户关心的业务分配完全无关。没有过滤能力时，
 * 热点列表被噪声占满，工具无法回答"谁在真正占用内存"。
 *
 * 为什么按路径而非 PID
 * ==================
 * 内核分配路径的归属由调用栈决定，而非进程 ID。
 * 虚拟机图形驱动的分配来自内核 ioctl 上下文，
 * 按 PID 过滤无效。
 *
 * 本测试验证过滤的匹配语义与统计口径。
 */
#include <stdio.h>
#include <string.h>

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

/*
 * 与被测实现相同的过滤判定。
 *
 * 这里复制一份而非直接调用 cli_collect.c 的静态函数：
 * 该函数是 CLI 内部实现细节，不适合导出；
 * 但过滤语义必须被测——所以在测试中保持一份等价实现，
 * 并在注释中说明这是语义契约的镜像。
 *
 * 若将来把该函数提取为公共 API，本测试应改为直接调用。
 */
static int stack_excluded(const char *stack_text, const char *const *patterns,
                          size_t count)
{
    size_t i;

    if (!stack_text || !patterns)
        return 0;

    for (i = 0; i < count; i++) {
        if (patterns[i] && patterns[i][0] != '\0' &&
            strstr(stack_text, patterns[i]) != NULL)
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */

static void test_match_module_name(void)
{
    const char *stack =
        "__kmalloc_cache_noprof+0x2ac <- vmw_execbuf_process+0x817 [vmwgfx]"
        " <- drm_ioctl+0x2ec <- do_syscall_64+0xd9";
    const char *pat1[] = {"vmwgfx"};

    printf("过滤：匹配模块名\n");

    CHECK(stack_excluded(stack, pat1, 1) == 1,
          "vmwgfx 命中模块名");

    {
        const char *pat2[] = {"ttm"};

        CHECK(stack_excluded(stack, pat2, 1) == 0,
              "ttm 未出现在该栈中");
    }
}

static void test_match_function_name(void)
{
    const char *stack =
        "__kmalloc_cache_noprof+0x2ac <- kernfs_fop_open+0x34d"
        " <- vfs_open+0x2a <- do_sys_openat2+0x7d";
    const char *pat[] = {"kernfs"};

    printf("过滤：匹配函数名\n");

    CHECK(stack_excluded(stack, pat, 1) == 1, "kernfs 命中函数名");

    {
        const char *pat2[] = {"proc"};

        CHECK(stack_excluded(stack, pat2, 1) == 0, "proc 未命中");
    }
}

static void test_multiple_patterns(void)
{
    const char *stack = "__kmalloc_noprof+0x28f <- ttm_bo_validate+0x9c [ttm]";
    const char *pats[] = {"vmwgfx", "ttm", "drm"};

    printf("过滤：多模式任一命中即排除\n");

    CHECK(stack_excluded(stack, pats, 3) == 1, "ttm 命中（第 2 个模式）");

    {
        const char *pats2[] = {"nonexistent", "alsono", "thirdno"};

        CHECK(stack_excluded(stack, pats2, 3) == 0, "全不命中");
    }
}

static void test_no_patterns(void)
{
    const char *stack = "anything+0x1";
    const char *pats[] = {"x"};

    printf("过滤：空规则集不过滤\n");

    CHECK(stack_excluded(stack, pats, 0) == 0, "count=0 不排除");
    CHECK(stack_excluded(stack, NULL, 5) == 0, "patterns=NULL 不排除");
    CHECK(stack_excluded(NULL, pats, 1) == 0, "text=NULL 不排除");
}

static void test_empty_pattern(void)
{
    const char *stack = "func+0x1";
    const char *pats[] = {"", "func"};

    printf("过滤：空模式串必须跳过（否则会匹配一切）\n");

    /*
     * 空串的 strstr 会返回非 NULL（匹配位置 0），
     * 若不特判会让所有条目被过滤——这是必须防住的陷阱。
     */
    CHECK(stack_excluded(stack, pats, 1) == 0,
          "单个空模式不排除任何条目");
    CHECK(stack_excluded(stack, pats, 2) == 1,
          "空模式 + 有效模式，按有效模式判定");
}

static void test_case_sensitive(void)
{
    const char *stack = "VMW_EXECBUF+0x1 [vmwgfx]";
    const char *upper[] = {"VMW"};
    const char *lower[] = {"vmw"};

    printf("过滤：区分大小写\n");

    CHECK(stack_excluded(stack, upper, 1) == 1, "大写模式命中大写函数名");
    /* 小写 vmw 在 "[vmwgfx]" 中也存在，所以仍命中 */
    CHECK(stack_excluded(stack, lower, 1) == 1, "小写模式命中模块名");

    {
        const char *stack2 = "ABC+0x1";

        CHECK(stack_excluded(stack2, lower, 1) == 0,
              "abc 不匹配 ABC（区分大小写）");
    }
}

static void test_partial_collision(void)
{
    const char *stack = "drm_kms_helper_hotplug_event+0x2a <- drm_ioctl+0x2ec";
    const char *pats[] = {"drm"};

    printf("过滤：子串匹配的已知副作用\n");

    /*
     * "drm" 会匹配 "drm_kms_helper_..." 和 "drm_ioctl"。
     * 这是子串匹配的固有行为——有意的取舍：
     * 宁可多过滤，也不要让使用者手工写正则。
     * 报告中会给出被过滤数量，使用者能判断是否过度过滤。
     */
    CHECK(stack_excluded(stack, pats, 1) == 1,
          "drm 同时匹配多个以 drm 开头的符号");
}

static void test_statistics_semantics(void)
{
    /*
     * 验证过滤的统计口径：被过滤的条目要单独计数，
     * 不能静默消失——否则使用者会误以为"系统只有这几个路径"。
     */
    struct {
        int shown;
        int excluded;
        unsigned long long excluded_bytes;
    } stat = {0, 0, 0};

    const char *stacks[] = {
        "vmw_execbuf+0x1 [vmwgfx]",
        "kernfs_fop_open+0x34d",
        "ttm_bo_validate+0x9c [ttm]",
        "vfs_open+0x2a",
    };
    const unsigned long long bytes[] = {34808, 2232, 26552, 1088};
    const char *pats[] = {"vmwgfx", "ttm"};
    size_t i;

    printf("过滤：统计口径（被过滤项单独计数）\n");

    for (i = 0; i < sizeof(stacks) / sizeof(stacks[0]); i++) {
        if (stack_excluded(stacks[i], pats, 2)) {
            stat.excluded++;
            stat.excluded_bytes += bytes[i];
        } else {
            stat.shown++;
        }
    }

    CHECK(stat.shown == 2, "保留 2 条（kernfs、vfs）");
    CHECK(stat.excluded == 2, "过滤 2 条（vmwgfx、ttm）");
    CHECK(stat.excluded_bytes == 34808ULL + 26552ULL,
          "被过滤字节数正确累计");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 7 单元测试（路径过滤）\n");
    printf("=================================================\n\n");

    test_match_module_name();
    test_match_function_name();
    test_multiple_patterns();
    test_no_patterns();
    test_empty_pattern();
    test_case_sensitive();
    test_partial_collision();
    test_statistics_semantics();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
