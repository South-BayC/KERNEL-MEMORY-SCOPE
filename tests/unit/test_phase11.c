/*
 * test_phase11.c - 阶段 11 单元测试：配置文件
 *
 * 设计依据：设计文档 V1.1 §18.2（配置文件）、§15.3（阈值可配置）
 *
 * 为什么配置解析需要重点测试
 * ========================
 * 配置错误有两种后果，都很隐蔽：
 *   1. 拼错键名被静默忽略 -> 使用者以为功能已启用，实际没有
 *   2. 类型/范围错误被静默截断 -> 实际行为与预期不符
 *
 * 设计书 §18.2 明确要求"校验类型、范围和未知字段策略"。
 * 本测试逐条验证这三项。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "config.h"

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

/* 写临时配置文件，返回路径 */
static const char *write_temp(const char *content, char *path, size_t pathlen)
{
    static int counter = 0;
    FILE *fp;

    snprintf(path, pathlen, "/tmp/kmscope_cfg_%d_%d.json", (int)getpid(),
             counter++);

    fp = fopen(path, "w");
    if (!fp)
        return NULL;
    fputs(content, fp);
    fclose(fp);
    return path;
}

/* ------------------------------------------------------------------ */

/* 辅助：判断 2 的幂（测试侧独立实现，不复用产品代码） */
static int is_power_of_two_ok(unsigned v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

static void test_defaults(void)
{
    struct km_config cfg;

    printf("配置：默认值\n");

    config_defaults(&cfg);

    CHECK(cfg.enable_heap == 1, "默认启用 heap");
    CHECK(cfg.enable_buddy == 1, "默认启用 buddy");
    CHECK(cfg.enable_cma == 0, "默认关闭 cma");
    CHECK(cfg.enable_stacks == 0, "默认关闭栈采集");
    CHECK(cfg.enable_cache_free == 0, "默认关闭 cache_free");
    CHECK(cfg.enable_bulk_free == 0, "默认关闭 bulk_free");
    /*
     * 页面分配失败采集默认必须关闭：kprobe 开销落在全部分配路径上，
     * 默认开启会让"只想看 Heap 生命周期"的使用者付出无法预期的代价。
     */
    CHECK(cfg.enable_page_fail == 0, "默认关闭 page_fail");
    CHECK(cfg.loaded_from_file == 0, "默认非文件加载");

    /*
     * 关键：默认 fingerprint 必须为 0。
     * 它与 enable_stacks=0 配套——若默认为 1，配置文件一加载
     * 就会触发「指纹需要栈但没开栈」的矛盾检查。
     */
    CHECK(cfg.enable_fingerprint == 0,
          "默认关闭指纹（依赖栈采集，栈默认也关闭）");

    CHECK_EQ_U64(cfg.ring_buffer_bytes, 8u << 20, "默认 Ring Buffer 8 MiB");
    CHECK(is_power_of_two_ok(cfg.ring_buffer_bytes), "默认值是 2 的幂");
    CHECK(strcmp(cfg.session_dir, "./sessions") == 0, "默认会话目录");
}

static void test_valid_config(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];
    const char *content =
        "{\n"
        "  \"collector\": {\n"
        "    \"enable_heap\": true,\n"
        "    \"enable_buddy\": true,\n"
        "    \"enable_cma\": false,\n"
        "    \"ring_buffer_bytes\": 16777216,\n"
        "    \"user_queue_capacity\": 131072,\n"
        "    \"enable_stacks\": true\n"
        "  },\n"
        "  \"sampling\": {\n"
        "    \"buddy_interval_ms\": 500,\n"
        "    \"analysis_window_ms\": 10000\n"
        "  },\n"
        "  \"analysis\": {\n"
        "    \"enable_fingerprint\": true\n"
        "  },\n"
        "  \"output\": {\n"
        "    \"session_dir\": \"/var/log/kmscope\",\n"
        "    \"format\": \"text\"\n"
        "  }\n"
        "}\n";

    printf("配置：完整的合法配置\n");

    if (!write_temp(content, path, sizeof(path))) {
        CHECK(0, "创建临时配置失败");
        return;
    }

    err[0] = '\0';
    CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) == 0,
          "解析成功");

    CHECK(cfg.enable_heap == 1, "enable_heap");
    CHECK(cfg.enable_cma == 0, "enable_cma");
    CHECK(cfg.enable_stacks == 1, "enable_stacks");
    CHECK_EQ_U64(cfg.ring_buffer_bytes, 16777216, "ring_buffer_bytes");
    CHECK_EQ_U64(cfg.user_queue_capacity, 131072, "user_queue_capacity");
    CHECK_EQ_U64(cfg.buddy_interval_ms, 500, "buddy_interval_ms");
    CHECK_EQ_U64(cfg.analysis_window_ms, 10000, "analysis_window_ms");
    CHECK(cfg.enable_fingerprint == 1, "enable_fingerprint");
    CHECK(strcmp(cfg.session_dir, "/var/log/kmscope") == 0, "session_dir");
    CHECK(strcmp(cfg.format, "text") == 0, "format");
    CHECK(cfg.loaded_from_file == 1, "标记为文件加载");

    unlink(path);
}

static void test_unknown_field(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];
    /* 典型笔误：enable_stack 少了个 s */
    const char *content =
        "{\n"
        "  \"collector\": {\n"
        "    \"enable_stack\": true\n"
        "  }\n"
        "}\n";

    printf("配置：未知字段必须报错（默认严格模式）\n");

    if (!write_temp(content, path, sizeof(path))) {
        CHECK(0, "创建临时配置失败");
        return;
    }

    err[0] = '\0';
    CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
          "严格模式下未知字段导致失败");
    CHECK(strstr(err, "未知配置字段") != NULL, "错误说明是未知字段");
    CHECK(strstr(err, "collector.enable_stack") != NULL,
          "错误中指出了具体字段名");
    CHECK(strstr(err, "--config-lenient") != NULL,
          "错误中提示了宽松模式选项");

    /* 宽松模式：只警告，继续 */
    err[0] = '\0';
    CHECK(config_load_file(path, 1, &cfg, err, sizeof(err)) == 0,
          "宽松模式下可继续");
    CHECK(strstr(err, "已忽略") != NULL, "宽松模式给出警告");

    unlink(path);
}

static void test_type_errors(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];

    printf("配置：类型错误必须拒绝\n");

    /* 布尔字段写成字符串 */
    {
        const char *c = "{\"collector\":{\"enable_heap\":\"yes\"}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "布尔字段写成字符串被拒绝");
            CHECK(strstr(err, "类型错误") != NULL, "错误说明是类型问题");
            unlink(path);
        }
    }

    /* 数值字段写成字符串 */
    {
        const char *c =
            "{\"collector\":{\"ring_buffer_bytes\":\"8388608\"}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "数值字段写成字符串被拒绝");
            unlink(path);
        }
    }

    /* 字符串字段写成数值 */
    {
        const char *c = "{\"output\":{\"session_dir\":123}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "字符串字段写成数值被拒绝");
            unlink(path);
        }
    }

    /* 布尔字段写成 2（不是 0/1） */
    {
        const char *c = "{\"collector\":{\"enable_heap\":2}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "布尔字段取 2 被拒绝");
            unlink(path);
        }
    }
}

static void test_range_errors(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];

    printf("配置：范围错误必须拒绝\n");

    /* Ring Buffer 太小 */
    {
        const char *c = "{\"collector\":{\"ring_buffer_bytes\":1024}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "Ring Buffer 过小被拒绝");
            CHECK(strstr(err, "超出允许范围") != NULL, "错误说明是范围问题");
            unlink(path);
        }
    }

    /* Ring Buffer 不是 2 的幂 */
    {
        const char *c = "{\"collector\":{\"ring_buffer_bytes\":1000000}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "非 2 的幂被拒绝");
            CHECK(strstr(err, "2 的幂") != NULL, "错误说明要求 2 的幂");
            unlink(path);
        }
    }

    /* 小数 */
    {
        const char *c =
            "{\"collector\":{\"ring_buffer_bytes\":8388608.5}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "小数值被拒绝");
            unlink(path);
        }
    }

    /* 负数 */
    {
        const char *c = "{\"sampling\":{\"buddy_interval_ms\":-100}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "负数被拒绝");
            unlink(path);
        }
    }

    /* Buddy 间隔过小 */
    {
        const char *c = "{\"sampling\":{\"buddy_interval_ms\":10}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "采样间隔过小被拒绝");
            unlink(path);
        }
    }

    /* format 取值非法 */
    {
        const char *c = "{\"output\":{\"format\":\"xml\"}}";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "非法 format 被拒绝");
            CHECK(strstr(err, "只支持") != NULL, "错误说明了合法取值");
            unlink(path);
        }
    }
}

static void test_cross_validation(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];

    printf("配置：跨字段一致性校验\n");

    /*
     * 这是本项目特有的矛盾：指纹聚合依赖调用栈。
     * 若配置要求指纹但没开栈，指纹会全部归到「无栈」类别，等于白跑。
     * 必须提前拦住并说明原因。
     */
    {
        const char *c =
            "{\n"
            "  \"collector\": {\"enable_stacks\": false},\n"
            "  \"analysis\": {\"enable_fingerprint\": true}\n"
            "}\n";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "指纹需要栈但未开栈时被拒绝");
            CHECK(strstr(err, "enable_stacks") != NULL,
                  "错误中指出缺少 enable_stacks");
            CHECK(strstr(err, "无栈") != NULL,
                  "错误中说明了后果");
            unlink(path);
        }
    }

    /* 同时开启则通过 */
    {
        const char *c =
            "{\n"
            "  \"collector\": {\"enable_stacks\": true},\n"
            "  \"analysis\": {\"enable_fingerprint\": true}\n"
            "}\n";

        if (write_temp(c, path, sizeof(path))) {
            err[0] = '\0';
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) == 0,
                  "指纹+栈同时开启时通过");
            unlink(path);
        }
    }
}

static void test_syntax_errors(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];

    printf("配置：语法错误给出行号\n");

    /* 缺少逗号，在第 3 行 */
    {
        const char *c =
            "{\n"
            "  \"a\": 1\n"
            "  \"b\": 2\n"
            "}\n";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "语法错误被拒绝");
            CHECK(strstr(err, "行") != NULL, "错误中有行号");
            unlink(path);
        }
    }

    /* 顶层不是对象 */
    {
        const char *c = "[1,2,3]";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "顶层数组被拒绝");
            CHECK(strstr(err, "顶层") != NULL, "错误说明顶层必须是对象");
            unlink(path);
        }
    }

    /* 空文件 */
    {
        const char *c = "";

        if (write_temp(c, path, sizeof(path))) {
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "空文件被拒绝");
            unlink(path);
        }
    }

    /* 不存在的文件 */
    CHECK(config_load_file("/nonexistent_kmscope/cfg.json", 0, &cfg, err,
                           sizeof(err)) != 0,
          "不存在的文件返回失败");
    CHECK(err[0] != '\0', "给出错误描述");
}

static void test_partial_config(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];

    printf("配置：部分字段配置（其余保持默认）\n");

    {
        const char *c = "{\"sampling\":{\"buddy_interval_ms\":2000}}";

        if (write_temp(c, path, sizeof(path))) {
            config_defaults(&cfg);
            err[0] = '\0';
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) == 0,
                  "只配一个字段也能成功");

            CHECK_EQ_U64(cfg.buddy_interval_ms, 2000, "指定字段生效");
            /* 其余保持默认 */
            CHECK(cfg.enable_heap == 1, "未指定的 enable_heap 保持默认");
            CHECK_EQ_U64(cfg.ring_buffer_bytes, 8u << 20,
                         "未指定的 ring_buffer_bytes 保持默认");
            unlink(path);
        }
    }
}

static void test_rule_thresholds(void)
{
    struct km_config cfg;
    char path[256];
    char err[512];
    char json[4096];

    printf("配置：规则阈值（§15.3 阈值必须可配置）\n");

    /* 默认值必须与 rule_inputs_init() 一致，否则文档与行为会静默分歧 */
    config_defaults(&cfg);
    CHECK_EQ_U64(cfg.rule_heap_growth_min_windows, 3, "默认 Heap 增长窗口阈值");
    CHECK_EQ_U64(cfg.rule_buddy_min_declines, 2, "默认 Buddy 连续下降阈值");
    CHECK_EQ_U64(cfg.rule_min_observation_seconds, 10, "默认最短观测时长");
    CHECK_EQ_U64(cfg.rule_incomplete_loss_pct, 5, "默认丢失率门槛");
    CHECK_EQ_U64(cfg.rule_double_emit_gap_us, 100, "默认大对象事件去重窗口");

    /* 显式配置后必须生效 */
    {
        const char *c = "{\"analysis\":{\"thresholds\":{"
                        "\"heap_growth_min_windows\":5,"
                        "\"buddy_min_declines\":3,"
                        "\"min_observation_seconds\":30,"
                        "\"incomplete_loss_pct\":8,"
                        "\"double_emit_gap_us\":250}}}";

        if (write_temp(c, path, sizeof(path))) {
            config_defaults(&cfg);
            err[0] = '\0';
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) == 0,
                  "阈值配置可加载");
            CHECK_EQ_U64(cfg.rule_heap_growth_min_windows, 5, "增长窗口阈值生效");
            CHECK_EQ_U64(cfg.rule_buddy_min_declines, 3, "下降阈值生效");
            CHECK_EQ_U64(cfg.rule_min_observation_seconds, 30, "观测时长生效");
            CHECK_EQ_U64(cfg.rule_incomplete_loss_pct, 8, "丢失率门槛生效");
            CHECK_EQ_U64(cfg.rule_double_emit_gap_us, 250, "去重窗口生效");

            /* 渲染后必须能读回，否则会话里的 config.json 无法复核门槛 */
            CHECK(config_render_json(&cfg, json, sizeof(json)) == 0,
                  "含阈值的配置可渲染");
            CHECK(strstr(json, "\"heap_growth_min_windows\": 5") != NULL,
                  "渲染含增长窗口阈值");
            CHECK(strstr(json, "\"incomplete_loss_pct\": 8") != NULL,
                  "渲染含丢失率门槛");
            CHECK(strstr(json, "\"double_emit_gap_us\": 250") != NULL,
                  "渲染含大对象去重窗口");
            unlink(path);
        }
    }

    /* 越界值必须被拒绝，而不是静默夹紧 */
    {
        const char *bad[] = {
            "{\"analysis\":{\"thresholds\":{\"heap_growth_min_windows\":1}}}",
            "{\"analysis\":{\"thresholds\":{\"buddy_min_declines\":1}}}",
            "{\"analysis\":{\"thresholds\":{\"min_observation_seconds\":0}}}",
            "{\"analysis\":{\"thresholds\":{\"incomplete_loss_pct\":0}}}",
            "{\"analysis\":{\"thresholds\":{\"incomplete_loss_pct\":101}}}",
            "{\"analysis\":{\"thresholds\":{\"double_emit_gap_us\":1000001}}}",
        };
        size_t i;

        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            if (!write_temp(bad[i], path, sizeof(path)))
                continue;
            config_defaults(&cfg);
            err[0] = '\0';
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "越界阈值必须加载失败");
            CHECK(err[0] != '\0', "越界阈值应说明原因");
            unlink(path);
        }
    }

    /* 阈值子项出现在未知字段检测白名单里：拼错键名要报错 */
    {
        const char *c = "{\"analysis\":{\"thresholds\":{"
                        "\"heap_growth_min_window\":5}}}";

        if (write_temp(c, path, sizeof(path))) {
            config_defaults(&cfg);
            err[0] = '\0';
            CHECK(config_load_file(path, 0, &cfg, err, sizeof(err)) != 0,
                  "拼错的阈值键名必须报错（不得静默忽略）");
            unlink(path);
        }
    }
}

static void test_render_roundtrip(void)
{
    struct km_config cfg;
    char json[4096];

    printf("配置：渲染为 JSON\n");

    config_defaults(&cfg);
    cfg.ring_buffer_bytes = 16777216;
    cfg.enable_stacks = 1;
    cfg.enable_fingerprint = 1;

    CHECK(config_render_json(&cfg, json, sizeof(json)) == 0, "渲染成功");
    CHECK(strstr(json, "\"schema_version\"") != NULL, "含 schema_version");
    CHECK(strstr(json, "\"ring_buffer_bytes\": 16777216") != NULL,
          "数值正确输出");
    CHECK(strstr(json, "\"enable_stacks\": true") != NULL, "布尔正确输出");
    CHECK(strstr(json, "\"enable_cma\": false") != NULL,
          "false 正确输出");

    /* 缓冲区不足必须失败而不是截断 */
    {
        char small[32];

        CHECK(config_render_json(&cfg, small, sizeof(small)) != 0,
              "缓冲区不足返回失败（不截断）");
    }

    /* 空指针 */
    CHECK(config_render_json(NULL, json, sizeof(json)) != 0, "cfg=NULL 失败");
    CHECK(config_render_json(&cfg, NULL, 100) != 0, "out=NULL 失败");
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 11 单元测试（配置文件）\n");
    printf("=================================================\n\n");

    test_defaults();
    test_valid_config();
    test_unknown_field();
    test_type_errors();
    test_range_errors();
    test_cross_validation();
    test_syntax_errors();
    test_partial_config();
    test_rule_thresholds();
    test_render_roundtrip();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
