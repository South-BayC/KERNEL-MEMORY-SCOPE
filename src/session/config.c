/*
 * config.c - 配置文件加载实现
 *
 * 设计依据与策略见 include/config.h
 *
 * 实现要点
 * ========
 * 1. 白名单校验：只接受已知路径，未知路径按 lenient 决定失败或警告。
 * 2. 类型校验：JSON 是弱类型（只有 double），但配置需要 boolean/整数。
 *    用 json_bool_lenient 接受 true/false 与 0/1，其他类型报错。
 * 3. 范围校验：每个数值都有明确上下界，越界报错而非静默截断。
 * 4. 先解析到临时结构，全部成功后才写回 cfg —— 避免半解析状态。
 */
#include "config.h"

#include <stdio.h>
#include <string.h>

#include "common.h"
#include "json.h"

/* 环形缓冲的合法范围。必须是 2 的幂（BPF map 要求）。 */
#define KM_RINGBUF_MIN (4u * 1024u)
#define KM_RINGBUF_MAX (1024u * 1024u * 1024u)

/* 队列容量范围 */
#define KM_QUEUE_MIN 1024u
#define KM_QUEUE_MAX (16u * 1024u * 1024u)

/* Buddy 采样间隔范围（毫秒） */
#define KM_BUDDY_INT_MIN 100u
#define KM_BUDDY_INT_MAX 600000u

/* 分析窗口范围（毫秒） */
#define KM_WINDOW_MIN 1000u
#define KM_WINDOW_MAX 3600000u

void config_defaults(struct km_config *cfg)
{
    if (!cfg)
        return;

    memset(cfg, 0, sizeof(*cfg));

    /* 与 cmd_start 里的默认值保持一致 */
    cfg->enable_heap = 1;
    cfg->enable_buddy = 1;
    cfg->enable_cma = 0;
    cfg->ring_buffer_bytes = 8u << 20; /* 8 MiB */
    cfg->user_queue_capacity = 65536;
    cfg->enable_cache_free = 0;
    cfg->enable_bulk_free = 0;
    cfg->enable_stacks = 0;

    /*
     * 页面分配失败采集默认关闭。
     * 与 cmd_start 的默认值（不挂 kprobe）保持一致：
     * 探针开销落在全部分配路径上，不能默认开启。
     */
    cfg->enable_page_fail = 0;

    cfg->buddy_interval_ms = 1000;
    cfg->analysis_window_ms = 5000;

    /*
     * 默认关闭指纹聚合。
     *
     * 为什么不是默认开启：指纹依赖 --stacks（调用栈采集），
     * 而栈采集有明显开销。默认开启会导致"配置看起来启用了指纹
     * 但实际没采栈"的矛盾状态。
     *
     * 与 cmd_start 的默认值（不采栈）保持一致。
     */
    cfg->enable_fingerprint = 0;
    cfg->enable_cross_layer_rules = 1;

    /*
     * 规则阈值默认值与 rule_inputs_init() 保持一致。
     *
     * 两处必须同步：rule_inputs_init() 是规则引擎自己的兜底默认值，
     * 这里是配置文件缺省时的取值。若不一致，会出现
     * "配置里没写阈值，但报告里的行为与文档默认值不同"的静默分歧。
     */
    cfg->rule_heap_growth_min_windows = 3;
    cfg->rule_buddy_min_declines = 2;
    cfg->rule_min_observation_seconds = 10;
    cfg->rule_incomplete_loss_pct = 5;
    cfg->rule_double_emit_gap_us = 100;

    km_strlcpy(cfg->session_dir, "./sessions", sizeof(cfg->session_dir));
    km_strlcpy(cfg->format, "json", sizeof(cfg->format));

    cfg->loaded_from_file = 0;
}

static int is_power_of_two(unsigned v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

/* 已知路径白名单。用于未知字段检测。 */
static const char *const k_known_paths[] = {
    "collector.enable_heap",
    "collector.enable_buddy",
    "collector.enable_cma",
    "collector.ring_buffer_bytes",
    "collector.user_queue_capacity",
    "collector.enable_cache_free",
    "collector.enable_bulk_free",
    "collector.enable_stacks",
    "collector.enable_page_fail",
    "sampling.buddy_interval_ms",
    "sampling.analysis_window_ms",
    "analysis.enable_fingerprint",
    "analysis.enable_cross_layer_rules",
    "analysis.thresholds.heap_growth_min_windows",
    "analysis.thresholds.buddy_min_declines",
    "analysis.thresholds.min_observation_seconds",
    "analysis.thresholds.incomplete_loss_pct",
    "analysis.thresholds.double_emit_gap_us",
    "output.session_dir",
    "output.format",
};

/*
 * 收集文件里出现的全部叶子路径。
 *
 * 为什么要遍历而不是逐个 get：
 *   未知字段检测需要知道"文件里有哪些字段"，而不是"我期望哪些字段"。
 *   只查期望字段的话，多出来的字段永远发现不了。
 */
static void collect_paths(const struct json_node *node, const char *prefix,
                          char paths[][128], size_t max, size_t *count)
{
    const struct json_member *m;

    if (!node || !count || *count >= max)
        return;

    if (node->type == JSON_OBJECT) {
        for (m = json_object_first(node); m; m = m->next) {
            char sub[128];
            size_t plen = strlen(prefix);

            if (plen > 0)
                snprintf(sub, sizeof(sub), "%s.%s", prefix, m->key);
            else
                snprintf(sub, sizeof(sub), "%s", m->key);

            if (json_type_of(m->value) == JSON_OBJECT)
                collect_paths(m->value, sub, paths, max, count);
            else if (*count < max) {
                km_strlcpy(paths[*count], sub, sizeof(paths[*count]));
                (*count)++;
            }
        }
    }
}

static int path_known(const char *path)
{
    size_t i;

    for (i = 0; i < sizeof(k_known_paths) / sizeof(k_known_paths[0]); i++) {
        if (strcmp(path, k_known_paths[i]) == 0)
            return 1;
    }
    return 0;
}

/* 取布尔字段，带类型校验 */
static int get_bool(const struct json_node *root, const char *path, int *out,
                    char *errbuf, size_t errlen)
{
    const struct json_node *n = json_get(root, path);

    if (!n)
        return 0; /* 未出现，保持默认值 */

    if (json_type_of(n) != JSON_BOOL && json_type_of(n) != JSON_NUMBER) {
        snprintf(errbuf, errlen,
                 "字段 %s 类型错误：期望 true/false（或 0/1），实际是 %s",
                 path,
                 json_type_of(n) == JSON_STRING   ? "字符串"
                 : json_type_of(n) == JSON_ARRAY  ? "数组"
                 : json_type_of(n) == JSON_OBJECT ? "对象"
                                                  : "null");
        return -1;
    }

    {
        int v = json_bool_lenient(n, -1);

        if (v < 0) {
            snprintf(errbuf, errlen,
                     "字段 %s 取值非法：只接受 true/false/0/1", path);
            return -1;
        }
        *out = v;
    }
    return 0;
}

/* 取无符号整数字段，带范围校验 */
static int get_uint(const struct json_node *root, const char *path,
                    uint64_t *out, uint64_t lo, uint64_t hi, char *errbuf,
                    size_t errlen)
{
    const struct json_node *n = json_get(root, path);

    if (!n)
        return 0;

    if (json_type_of(n) != JSON_NUMBER) {
        snprintf(errbuf, errlen, "字段 %s 类型错误：期望整数", path);
        return -1;
    }

    {
        double d = json_number(n, -1.0);

        /*
         * 必须拒绝小数：ring_buffer_bytes = 8388608.5 这种输入
         * 若静默取整，使用者会以为配置生效了而实际不是。
         */
        if (d < 0 || d != (double)(uint64_t)d) {
            snprintf(errbuf, errlen,
                     "字段 %s 必须是非负整数（不接受小数或负数）", path);
            return -1;
        }

        if ((uint64_t)d < lo || (uint64_t)d > hi) {
            snprintf(errbuf, errlen,
                     "字段 %s 超出允许范围 [%llu, %llu]，实际 %llu", path,
                     (unsigned long long)lo, (unsigned long long)hi,
                     (unsigned long long)(uint64_t)d);
            return -1;
        }

        *out = (uint64_t)d;
    }
    return 0;
}

/* 取字符串字段 */
static int get_str(const struct json_node *root, const char *path, char *out,
                   size_t outlen, char *errbuf, size_t errlen)
{
    const struct json_node *n = json_get(root, path);

    if (!n)
        return 0;

    if (json_type_of(n) != JSON_STRING) {
        snprintf(errbuf, errlen, "字段 %s 类型错误：期望字符串", path);
        return -1;
    }

    {
        const char *s = json_string(n, "");

        if (strlen(s) >= outlen) {
            snprintf(errbuf, errlen, "字段 %s 过长（上限 %zu 字节）", path,
                     outlen - 1);
            return -1;
        }

        km_strlcpy(out, s, outlen);
    }
    return 0;
}

int config_load_file(const char *path, int lenient, struct km_config *cfg,
                     char *errbuf, size_t errlen)
{
    struct json_doc doc;
    const struct json_node *root;
    struct km_config tmp;
    int rc;

    if (!path || !cfg)
        return -1;

    if (errbuf && errlen)
        errbuf[0] = '\0';

    config_defaults(&tmp);

    rc = json_parse_file(&doc, path);
    if (rc != 0) {
        if (errbuf) {
            const char *e = json_error(&doc);

            if (json_error_line(&doc) > 0)
                snprintf(errbuf, errlen, "%s 第 %zu 行: %s", path,
                         json_error_line(&doc), e ? e : "解析失败");
            else
                snprintf(errbuf, errlen, "%s: %s", path,
                         e ? e : "解析失败");
        }
        json_destroy(&doc);
        return -1;
    }

    root = json_root(&doc);
    if (!root || root->type != JSON_OBJECT) {
        if (errbuf)
            snprintf(errbuf, errlen, "%s: 顶层必须是一个 JSON 对象", path);
        json_destroy(&doc);
        return -1;
    }

    /* 未知字段检测：先收集实际出现的路径，再与白名单比对 */
    {
        char paths[64][128];
        size_t count = 0;
        size_t i;
        int unknown = 0;

        collect_paths(root, "", paths, 64, &count);

        for (i = 0; i < count; i++) {
            if (!path_known(paths[i])) {
                if (!unknown) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "%s: 存在未知配置字段（可能是拼写错误）：",
                                 path);
                    unknown = 1;
                }
                if (errbuf) {
                    size_t used = strlen(errbuf);
                    size_t room = errlen > used ? errlen - used : 0;

                    if (room > 2)
                        snprintf(errbuf + used, room, " %s", paths[i]);
                }
            }
        }

        if (unknown) {
            if (!lenient) {
                size_t used = strlen(errbuf);
                size_t room = errlen > used ? errlen - used : 0;

                if (room > 40)
                    snprintf(errbuf + used, room,
                             "\n  提示：用 --config-lenient 可忽略未知字段");
                json_destroy(&doc);
                return -1;
            }
            /* 宽松模式：只警告，继续 */
            if (errbuf) {
                size_t used = strlen(errbuf);
                size_t room = errlen > used ? errlen - used : 0;

                if (room > 20)
                    snprintf(errbuf + used, room, "（已忽略）");
            }
        }
    }

    /* 逐字段解析。任一项失败即整体失败，不写回 cfg。 */
#define GET_BOOL(field, path)                                          \
    do {                                                               \
        if (get_bool(root, path, &tmp.field, errbuf, errlen) != 0) {    \
            json_destroy(&doc);                                        \
            return -1;                                                 \
        }                                                              \
    } while (0)

    GET_BOOL(enable_heap, "collector.enable_heap");
    GET_BOOL(enable_buddy, "collector.enable_buddy");
    GET_BOOL(enable_cma, "collector.enable_cma");
    GET_BOOL(enable_cache_free, "collector.enable_cache_free");
    GET_BOOL(enable_bulk_free, "collector.enable_bulk_free");
    GET_BOOL(enable_stacks, "collector.enable_stacks");
    GET_BOOL(enable_page_fail, "collector.enable_page_fail");
    GET_BOOL(enable_fingerprint, "analysis.enable_fingerprint");
    GET_BOOL(enable_cross_layer_rules, "analysis.enable_cross_layer_rules");

#undef GET_BOOL

    {
        uint64_t v;

        if (get_uint(root, "collector.ring_buffer_bytes", &v, KM_RINGBUF_MIN,
                     KM_RINGBUF_MAX, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "collector.ring_buffer_bytes")) {
            if (!is_power_of_two((unsigned)v)) {
                if (errbuf)
                    snprintf(errbuf, errlen,
                             "collector.ring_buffer_bytes 必须是 2 的幂"
                             "（BPF map 要求），实际 %llu",
                             (unsigned long long)v);
                json_destroy(&doc);
                return -1;
            }
            tmp.ring_buffer_bytes = (unsigned)v;
        }

        if (get_uint(root, "collector.user_queue_capacity", &v, KM_QUEUE_MIN,
                     KM_QUEUE_MAX, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "collector.user_queue_capacity"))
            tmp.user_queue_capacity = (size_t)v;

        if (get_uint(root, "sampling.buddy_interval_ms", &v, KM_BUDDY_INT_MIN,
                     KM_BUDDY_INT_MAX, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "sampling.buddy_interval_ms"))
            tmp.buddy_interval_ms = (unsigned)v;

        if (get_uint(root, "sampling.analysis_window_ms", &v, KM_WINDOW_MIN,
                     KM_WINDOW_MAX, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "sampling.analysis_window_ms"))
            tmp.analysis_window_ms = (unsigned)v;

        /*
         * 规则阈值（§15.3）。范围上下限给出理由：
         *   heap_growth_min_windows : 至少 2（1 个窗口无"连续"可言），
         *                             上限 64 与窗口容量一致，超过永远不触发。
         *   buddy_min_declines      : 至少 2（单次下降是噪声，不是趋势）。
         *   min_observation_seconds : 至少 1 秒，上限 1 天，避免手滑写成极大值。
         *   incomplete_loss_pct     : 1~100，0 会使任何丢失都判 INCOMPLETE，
         *                             语义上应由"是否允许丢失"另行表达。
         *   double_emit_gap_us      : 0 表示关闭大对象事件去重，
         *                             上限 1 秒，再大只会误吞真实复用。
         */
        if (get_uint(root, "analysis.thresholds.heap_growth_min_windows", &v,
                     2, 64, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "analysis.thresholds.heap_growth_min_windows"))
            tmp.rule_heap_growth_min_windows = (unsigned)v;

        if (get_uint(root, "analysis.thresholds.buddy_min_declines", &v, 2, 64,
                     errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "analysis.thresholds.buddy_min_declines"))
            tmp.rule_buddy_min_declines = (unsigned)v;

        if (get_uint(root, "analysis.thresholds.min_observation_seconds", &v,
                     1, 86400, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "analysis.thresholds.min_observation_seconds"))
            tmp.rule_min_observation_seconds = (unsigned)v;

        if (get_uint(root, "analysis.thresholds.incomplete_loss_pct", &v, 1,
                     100, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "analysis.thresholds.incomplete_loss_pct"))
            tmp.rule_incomplete_loss_pct = (unsigned)v;

        /*
         * double_emit_gap_us：大对象 alloc 事件重投递的去重窗口。
         * 下限为 0（显式关闭去重），上限 1 秒——
         * 再大的窗口只会把真实地址复用误判为重投递。
         */
        if (get_uint(root, "analysis.thresholds.double_emit_gap_us", &v, 0,
                     1000000, errbuf, errlen) != 0) {
            json_destroy(&doc);
            return -1;
        }
        if (json_get(root, "analysis.thresholds.double_emit_gap_us"))
            tmp.rule_double_emit_gap_us = (unsigned)v;
    }

    if (get_str(root, "output.session_dir", tmp.session_dir,
                sizeof(tmp.session_dir), errbuf, errlen) != 0) {
        json_destroy(&doc);
        return -1;
    }

    if (get_str(root, "output.format", tmp.format, sizeof(tmp.format), errbuf,
                errlen) != 0) {
        json_destroy(&doc);
        return -1;
    }

    /* format 取值校验 */
    if (strcmp(tmp.format, "json") != 0 && strcmp(tmp.format, "text") != 0) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "output.format 只支持 \"json\" 或 \"text\"，实际 \"%s\"",
                     tmp.format);
        json_destroy(&doc);
        return -1;
    }

    /*
     * 交叉校验：enable_fingerprint 需要栈采集支持。
     * 若配置要求指纹但没有栈，指纹会全部归到「无栈」类别，
     * 等于白跑——提前告知而不是让它静默产出无用数据。
     */
    if (tmp.enable_fingerprint && !tmp.enable_stacks) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "analysis.enable_fingerprint=true 但 "
                     "collector.enable_stacks=false：\n"
                     "  指纹聚合依赖调用栈，无栈时所有对象会归入「无栈」类别。\n"
                     "  请同时设置 collector.enable_stacks=true，"
                     "或关闭 enable_fingerprint。");
        json_destroy(&doc);
        return -1;
    }

    tmp.loaded_from_file = 1;
    *cfg = tmp;

    json_destroy(&doc);
    return 0;
}

int config_render_json(const struct km_config *cfg, char *out, size_t outlen)
{
    int n;

    if (!cfg || !out || outlen == 0)
        return -1;

    n = snprintf(
        out, outlen,
        "{\n"
        "  \"schema_version\": %d,\n"
        "  \"loaded_from_file\": %s,\n"
        "  \"collector\": {\n"
        "    \"enable_heap\": %s,\n"
        "    \"enable_buddy\": %s,\n"
        "    \"enable_cma\": %s,\n"
        "    \"ring_buffer_bytes\": %u,\n"
        "    \"user_queue_capacity\": %zu,\n"
        "    \"enable_cache_free\": %s,\n"
        "    \"enable_bulk_free\": %s,\n"
        "    \"enable_stacks\": %s,\n"
        "    \"enable_page_fail\": %s\n"
        "  },\n"
        "  \"sampling\": {\n"
        "    \"buddy_interval_ms\": %u,\n"
        "    \"analysis_window_ms\": %u\n"
        "  },\n"
        "  \"analysis\": {\n"
        "    \"enable_fingerprint\": %s,\n"
        "    \"enable_cross_layer_rules\": %s,\n"
        "    \"thresholds\": {\n"
        "      \"heap_growth_min_windows\": %u,\n"
        "      \"buddy_min_declines\": %u,\n"
        "      \"min_observation_seconds\": %u,\n"
        "      \"incomplete_loss_pct\": %u,\n"
        "      \"double_emit_gap_us\": %u\n"
        "    }\n"
        "  },\n"
        "  \"output\": {\n"
        "    \"session_dir\": \"%s\",\n"
        "    \"format\": \"%s\"\n"
        "  }\n"
        "}\n",
        KMSCOPE_SCHEMA_VERSION, cfg->loaded_from_file ? "true" : "false",
        cfg->enable_heap ? "true" : "false",
        cfg->enable_buddy ? "true" : "false",
        cfg->enable_cma ? "true" : "false", cfg->ring_buffer_bytes,
        cfg->user_queue_capacity,
        cfg->enable_cache_free ? "true" : "false",
        cfg->enable_bulk_free ? "true" : "false",
        cfg->enable_stacks ? "true" : "false",
        cfg->enable_page_fail ? "true" : "false", cfg->buddy_interval_ms,
        cfg->analysis_window_ms,
        cfg->enable_fingerprint ? "true" : "false",
        cfg->enable_cross_layer_rules ? "true" : "false",
        cfg->rule_heap_growth_min_windows, cfg->rule_buddy_min_declines,
        cfg->rule_min_observation_seconds, cfg->rule_incomplete_loss_pct,
        cfg->rule_double_emit_gap_us,
        cfg->session_dir, cfg->format);

    if (n < 0 || (size_t)n >= outlen)
        return -1;

    return 0;
}
