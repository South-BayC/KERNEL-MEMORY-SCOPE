/*
 * config.h - 配置文件加载（§18.2）
 *
 * 设计依据：设计文档 V1.1 §18.2（配置文件示例）、§15.3（阈值可配置）、
 *           §17.3（错误处理）
 *
 * 为什么需要配置文件
 * ================
 * 命令行参数只适合"临时调一次"。而实际使用中：
 *   - 同一个目标设备要重复采集，参数固定
 *   - 阈值需要按设备实测校准后固定下来（§15.3）
 *   - 采集配置应该能随会话一起存档，事后能知道"当时怎么配的"
 *
 * 配置文件解决了这三件事。
 *
 * 未知字段策略（§18.2 明确要求）
 * ============================
 * 设计书原文：
 *   "配置解析必须校验类型、范围和未知字段策略。
 *    对不支持的功能，启动时明确告知是忽略、禁用还是启动失败。"
 *
 * 本实现选择：【未知字段视为错误，启动失败】。
 *
 * 理由：配置文件是"给机器读的契约"。若拼错一个键名（enable_stack 少了 s）
 * 却静默忽略，使用者会以为栈采集已启用，而实际没有。
 * 这种静默失败比直接报错危险得多——尤其在本项目里，
 * 配置错会导致数据质量问题在很久后才被发现。
 *
 * 但提供 --config-lenient 让使用者显式选择宽松模式（用于配置文件
 * 被手工加了注释字段的场景），此时未知字段只警告不失败。
 *
 * 类型与范围校验
 * ============
 * 每个字段都校验类型与范围。例如 ring_buffer_bytes 必须是
 * [4096, 1GB] 的 2 的幂——不是 2 的幂时 BPF map 创建会失败，
 * 提前拦住比让 libbpf 报错更清楚。
 */
#ifndef KMSCOPE_CONFIG_H
#define KMSCOPE_CONFIG_H

#include <stddef.h>
#include <stdint.h>

/* 配置结构。字段与 §18.2 的示例一一对应。 */
struct km_config {
    /* collector */
    int enable_heap;
    int enable_buddy;
    int enable_cma;
    unsigned ring_buffer_bytes;
    size_t user_queue_capacity;
    int enable_cache_free;
    /*
     * 是否补采 kmem_cache_free_bulk 的释放事件。
     *
     * 默认关闭：与 cache_free 一样属于额外的采集路径，
     * 需经对比实验确认收益后才考虑默认开启。
     */
    int enable_bulk_free;
    int enable_stacks;

    /*
     * 是否采集页面分配失败事件（§4.3 P2）。
     *
     * 默认关闭：kprobe/kretprobe 挂在分配器热路径上，
     * 每次分配都要做入口暂存与返回查询，开销落在全部成功/失败路径。
     * 只有需要"分配失败证据"时才显式打开（--page-fail 或本字段）。
     */
    int enable_page_fail;

    /* sampling */
    unsigned buddy_interval_ms;
    unsigned analysis_window_ms;

    /* analysis */
    int enable_fingerprint;
    int enable_cross_layer_rules;
    /* 注意：enable_fingerprint 默认 0，因为它依赖 enable_stacks（默认 0） */

    /*
     * 规则阈值（§15.3「规则阈值必须可配置」）。
     *
     * 默认值只用于初始运行，不构成普适科学阈值：
     * 目标设备与工作负载不同，正确门槛只能实测校准后写进配置。
     * 因此这些阈值全部来自配置文件，采集时原样写入会话 config.json，
     * 事后可复核"当时的判定门槛是多少"。
     */
    unsigned rule_heap_growth_min_windows; /* 连续增长几个窗口才触发 Heap 规则 */
    unsigned rule_buddy_min_declines;      /* 高阶块连续下降几次才触发 Buddy 规则 */
    unsigned rule_min_observation_seconds; /* 最短观测时长（秒） */
    /*
     * 事件丢失率门槛（百分数整数，例如 5 表示 5%）。
     * 超过它时质量由 DEGRADED 升级为 INCOMPLETE。
     */
    unsigned rule_incomplete_loss_pct;

    /*
     * 大对象 alloc 事件重投递的去重窗口（微秒），0 表示关闭。
     *
     * 内核对大对象（> 2 * 页大小）的 kmalloc 会触发两次 tracepoint，
     * 两条事件同址同大小、间隔在微秒级。窗口过小会漏去重，
     * 过大会把真实的快速地址复用误判为重投递；默认 100us。
     */
    unsigned rule_double_emit_gap_us;

    /* output */
    char session_dir[256];
    char format[16];

    /* 是否存在任何来自文件的字段（用于"配置文件是否生效"的提示） */
    int loaded_from_file;
};

/*
 * 解析配置文件。
 *
 *   path        : 文件路径
 *   lenient     : 非 0 时未知字段只警告不失败
 *   errbuf      : 失败原因（含行号）
 *   errlen      : errbuf 容量
 *
 * 返回 0 成功；负值失败。
 *
 * 失败时 cfg 保持为默认值（不会留下半解析状态）。
 */
int config_load_file(const char *path, int lenient, struct km_config *cfg,
                     char *errbuf, size_t errlen);

/* 用默认值初始化（与命令行参数的默认值一致） */
void config_defaults(struct km_config *cfg);

/*
 * 把配置渲染成 JSON（写入会话的 config.json）。
 * 返回 0 成功。
 */
int config_render_json(const struct km_config *cfg, char *out, size_t outlen);

#endif /* KMSCOPE_CONFIG_H */
