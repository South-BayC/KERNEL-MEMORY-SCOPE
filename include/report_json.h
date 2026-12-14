/*
 * report_json.h - 采集会话的 JSON 报告输出
 *
 * 设计依据：设计文档 V1.1 §17.1（数据模型原则）、§18.3（会话内容）、
 *           §18.4（报告结构）、§16.4（诊断输出结构）
 *
 * 为什么需要 JSON
 * ==============
 * 文本报告给人看，JSON 给程序看。没有 JSON 时：
 *   - 无法被脚本消费（只能 grep 文本，脆弱）
 *   - 无法做多次会话的自动对比
 *   - 无法接入可视化或告警系统
 *
 * 设计约束（§17.1）
 * ================
 *   - 所有时间戳标明单位与时钟来源
 *   - 字节数用无符号 64 位
 *   - 结构版本化（schema_version）
 *   - 质量信息与业务指标分开保存
 *   - 内核地址不作为跨会话稳定 ID（因此指纹只输出 stack_id 与符号文本）
 *
 * 输出纪律
 * ========
 * 必须能被标准 JSON 解析器直接读取。任何字段缺失时用 null 而非省略，
 * 避免消费者需要区分"字段不存在"与"值为空"。
 */
#ifndef KMSCOPE_REPORT_JSON_H
#define KMSCOPE_REPORT_JSON_H

#include <stddef.h>
#include <stdint.h>

#include "buddy_analyzer.h"
#include "collector.h"
#include "fingerprint.h"
#include "ledger.h"
#include "pagetypeinfo.h"
#include "perf.h"
#include "quality.h"
#include "rule_engine.h"
#include "strbuf.h"
#include "window_tracker.h"

/*
 * 单个窗口的聚合结果（§14.3）。
 *
 * 字段取舍说明：
 *   - alloc/free 计数：该窗口内发生的事件数（不是累计值）
 *   - active_*：窗口结束时刻的账本状态
 *   - lost_cumulative：窗口结束时的累计丢失数。存累计而非增量，
 *     是因为增量需要减上一次的值，而"上一次"在窗口被丢弃后就不存在了；
 *     累计值可随时相邻相减，也可单独看出总量。
 *   - end_ns：窗口结束时刻（CLOCK_MONOTONIC），与 buddy.frames 的
 *     timestamp_ns 同源，报告阶段据此把帧归属到窗口。
 */
struct window_series {
    uint64_t end_ns;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t active_objects;
    uint64_t active_bytes;
    uint64_t lost_cumulative;
    /*
     * 该窗口内指纹活动字节的净变化。
     *
     * 由采集侧在窗口边界算好（所有指纹合计），而不是报告阶段重算：
     * 事后没有逐窗口的指纹快照，重算只能得到末值。
     */
    uint64_t fp_active_bytes_total;
    /*
     * 质量状态编号（与 quality_state 枚举一致）。
     * 采集时每个窗口都会评估质量，报告只需转述，不重新判定（§16.3）。
     */
    int quality_state;
    /* 该窗口是否取到 Buddy 数据（用于判断趋势是否可算） */
    int buddy_available;
};

/* 单个指纹的渲染结果（含已解析的调用栈文本） */
struct report_fingerprint_entry {
    int32_t stack_id;
    uint64_t active_object_count;
    uint64_t active_bytes;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t max_object_size;

    /*
     * §11.4 要求的其余统计字段。
     *
     * 这些值在采集时就已经算好（fingerprint_stat 里一直有），
     * 之前只在文本热点里用了 active_bytes/active_object_count，
     * 其余全部丢弃——等于会话里没有这些数据，事后无法复核。
     */
    uint64_t total_allocated_bytes;
    uint64_t total_freed_bytes;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;

    /*
     * §11.4 window_growth：该指纹在观测窗口内的活动字节净增长。
     *
     * 口径（本实现的定义，必须在报告里说清）：
     *   window_growth = active_bytes − 首次出现时的活动字节
     * 由于指纹是"活动量"而不是时间序列，精确的逐窗口增长需要
     * 每窗口每指纹的快照（4096 × 64，内存代价过大）。
     * 因此这里用会话级净增量，并在 has_window_growth 中标记
     * 该值是否可用：只有 fingerprint_stat 里记录过首次出现时刻
     * 与当时活动量时才为 1。
     *
     * 若需要严格逐窗口曲线，应从 buddy/windows 侧扩展，
     * 而不是在这里制造一个看似精确、实则近似的数字。
     */
    int has_window_growth;
    int64_t window_growth;

    /*
     * §11.4 symbolization_rate：该指纹的调用栈中成功解析的帧占比（0–100）。
     * has_symbolization_rate = 0 表示没有可解析的帧（例如未加载符号表）。
     */
    int has_symbolization_rate;
    double symbolization_rate;

    /*
     * 已渲染的调用栈文本，如
     *   "__kmalloc+0x2ac <- kernfs_fop_open+0x34d <- ..."
     *
     * 为什么存文本而非栈帧数组：
     *   JSON 消费者通常只需要可读路径；栈帧数组体积大且需要符号表才能理解。
     *   若需要原始地址，应在会话文件中保存，而不是放在摘要报告里。
     */
    char stack_text[512];
    int excluded; /* 1 = 被 --exclude 规则排除 */
};

/* 采集会话的完整摘要数据 */
struct report_context {
    /* 目标系统 */
    char kernel_release[128];
    char arch[64];
    char hostname[128];
    uint64_t cpu_count;
    uint64_t page_size;

    /* 采集配置（记录实际生效的选项，而非用户意图） */
    int heap_enabled;
    int buddy_enabled;
    int stacks_enabled;
    int cache_free_enabled;
    int bulk_free_enabled;
    int page_fail_enabled;
    /*
     * 指纹聚合是否真正启用（= 栈采集开启且指纹表初始化成功）。
     * 与 stacks_enabled 分开记录：配了栈但指纹表分配失败时，
     * 报告必须表现为"有栈、无指纹"，而不是两者都写 true。
     */
    int fingerprint_enabled;
    /*
     * CMA 分析是否启用。当前恒为 0：CMA 专项分析属 P2，本版本只做探测。
     * 保留字段是为了让"没开"与"旧版本没这个字段"可区分。
     */
    int cma_enabled;
    /* 本次配置是否来自 --config 文件（report 据此决定是否采用 format） */
    int loaded_from_file;
    /* 会话记录的输出格式偏好（来自配置文件；未用时为代码默认值） */
    char output_format[16];
    /*
     * 传输通道：ringbuf（内核 ≥5.8）或 perf（perf_event_array）。
     * 由 gen.py 的能力宏在构建期决定，必须随报告保存：
     * 同一份 duplicate 数字在两种通道下的含义不同（perf 丢失率更高）。
     */
    const char *transport;
    /*
     * 跨层共现规则是否参与（analysis.enable_cross_layer_rules）。
     * 必须随报告保存：关闭时 CROSS 规则根本不会运行，
     * 报告里"没有共现结论"需要能区分"未触发"与"被关闭"。
     */
    int cross_layer_enabled;
    unsigned ring_buffer_bytes;
    size_t queue_capacity;
    unsigned buddy_interval_ms;
    /*
     * 分析窗口长度（毫秒）。规则阈值是按"窗口数"表达的，
     * 不知道窗口长度就无法复核"连续 3 个窗口"到底覆盖多久。
     */
    unsigned analysis_window_ms;
    size_t exclude_count;
    char exclude_patterns[16][64];

    /*
     * 实际生效的规则阈值（§15.3）。
     *
     * 报告必须带上它：同一份 events 在 3 窗口门槛与 5 窗口门槛下
     * 结论不同，不写明门槛的"未触发增长"是无法复核的。
     */
    unsigned rule_heap_growth_min_windows;
    unsigned rule_buddy_min_declines;
    unsigned rule_min_observation_seconds;
    unsigned rule_incomplete_loss_pct;
    /*
     * 大对象 alloc 事件重投递的去重窗口（微秒），0 表示关闭。
     * 与上面四个规则阈值一样，必须随报告保存，否则无法复核
     * 某次会话的 duplicate_alloc 是否已被去重修正过。
     */
    unsigned rule_double_emit_gap_us;

    /* 采集统计（分层，不合并） */
    struct collector_stats stats;

    /* 账本 */
    struct km_ledger_stats ledger;
    size_t ledger_memory_bytes;

    /* 窗口聚合 */
    size_t window_count;
    uint64_t window_seconds;
    /*
     * 因窗口序列满而丢弃的早期窗口数。
     *
     * 窗口序列保留"最近 64 个"，更早的会被移出并计入这里。
     * 没有这个计数时，windows.json 的 count=64 会被误读为
     * "整个会话只观测了 64 个窗口"。
     */
    uint64_t windows_skipped;

    /*
     * 因事件时间戳跳跃而从未被观测到的窗口数（§14.3）。
     *
     * 与 windows_skipped 的区别：
     *   windows_skipped = 记录过但被序列容量挤掉的窗口
     *   window_gaps     = 时间轴上真实存在的观测空洞
     * 报告必须分开说明，否则"没观测"会被读成"被丢弃"。
     */
    uint64_t window_gaps;

    /*
     * 逐窗口数据（§14.3）。
     *
     * 为什么在报告里保留逐窗口数组而不是只给合计：
     *   "活动对象是否持续增长"只能靠时间序列回答。只给末值，
     *   读者无法区分"一直很大"与"刚刚涨上来"——而这正是
     *   规则引擎 RULE-HEAP-001 的判据。
     *
     * 为 NULL 时输出空数组（兼容没有该字段的旧会话）。
     */
    size_t window_series_count;
    const struct window_series *windows;

    /* 自洽性自检结果 */
    int invariant_ok;
    uint64_t invariant_actual_bytes;
    uint64_t invariant_expected_bytes;

    /* Buddy */
    struct buddy_risk_report buddy_risk;
    size_t buddy_sample_count;
    int buddy_parse_failures;
    /*
     * Buddy 原始快照序列（§18.3 要求会话保存"Buddy 快照序列"）。
     *
     * 只保存风险汇总不足以离线复核：趋势算法一旦修改，
     * 旧会话就无法用同一份数据重算。这里把每帧的
     * Node/Zone/Order 块数原样落盘。
     *
     * 为 NULL 时输出空数组（兼容没有该字段的旧会话）。
     */
    const struct buddy_series *buddy_series;

    /*
     * 迁移类型 Order>=N 的首末汇总（§12.1 可选数据源）。
     *
     * 为什么只保留首末两份：完整快照约 38 KB，逐帧保存会让
     * 512 帧的序列膨胀到约 19 MB；趋势只需要首末对比。
     * 两份汇总约 15 KB，静态有界（§19.1）。
     *
     * first/last 为 NULL 时表示本次未采集（非 root、未启用 Buddy 或解析失败），
     * 由 migrate_error 说明原因。
     */
    const struct pti_ge4_summary *migrate_first;
    const struct pti_ge4_summary *migrate_last;
    uint64_t migrate_sample_count;
    uint64_t migrate_parse_failures;
    const char *migrate_error;

    /* 栈与指纹 */
    uint64_t stack_alloc_count;
    uint64_t stack_missing_count;
    /*
     * fingerprint_total : 本次会话实际记录的全部指纹数
     * fingerprint_count : 本次输出（按活动字节降序的前 N 个）
     *
     * 两者必须分开：只输出前 10 个而不声明总数，会让消费者
     * 误以为"系统只有 10 条分配路径"。
     */
    size_t fingerprint_total;
    size_t fingerprint_count;
    struct report_fingerprint_entry *fingerprints;
    size_t fingerprint_memory_bytes;

    /*
     * 全部指纹的活动量合计（含未被输出的那部分）。
     *
     * 为什么必须有：只给 fingerprint_total（条数）而不给合计，
     * 消费者无法知道"未列出的部分占多少内存"，
     * 也就无法判断这份摘要是覆盖了 99% 还是只覆盖了 10%。
     */
    uint64_t fingerprint_active_objects_total;
    uint64_t fingerprint_active_bytes_total;

    /*
     * 因不同路径数达到上限（KM_FP_MAX）而未能记入指纹统计的
     * 分配事件数。0 表示没有丢失。
     *
     * 必须单独暴露：这些事件不会出现在任何指纹里，
     * 若只给条数和字节合计，消费者无法察觉统计已被截断。
     */
    uint64_t fingerprint_overflow;

    /* 质量与规则 */
    struct quality_report quality;
    struct rule_set rules;

    /*
     * 页面分配失败事件（§4.3 P2）。
     *
     * 独立成节而不是塞进 stats：它是"分配失败证据"，
     * 与传输层丢包计数语义完全不同，混在一起会被误读。
     * measured=0 时报告必须渲染"未采集"，不能渲染成"0 次失败"。
     */
    struct page_fail_stats page_fail;

    /* 性能 */
    struct perf_cpu cpu;
    struct perf_mem mem;
    struct perf_latency latency;
    double wall_seconds;
    int cpu_valid;
    int mem_valid;
};

/* 渲染为 JSON。返回 0 成功 */
int report_render_json(const struct report_context *ctx, struct strbuf *out);

/*
 * 按节渲染为独立 JSON 文档（供会话文件分文件保存，§18.3）。
 *
 * 为什么复用同一套渲染函数而不是各写一份：
 *   会话文件里的 stats.json 与报告里的 stats 段必须是同一份数据、同一套键名。
 *   若各写一份，两处逐渐漂移，使用者会发现"报告和会话文件对不上"。
 *
 * 每节输出都是一个完整的 JSON 对象（含 schema_version），可直接落盘。
 */
enum report_section {
    REPORT_SECTION_CONFIG = 0,
    REPORT_SECTION_STATS,
    REPORT_SECTION_LEDGER,
    REPORT_SECTION_WINDOWS,
    REPORT_SECTION_BUDDY,
    REPORT_SECTION_STACKS,
    REPORT_SECTION_QUALITY,
    REPORT_SECTION_RULES,
    REPORT_SECTION_PERF,
    REPORT_SECTION_PAGE_FAIL
};

const char *report_section_filename(enum report_section sec);

int report_render_section(const struct report_context *ctx,
                          enum report_section sec, struct strbuf *out);

/* 写入文件。返回 0 成功。
 *
 * 失败码（便于调用方给出可操作的提示）：
 *   -1 参数为空
 *   -2 渲染失败（内存不足）
 *   -3 打不开文件（权限不足 / 父目录不存在）
 *   -4 写入失败
 *   -5 刷新或关闭失败（如磁盘满）
 *
 * 不自动创建父目录：路径写错时静默建出一堆目录，比直接报错更难排查。
 */
int report_write_json_file(const struct report_context *ctx, const char *path);

#endif /* KMSCOPE_REPORT_JSON_H */
