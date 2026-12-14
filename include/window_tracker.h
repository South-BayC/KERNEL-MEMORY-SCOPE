/*
 * window_tracker.h - 窗口序列与覆盖时长计算（§14.3）
 *
 * 设计依据：设计文档 V1.1 §14.3（窗口聚合）、§19.1（内存有界）
 *
 * 为什么单独抽成模块
 * ================
 * 这段逻辑原本是 cli_collect.c 里的 static 函数，与 13 个散落的字段耦合。
 * 结果是：窗口相关的缺陷（末窗口丢失、跨窗推进、覆盖时长算错）只能靠
 * 真实采集发现，单元测试完全无法触及——其中"覆盖时长用 prev_end 而不是
 * first_end"的错误甚至逃过了两轮人工审查。
 *
 * 抽离后：
 *   - 窗口数组与计数收敛到一个结构体，不可能再出现"两处各算一遍"
 *   - 覆盖时长与末窗口完整性有独立的可测函数
 *   - 指纹快照通过回调注入，模块本身不依赖指纹实现
 *
 * 内存上界（§19.1）
 * ================
 * 全部为定长数组，无 malloc。KM_WINDOW_CAPACITY 个窗口 × 7 个 uint64_t
 * 加 2 个 uint64_t = 约 3.6 KB，与窗口长度无关。
 */
#ifndef KMSCOPE_WINDOW_TRACKER_H
#define KMSCOPE_WINDOW_TRACKER_H

#include <stddef.h>
#include <stdint.h>

/*
 * 窗口序列容量。
 *
 * 规则判断"最近是否持续增长"，64 个窗口在 5 秒/窗下覆盖约 5.3 分钟。
 * 满后左移一个、丢弃最早窗口——判定始终跟随最新状态（§19.1 内存有界）。
 */
#define KM_WINDOW_CAPACITY 64

/* 单个窗口的聚合结果 */
struct window_slot {
    uint64_t end_ns;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t active_objects;
    uint64_t active_bytes;
    uint64_t lost_cumulative;
    uint64_t fp_active_bytes_total;
};

/*
 * 指纹快照回调。
 *
 * window_index : 单调递增的窗口序号（从 1 开始，不因容量丢弃而回退）
 *
 * 为什么用回调而不是直接依赖 fingerprint_set：
 *   本模块只负责时间轴，指纹聚合属于另一个模块。用回调可以让
 *   window_tracker 完全可测（测试里传 NULL 或一个计数桩）。
 */
typedef void (*window_fp_tick_fn)(void *user, uint64_t window_index);

struct window_tracker {
    struct window_slot slots[KM_WINDOW_CAPACITY];
    size_t count; /* 已记录窗口数，最大 KM_WINDOW_CAPACITY */

    uint64_t start_ns;    /* 当前窗口起点 */
    uint64_t duration_ns; /* 窗口长度 */

    uint64_t cur_alloc; /* 当前窗口内累计 alloc */
    uint64_t cur_free;  /* 当前窗口内累计 free */

    /* 因容量满而丢弃的最早窗口数 */
    uint64_t skipped;

    /* 因事件时间戳跳跃而从未被观测到的窗口数 */
    uint64_t gaps;

    /* 单调递增的窗口序号；容量丢弃不影响它 */
    uint64_t seq;

    window_fp_tick_fn fp_tick;
    void *fp_user;
};

/* 初始化。duration_ns 为 0 时使用 5 秒。 */
void window_tracker_init(struct window_tracker *w, uint64_t start_ns,
                         uint64_t duration_ns);

/*
 * 设置指纹快照回调（可为 NULL）。
 * 每次窗口序号推进时调用一次，用于指纹的 window_growth。
 */
void window_tracker_set_fp_tick(struct window_tracker *w,
                                window_fp_tick_fn fn, void *user);

/* 记录一个 alloc / free 事件到当前窗口（只累加计数）。 */
void window_tracker_note_alloc(struct window_tracker *w);
void window_tracker_note_free(struct window_tracker *w);

/*
 * 提交一个窗口。
 *
 * 条件：当前窗口内确有 alloc 或 free 事件。空窗口不提交，
 * 避免无事件会话造出全零窗口（那比"没有窗口"更误导）。
 *
 * 返回 1 表示已写入，0 表示空窗口被跳过。
 */
int window_tracker_close(struct window_tracker *w, uint64_t active_objects,
                         uint64_t active_bytes, uint64_t fp_bytes,
                         uint64_t end_ns);

/*
 * 按事件时间戳推进窗口，直到 ts 落在当前窗口内。
 *
 * 逐窗口推进，不是"推进 N 次只记 1 个"：
 *   事件突发或消费线程滞后时，时间戳会跳跃多个窗口。
 *   最后一个窗口（ts 真正所属的那个）正常提交；
 *   被跳过的中间窗口只推进时间轴并计入 gaps——
 *   它们没有可信的账本快照，伪造数据比留空更糟。
 *
 * 返回推进过程中被跳过的窗口数。
 */
uint64_t window_tracker_advance(struct window_tracker *w, uint64_t ts,
                                uint64_t active_objects,
                                uint64_t active_bytes, uint64_t fp_bytes);

/*
 * 覆盖时长的真实值（秒）。
 *
 *   covered = 一个完整窗口 + (末窗 end_ns − 首窗 end_ns)
 *
 * 不能用 count × 窗口长度：末窗口是补记的不完整窗口，
 * 按满窗口算会高估（实测 8 × 5 = 40 秒，而账本跨度是 39.1 秒）。
 *
 * 也不能用 (末窗 − 倒数第二窗)：那只是末窗口自身的跨度（约 4 秒）。
 */
/*
 * 覆盖时长（纯函数，供采集侧与报告侧共用）。
 *
 * 为什么单独暴露：
 *   这段公式曾在 cli_collect.c 与 report_json.c 各写一份，
 *   第二次改动只改了一处，导致同一份报告输出 9 秒与 39 秒。
 *   两处调用同一个函数就不会再漂移。
 *
 *   covered = 一个完整窗口 + (末窗 end_ns − 首窗 end_ns)
 * 首窗的 end_ns 已包含一个完整窗口，故不会重复计算。
 */
uint64_t window_covered_seconds_from(uint64_t first_end, uint64_t last_end,
                                     uint64_t duration_ns);

/*
 * 末窗口是否不完整（跨度小于一个完整窗口）。
 * 首尾相同时视为单窗口，不算不完整。
 */
int window_tail_partial_from(uint64_t first_end, uint64_t last_end,
                             uint64_t duration_ns);

uint64_t window_tracker_covered_seconds(const struct window_tracker *w);

/*
 * 末窗口是否不完整（跨度小于一个完整窗口）。
 * 用于在报告里标注"末窗口不完整，按实际事件时间计"。
 */
int window_tracker_tail_partial(const struct window_tracker *w);

#endif /* KMSCOPE_WINDOW_TRACKER_H */
