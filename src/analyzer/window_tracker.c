/*
 * window_tracker.c - 窗口序列与覆盖时长计算
 *
 * 设计依据与取舍见 include/window_tracker.h 的文件头。
 */
#include "window_tracker.h"

#include <string.h>

#define NS_PER_SEC 1000000000ULL
#define DEFAULT_WINDOW_NS (5ULL * NS_PER_SEC)

void window_tracker_init(struct window_tracker *w, uint64_t start_ns,
                         uint64_t duration_ns)
{
    if (!w)
        return;

    memset(w, 0, sizeof(*w));
    w->start_ns = start_ns;
    w->duration_ns = duration_ns ? duration_ns : DEFAULT_WINDOW_NS;
}

void window_tracker_set_fp_tick(struct window_tracker *w,
                                window_fp_tick_fn fn, void *user)
{
    if (!w)
        return;
    w->fp_tick = fn;
    w->fp_user = user;
}

void window_tracker_note_alloc(struct window_tracker *w)
{
    if (w)
        w->cur_alloc++;
}

void window_tracker_note_free(struct window_tracker *w)
{
    if (w)
        w->cur_free++;
}

/* 推进窗口序号并触发指纹快照。容量丢弃不影响序号。 */
static void bump_seq(struct window_tracker *w)
{
    w->seq++;
    if (w->fp_tick)
        w->fp_tick(w->fp_user, w->seq);
}

int window_tracker_close(struct window_tracker *w, uint64_t active_objects,
                         uint64_t active_bytes, uint64_t fp_bytes,
                         uint64_t end_ns)
{
    size_t last;
    int had_events;

    if (!w)
        return 0;

    /*
     * 空窗口不写入序列，但仍推进窗口序号。
     *
     * 为什么"不写序列"：会得到"活动对象 0、分配 0 次"的假窗口，
     * 读者会以为那是一个真实观测区间。实际是这段时间没有事件。
     *
     * 为什么"仍推进序号"：window_seq 是喂给 fingerprint_window_tick 的
     * "第几个窗口"。若空窗口不推进，指纹的 first/last_window_index
     * 差值会变小——中间跨过的窗口在指纹时间轴上完全消失，
     * 导致 window_growth 失真（把 9 个窗口的增长压成一次跳变）。
     */
    had_events = (w->cur_alloc > 0 || w->cur_free > 0);

    if (had_events) {
        if (w->count < KM_WINDOW_CAPACITY) {
            last = w->count;
            w->count++;
        } else {
            /*
             * 已满：丢弃最早一个，其余左移，末尾留给新窗口。
             * memmove 而非逐元素赋值：重叠区域必须用 memmove。
             */
            memmove(&w->slots[0], &w->slots[1],
                    (KM_WINDOW_CAPACITY - 1) * sizeof(w->slots[0]));
            last = KM_WINDOW_CAPACITY - 1;
            w->skipped++;
        }

        w->slots[last].end_ns = end_ns;
        w->slots[last].alloc_count = w->cur_alloc;
        w->slots[last].free_count = w->cur_free;
        w->slots[last].active_objects = active_objects;
        w->slots[last].active_bytes = active_bytes;
        /*
         * 丢失计数由采集层在收尾时回填：它的权威来源是采集器内部计数，
         * 那个结构体没有跨线程同步，在消费线程里读它是数据竞争。
         */
        w->slots[last].lost_cumulative = 0;
        w->slots[last].fp_active_bytes_total = fp_bytes;
    }

    w->cur_alloc = 0;
    w->cur_free = 0;

    /*
     * 无论空与否都推进序号：序号代表"时间轴过去了多少窗口"，
     * 与"是否观测到数据"是两件事。
     */
    bump_seq(w);

    /*
     * 推进时间轴到本窗口结束。
     *
     * 这一步不能省：close 与 advance 必须共同维护同一个不变量——
     * "start_ns 永远等于下一个窗口的起点"。
     * 早期实现没有推进，导致直接调用 close 后再 advance 时
     * 会把已关闭的时间段重新走一遍，凭空产生 gap 并重复序号。
     */
    if (end_ns > w->start_ns)
        w->start_ns = end_ns;

    return had_events;
}

uint64_t window_tracker_advance(struct window_tracker *w, uint64_t ts,
                                uint64_t active_objects,
                                uint64_t active_bytes,
                                uint64_t fp_bytes)
{
    uint64_t skipped = 0;

    if (!w || w->duration_ns == 0)
        return 0;

    /*
     * 逐窗口推进：每跨过一个边界关闭一次。
     *
     * 事件归属的工程取舍（重要，容易被想错）：
     *   进入本函数时 cur_alloc 已包含"当前窗口内已处理的事件"，
     *   其中最后一条就是 ts。而 ts 已越界，说明当前窗口结束了。
     *
     *   理想做法是把 ts 之外的事件记到当前窗口、ts 留到下一个窗口。
     *   但 cur_alloc 是聚合计数，无法逐条拆分。
     *
     *   因此采用近似：把 cur_alloc 全部记到第一个关闭的窗口。
     *   误差 = "触发跳跃的那 1 条事件"被提前了一个窗口统计。
     *   跳跃本身是异常（队列积压/事件乱序），误差仅 1 条，可接受；
     *   比丢弃计数更好。
     *
     *   后续跨过的中间窗口没有事件，close 返回 0，计为观测空洞。
     *
     * 历史错误（两次）：
     *   1. 只提交最后一个窗口，中间窗口完全不计 → 静默丢失；
     *   2. 把真实计数写进最后一个窗口 → 事件时间与槽位错位
     *      （ts=50s 的事件被记到 end=50s 的槽位，而它属于 [50s,55s)）。
     */
    while (ts >= w->start_ns + w->duration_ns) {
        uint64_t boundary = w->start_ns + w->duration_ns;
        int submitted = window_tracker_close(w, active_objects,
                                             active_bytes, fp_bytes,
                                             boundary);

        if (!submitted) {
            /*
             * 空窗口：没有事件，也没有可信的账本快照，
             * 只计入观测空洞，不写入序列——伪造数据比留空更糟。
             * close 已把 start_ns 推进到 boundary。
             */
            w->gaps++;
            skipped++;
        }
    }

    return skipped;
}

uint64_t window_covered_seconds_from(uint64_t first_end, uint64_t last_end,
                                     uint64_t duration_ns)
{
    uint64_t full;

    if (duration_ns == 0)
        return 0;

    full = duration_ns / NS_PER_SEC;
    if (full == 0)
        full = 1;

    if (last_end <= first_end)
        return full;

    return full + (last_end - first_end) / NS_PER_SEC;
}

int window_tail_partial_from(uint64_t first_end, uint64_t last_end,
                             uint64_t duration_ns)
{
    if (duration_ns == 0 || last_end <= first_end)
        return 0;

    return ((last_end - first_end) % duration_ns) != 0;
}

uint64_t window_tracker_covered_seconds(const struct window_tracker *w)
{
    /*
     * 没有任何窗口时覆盖时长必须是 0，不是"一个窗口长度"。
     *
     * 早期实现写成 window_covered_seconds_from(0, 0, dur)，
     * 而该函数在 last<=first 时返回 full（一个完整窗口），
     * 于是"没有窗口"被报成"覆盖 5 秒"——直接误导读者。
     */
    if (!w || w->count == 0)
        return 0;

    return window_covered_seconds_from(w->slots[0].end_ns,
                                       w->slots[w->count - 1].end_ns,
                                       w->duration_ns);
}

int window_tracker_tail_partial(const struct window_tracker *w)
{
    if (!w || w->count < 2)
        return 0;

    return window_tail_partial_from(w->slots[0].end_ns,
                                    w->slots[w->count - 1].end_ns,
                                    w->duration_ns);
}
