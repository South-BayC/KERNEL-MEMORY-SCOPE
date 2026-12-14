/*
 * page_fail.c - 页面分配失败事件的聚合（两条加载路径共用）
 *
 * 设计依据：设计文档 V1.1 §4.3（P2）、§12.5（失败事件证据）、§19.1（内存有界）
 *
 * 分层
 * ====
 * 本文件只处理"已经到达用户态的一条失败记录 → 统计与样本环"，
 * 不关心记录是 manual 还是 skeleton 路径采到的。这样两条加载路径
 * 共用同一份聚合逻辑，报告口径不会因切换路径而漂移。
 *
 * 为什么时间轴用 1 秒槽位
 * ====================
 * Buddy 帧由另一个线程按标称间隔写入，与失败事件无法严格逐帧配对。
 * 用失败事件自身的单调时间戳做固定宽度分桶，才能把两条序列画在
 * 同一张时间轴上比较；报告中明确声明这不是逐帧因果配对。
 */
#include "page_fail.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "strbuf.h"

void page_fail_stats_init(struct page_fail_stats *out)
{
    if (!out)
        return;

    memset(out, 0, sizeof(*out));
    out->measured = 0;
    out->attach_ok = 0;
    out->symbol_kind = KM_PAGE_FAIL_SYMBOL_NONE;
    out->bucket_seconds = 1;
    /*
     * stat_readable 默认 0（未采集即"没有读到计数"）。
     * 采集路径上由 km_collector_refresh_stats 按实际 lookup 结果置位，
     * 不能假定"采集了就一定读得到"。
     */

    /*
     * 自证字段默认 -1 = 未核对，而不是 0。
     *
     * 0 在报告里是确定结论（"开关关着" / "探针每条都没触发"），
     * 未采集或读不到 map 时若默认 0，就会把"没核对"伪装成"核对过且为无"。
     * 采集路径上由 attach 阶段逐项写入真实结果。
     */
    out->rodata_enabled = -1;
    out->kprobe_listed = -1;
    out->selftest_entry = -1;
    out->selftest_exit = -1;
}

/*
 * 把时间戳折算到 1 秒槽位序号。
 *
 * 零点固定为【首条记录】的时间戳，而不是不断取最小值：
 * 若后续又来一条更早的时间戳并据此改写零点，先前所有槽位的含义
 * 都会随之漂移，时间序列就不可复核了。
 * 早于零点的记录（理论上不应出现，CLOCK_MONOTONIC 单调）并入槽位 0。
 *
 * 用相对零点而不是绝对 0：
 * CLOCK_MONOTONIC 的系统启动时长可能是数十万秒，
 * 直接用 ts / 1e9 作下标会立刻越过槽位容量。
 */
static size_t bucket_index(const struct page_fail_stats *s, uint64_t ts)
{
    /*
     * bucket_seconds 在 {0} 清零后为 0。必须按 1 秒处理，
     * 否则 width=0 会让所有事件都落进槽位 0，时间序列完全失真。
     */
    uint64_t seconds = s->bucket_seconds ? s->bucket_seconds : 1;
    uint64_t width = seconds * 1000000000ULL;
    uint64_t delta;

    if (ts <= s->first_ts_ns)
        return 0;

    delta = ts - s->first_ts_ns;
    return (size_t)(delta / width);
}

void page_fail_stats_on_event(struct page_fail_stats *out,
                             const struct km_page_fail_event *ev)
{
    uint32_t order;
    size_t idx;

    if (!out || !ev)
        return;

    /*
     * 时间戳为 0 的事件无法参与时间轴与排序。
     * 这与 km_mem_event 的处理口径一致：计入异常而不是当成 total 的一部分。
     */
    if (ev->timestamp_ns == 0) {
        if (out->error[0] == '\0')
            km_strlcpy(out->error, "收到时间戳为 0 的失败记录",
                       sizeof(out->error));
        return;
    }

    /*
     * 零点只在首条记录时确定，之后不再改动（理由见 bucket_index）。
     * 因此这里必须先定零点、再算槽位、最后才更新 last_ts_ns。
     */
    if (!out->has_timestamps) {
        out->has_timestamps = 1;
        out->first_ts_ns = ev->timestamp_ns;
        out->last_ts_ns = ev->timestamp_ns;
    } else if (ev->timestamp_ns > out->last_ts_ns) {
        out->last_ts_ns = ev->timestamp_ns;
    }

    out->total++;

    /*
     * 未配对到入口参数的失败（order 为哨兵）只计入总数与时间轴。
     *
     * "发生过失败"由返回值确定，与参数可不可知无关；但参数确实不存在，
     * 把它们塞进直方图会伪造出一个 Order 分布。
     */
    if (ev->order != KM_PAGE_FAIL_ORDER_UNKNOWN) {
        /* Order 直方图：越界值进溢出桶，不丢弃 */
        order = ev->order;
        if (order < KM_PAGE_FAIL_ORDER_MAX)
            out->order_hist[order]++;
        else
            out->order_hist[KM_PAGE_FAIL_ORDER_SLOTS - 1]++;
    } else {
        out->unattributed++;
    }

    /*
     * 1 秒槽位时间序列。
     * 超出容量时计入 overflow 而不是覆盖已有槽位。
     */
    idx = bucket_index(out, ev->timestamp_ns);
    if (idx < KM_PAGE_FAIL_MAX_BUCKETS) {
        out->buckets[idx]++;
        if (idx + 1 > out->bucket_count)
            out->bucket_count = idx + 1;
    } else {
        out->buckets_overflow++;
    }

    /*
     * 逐事件样本：环形保留最近 KM_PAGE_FAIL_SAMPLE_CAPACITY 条。
     * 只收带请求参数的记录：参数不可知的记录进不了样本的意义
     * （样本的用途就是看具体请求形态）。
     */
    if (ev->order == KM_PAGE_FAIL_ORDER_UNKNOWN)
        return;

    out->samples[out->samples_head] = *ev;
    out->samples_head = (out->samples_head + 1) % KM_PAGE_FAIL_SAMPLE_CAPACITY;
    if (out->samples_kept < KM_PAGE_FAIL_SAMPLE_CAPACITY)
        out->samples_kept++;
    else
        out->samples_dropped++;
}

void page_fail_stats_free_stacks(struct page_fail_stats *s)
{
    if (!s)
        return;
    free(s->sample_stacks);
    s->sample_stacks = NULL;
}

uint64_t page_fail_covered_seconds(const struct page_fail_stats *s)
{
    if (!s || !s->has_timestamps || s->last_ts_ns < s->first_ts_ns)
        return 0;

    /*
     * 向上取整：0.4 秒的观测跨度算 1 秒。
     * 向下取整会把短会话算成 0 秒，使"观测时长是否足够"的判定永远不成立。
     */
    return (s->last_ts_ns - s->first_ts_ns + 999999999ULL) / 1000000000ULL;
}

const char *page_fail_symbol_name(int symbol_kind)
{
    switch (symbol_kind) {
    case KM_PAGE_FAIL_SYMBOL_FROZEN:
        return "__alloc_frozen_pages_noprof";
    case KM_PAGE_FAIL_SYMBOL_NOPROF:
        return "__alloc_pages_noprof";
    case KM_PAGE_FAIL_SYMBOL_ALLOC_PAGES:
        return "__alloc_pages";
    default:
        return "unknown";
    }
}

/* 追加缩进 */
static void indent_to(struct strbuf *out, int indent)
{
    int i;

    for (i = 0; i < indent; i++)
        strbuf_append(out, "  ");
}

/*
 * 渲染正文。
 *
 * 关键取舍：measured=0 时输出 measured:false 且所有计数写 0，
 * 而不是省略字段——省略会让消费者无法区分"字段缺失"与"未采集"。
 * 但文本报告必须把 measured=0 渲染成"未采集"，不能渲染成"失败 0 次"。
 */
int page_fail_render_json_body(struct strbuf *out, int indent,
                               const struct page_fail_stats *s)
{
    size_t i;
    size_t first;

    if (!out || !s)
        return -1;

    indent_to(out, indent);
    strbuf_append(out, "\"page_fail\": {\n");

    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"measured\": %s,\n", s->measured ? "true" : "false");

    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"attach_ok\": %s,\n",
                   s->attach_ok ? "true" : "false");

    indent_to(out, indent + 1);
    strbuf_append(out, "\"symbol\": \"");
    strbuf_append_json_escaped(out, page_fail_symbol_name(s->symbol_kind));
    strbuf_append(out, "\",\n");

    /*
     * 合成注入标记：与 measured 同级，因为它是【整份数据】的性质，
     * 不是某一项统计。消费者必须先看到它，才能判断这些失败事件
     * 能否作为真实内核行为的证据。
     */
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"synthetic\": %s,\n",
                   s->synthetic_mode ? "true" : "false");

    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"total\": %llu,\n",
                   (unsigned long long)s->total);

    /*
     * 直方图之和 = total - unattributed_failures。
     * 必须显式给出这个差额：否则消费者看到"直方图加起来少于总数"
     * 会以为数据丢了，而不是"这部分确实无法归因"。
     */
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"unattributed_failures\": %llu,\n",
                   (unsigned long long)s->unattributed);

    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"covered_seconds\": %llu,\n",
                   (unsigned long long)page_fail_covered_seconds(s));

    /*
     * 调用栈采集门槛：报告必须说明“低阶失败没有栈”是设计使然，
     * 不是数据丢失。UI 与文本报告都据此显示“未采集”。
     */
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"stack_min_order\": %d,\n",
                   KM_PAGE_FAIL_STACK_MIN_ORDER);

    /* Order 直方图：数组下标即 Order，末项为 >=MAX 的溢出桶 */
    indent_to(out, indent + 1);
    strbuf_append(out, "\"order_histogram\": {\n");
    first = 1;
    for (i = 0; i < KM_PAGE_FAIL_ORDER_SLOTS; i++) {
        /*
         * 只输出非零槽位以减少噪声，但溢出桶只要非零就必须输出：
         * 它是"存在超出常识 Order 的异常输入"的唯一证据。
         */
        if (s->order_hist[i] == 0)
            continue;

        indent_to(out, indent + 2);
        /* 除首个成员外都补逗号；首个成员先不写，判断本成员是否最后一个 */
        if (i == KM_PAGE_FAIL_ORDER_SLOTS - 1)
            strbuf_appendf(out, "\"ge_%d\": %llu", KM_PAGE_FAIL_ORDER_MAX,
                           (unsigned long long)s->order_hist[i]);
        else
            strbuf_appendf(out, "\"%zu\": %llu", i,
                           (unsigned long long)s->order_hist[i]);
        first = 0;
        /*
         * 判断后面是否还有非零槽位，据此决定是否写逗号。
         * 这一步不能省：多成员缺逗号会让整份 JSON 非法。
         */
        {
            size_t k;
            int more = 0;

            for (k = i + 1; k < KM_PAGE_FAIL_ORDER_SLOTS; k++) {
                if (s->order_hist[k] != 0) {
                    more = 1;
                    break;
                }
            }
            strbuf_append(out, more ? ",\n" : "\n");
        }
    }
    if (first) {
        /* 全零时输出空对象，语法合法；total（总数）已在上方给出 */
        indent_to(out, indent + 2);
        strbuf_append(out, "\"empty\": true\n");
    }
    indent_to(out, indent + 1);
    strbuf_append(out, "},\n");

    /* 逐事件样本 */
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"samples_capacity\": %d,\n",
                   KM_PAGE_FAIL_SAMPLE_CAPACITY);
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"samples_kept\": %llu,\n",
                   (unsigned long long)s->samples_kept);
    indent_to(out, indent + 1);
    strbuf_appendf(out, "\"samples_dropped\": %llu,\n",
                   (unsigned long long)s->samples_dropped);

    /*
     * 样本按"时间从旧到新"输出：
     * 环形缓冲满后 samples_head 指向最旧的一条，
     * 因此从 samples_head 开始遍历才是时间顺序。
     */
    indent_to(out, indent + 1);
    strbuf_append(out, "\"samples\": [");
    if (s->samples_kept == 0) {
        /* 后面还有 timeline 字段，数组必须以逗号结尾 */
        strbuf_append(out, "],\n");
    } else {
        strbuf_append(out, "\n");
        for (i = 0; i < s->samples_kept; i++) {
            size_t idx =
                (s->samples_head + KM_PAGE_FAIL_SAMPLE_CAPACITY -
                 s->samples_kept + i) %
                KM_PAGE_FAIL_SAMPLE_CAPACITY;
            const struct km_page_fail_event *ev = &s->samples[idx];

            indent_to(out, indent + 2);
            strbuf_appendf(out,
                           "{\"timestamp_ns\": %llu, \"order\": %u, "
                           "\"gfp_flags\": \"0x%llx\", \"preferred_nid\": %d, "
                           "\"pid\": %u, \"tid\": %u, \"stack_id\": %d",
                           (unsigned long long)ev->timestamp_ns, ev->order,
                           (unsigned long long)ev->gfp_flags,
                           (int)ev->preferred_nid, ev->pid, ev->tid,
                           (int)ev->stack_id);
            if (s->sample_stacks && s->sample_stacks[idx][0]) {
                strbuf_append(out, ", \"stack\": \"");
                strbuf_append_json_escaped(out, s->sample_stacks[idx]);
                strbuf_append(out, "\"");
            }
            strbuf_appendf(out, "}%s\n",
                           (i + 1 == s->samples_kept) ? "" : ",");
        }
        indent_to(out, indent + 1);
        strbuf_append(out, "],\n");
    }

    /* 1 秒时间序列 */
    indent_to(out, indent + 1);
    strbuf_append(out, "\"timeline\": {\n");
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"bucket_seconds\": %llu,\n",
                   (unsigned long long)(s->bucket_seconds ? s->bucket_seconds
                                                          : 1));
    indent_to(out, indent + 2);
    strbuf_append(out, "\"buckets\": [");
    for (i = 0; i < s->bucket_count; i++) {
        strbuf_appendf(out, "%s%llu", i ? ", " : "",
                       (unsigned long long)s->buckets[i]);
    }
    strbuf_append(out, "],\n");
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"buckets_overflow\": %llu\n",
                   (unsigned long long)s->buckets_overflow);
    indent_to(out, indent + 1);
    strbuf_append(out, "},\n");

    /* 采集期诊断 */
    indent_to(out, indent + 1);
    strbuf_append(out, "\"diagnostics\": {\n");
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"stat_readable\": %s,\n",
                   s->stat_readable ? "true" : "false");

    /*
     * 栈深是 BPF 侧的编译期常量，但消费者要解释
     * "entry_missed 是否超出 DEPTH × stack_overflow 的归因上界"
     * 就必须知道它。写进会话文件而不是让人去翻源码。
     */
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"stack_depth\": %d,\n", KM_PAGE_FAIL_DEPTH);

    /*
     * 三重自证字段：负值表示"未能核对"，渲染成 null 而不是 0。
     * 把"没核对"写成 0 会让报告看起来像"确定关闭/确定没触发"，
     * 这正是本功能反复踩过的坑。
     */
    indent_to(out, indent + 2);
    strbuf_append(out, "\"rodata_enabled\": ");
    if (s->rodata_enabled < 0)
        strbuf_append(out, "null");
    else
        strbuf_appendf(out, "%d", s->rodata_enabled ? 1 : 0);
    strbuf_append(out, ",\n");

    indent_to(out, indent + 2);
    strbuf_append(out, "\"kprobe_listed\": ");
    if (s->kprobe_listed < 0)
        strbuf_append(out, "null");
    else
        strbuf_appendf(out, "%d", s->kprobe_listed);
    strbuf_append(out, ",\n");

    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"kprobe_expected\": %d,\n", s->kprobe_expected);
    indent_to(out, indent + 2);
    strbuf_append(out, "\"selftest_entry\": ");
    if (s->selftest_entry < 0)
        strbuf_append(out, "null");
    else
        strbuf_appendf(out, "%d", s->selftest_entry);
    strbuf_append(out, ",\n");
    indent_to(out, indent + 2);
    strbuf_append(out, "\"selftest_exit\": ");
    if (s->selftest_exit < 0)
        strbuf_append(out, "null");
    else
        strbuf_appendf(out, "%d", s->selftest_exit);
    strbuf_append(out, ",\n");

    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"entry_seen\": %llu,\n",
                   (unsigned long long)s->entry_seen);
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"exit_seen\": %llu,\n",
                   (unsigned long long)s->exit_seen);
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"entry_missed\": %llu,\n",
                   (unsigned long long)s->entry_missed);
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"entry_update_fail\": %llu,\n",
                   (unsigned long long)s->entry_update_fail);
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"stack_overflow\": %llu,\n",
                   (unsigned long long)s->stack_overflow);
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"submit_fail\": %llu,\n",
                   (unsigned long long)s->submit_fail);

    /*
     * 合成注入次数。与 total 对照可判断是否混入真实数据：
     *   synthetic_injected == total : 观测期内只有合成事件
     *   synthetic_injected <  total : 同时存在真实失败
     *   synthetic_injected >  total : 逻辑上不可能；说明有已计数但未落盘的
     *                                 记录（如停止时未排空 Ring Buffer）
     * 0 既可能是"没注入"也可能是"没有达到阈值的请求"，
     * 需结合 synthetic 标记一起解释。
     */
    indent_to(out, indent + 2);
    strbuf_appendf(out, "\"synthetic_injected\": %llu,\n",
                   (unsigned long long)s->synthetic_injected);

    indent_to(out, indent + 2);
    strbuf_append(out, "\"error\": \"");
    strbuf_append_json_escaped(out, s->error);
    strbuf_append(out, "\"\n");
    indent_to(out, indent + 1);
    strbuf_append(out, "}\n");

    indent_to(out, indent);
    strbuf_append(out, "},\n");

    return 0;
}
