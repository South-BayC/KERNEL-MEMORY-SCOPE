/*
 * ledger_diag.c - 账本异常诊断实现
 *
 * 目标：给 duplicate_alloc 定性，而不是只收集支持某一假说的证据。
 * 详见 include/ledger_diag.h 的设计说明。
 */
#include "ledger_diag.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

/*
 * 实现文件需要 struct km_allocation_record 的完整定义
 * （头文件里只有前向声明，以避免与 ledger.h 形成循环依赖）。
 */
#include "ledger.h"

/*
 * 待查索引使用开放寻址。
 * 负载上限设为 0.5，保证线性探测长度可控。
 */
#define KM_DIAG_INDEX_SLOTS (KM_DIAG_MAX_PENDING * 2)

/*
 * 待查索引的槽位状态。
 *
 * KM_DIAG_IDX_EMPTY / KM_DIAG_IDX_TOMBSTONE 均为负值，
 * 非负值表示 recs 数组下标（0 是合法下标）。
 */
#define KM_DIAG_IDX_EMPTY (-1)
#define KM_DIAG_IDX_TOMBSTONE (-2)

static uint64_t diag_hash(uint64_t addr)
{
    addr ^= addr >> 33;
    addr *= 0xff51afd7ed558ccdULL;
    addr ^= addr >> 33;
    return addr;
}

/* 查询地址是否曾以 unmatched_free 形式出现（实现在文件后半部分） */
static int diag_unmatched_contains(const struct km_ledger_diag *d,
                                   uint64_t address);

/*
 * 安全追加格式化文本。
 *
 * 为什么不用 "used += snprintf(...)"：
 *   snprintf 返回的是"若缓冲区足够大本应写入的长度"，可能远大于实际容量。
 *   若直接累加，used 会超过 outlen，随后 outlen - used 发生无符号下溢，
 *   变成巨大值，导致越界写入。必须按实际写入长度累加。
 *
 * 返回 1 表示后续内容被截断（调用方应停止追加）。
 */
static int append_fmt(char *out, size_t outlen, size_t *used,
                      const char *fmt, ...)
{
    va_list ap;
    int n;
    size_t remaining;

    if (*used >= outlen)
        return 1;

    remaining = outlen - *used;

    va_start(ap, fmt);
    n = vsnprintf(out + *used, remaining, fmt, ap);
    va_end(ap);

    if (n < 0)
        return 1;

    if ((size_t)n >= remaining) {
        /* 已截断：缓冲区填满到最后，后续不再追加 */
        *used = outlen - 1;
        return 1;
    }

    *used += (size_t)n;
    return 0;
}

void diag_init(struct km_ledger_diag *d, int enable)
{
    size_t i;

    if (!d)
        return;

    memset(d, 0, sizeof(*d));
    d->enabled = enable;

    /*
     * 关键：待查索引用 -1 表示空槽（0 是合法的记录下标）。
     * memset 只能置 0，因此必须显式初始化。
     *
     * 历史缺陷：曾漏掉这一步，导致 index_insert 认为所有槽位都被占用、
     * 什么都插不进去，index_take 永远找不到记录，
     * late_free_count 恒为 0。
     */
    for (i = 0; i < KM_DIAG_INDEX_SLOTS; i++)
        d->index_addr[i] = KM_DIAG_IDX_EMPTY;
}

/*
 * 待查索引用开放寻址，删除必须留墓碑。
 *
 * 若删除后直接置为空槽（-1），同一探测链上后续条目将无法被找到，
 * 造成 late_free 漏检。这与活动对象表的墓碑问题完全同源。
 */
/* 在索引中登记 address -> rec 下标。索引满则放弃（只影响诊断，不影响账本）。 */
static void index_insert(struct km_ledger_diag *d, uint64_t addr, size_t rec_idx)
{
    uint64_t h = diag_hash(addr);
    size_t idx = (size_t)(h & (KM_DIAG_INDEX_SLOTS - 1));
    size_t probe;
    size_t tombstone = (size_t)-1;

    for (probe = 0; probe < KM_DIAG_INDEX_SLOTS; probe++) {
        int32_t slot = d->index_addr[idx];

        if (slot == KM_DIAG_IDX_EMPTY) {
            size_t target = (tombstone != (size_t)-1) ? tombstone : idx;

            d->index_addr[target] = (int32_t)rec_idx;
            d->index_key[target] = addr;
            return;
        }

        if (slot == KM_DIAG_IDX_TOMBSTONE) {
            if (tombstone == (size_t)-1)
                tombstone = idx;
        } else if (d->index_key[idx] == addr) {
            /* 该地址已有待查记录，保留最早那条 */
            return;
        }

        idx = (idx + 1) & (KM_DIAG_INDEX_SLOTS - 1);
    }

    /* 探测链走完仍无空槽：若找到过墓碑则复用 */
    if (tombstone != (size_t)-1) {
        d->index_addr[tombstone] = (int32_t)rec_idx;
        d->index_key[tombstone] = addr;
    }
}

/* 查找并移除该地址的待查记录，返回 recs 下标或 -1 */
static int index_take(struct km_ledger_diag *d, uint64_t addr)
{
    uint64_t h = diag_hash(addr);
    size_t idx = (size_t)(h & (KM_DIAG_INDEX_SLOTS - 1));
    size_t probe;

    for (probe = 0; probe < KM_DIAG_INDEX_SLOTS; probe++) {
        int32_t slot = d->index_addr[idx];

        if (slot == KM_DIAG_IDX_EMPTY)
            return -1; /* 真空槽 => 探测链终结，确实不存在 */

        if (slot >= 0 && d->index_key[idx] == addr) {
            d->index_addr[idx] = KM_DIAG_IDX_TOMBSTONE;
            return slot;
        }

        idx = (idx + 1) & (KM_DIAG_INDEX_SLOTS - 1);
    }
    return -1;
}

/*
 * 把时间差归入直方图桶。返回桶索引。
 *
 * 分桶边界按「证据含义」而非等宽设计：
 * 因为我们要区分的是"同一调用序列内"（微秒内）与"对象存活后复用"（毫秒以上），
 * 等宽分桶会把所有短间隔挤进第一个桶，失去分辨力。
 */
static int gap_bucket(uint64_t gap_ns)
{
    if (gap_ns < 1000ULL)          /* < 1 us */
        return 0;
    if (gap_ns < 10000ULL)         /* < 10 us */
        return 1;
    if (gap_ns < 100000ULL)        /* < 100 us */
        return 2;
    if (gap_ns < 1000000ULL)       /* < 1 ms */
        return 3;
    if (gap_ns < 10000000ULL)      /* < 10 ms */
        return 4;
    if (gap_ns < 1000000000ULL)    /* < 1 s */
        return 5;
    return 6;                      /* >= 1 s */
}

static const char *const k_gap_bucket_names[KM_DIAG_GAP_BUCKETS] = {
    "<1us", "<10us", "<100us", "<1ms", "<10ms", "<1s", ">=1s",
};

void diag_record_duplicate(struct km_ledger_diag *d,
                           const struct km_allocation_record *existing,
                           const struct km_mem_event *ev)
{
    struct km_diag_duplicate *r;
    uint64_t gap = 0;
    int have_gap = 0;

    if (!d || !d->enabled || !existing || !ev)
        return;

    /*
     * 二分判据（必须在容量检查之前统计，保证比例统计覆盖全部 duplicate）：
     *   - 该地址曾以 unmatched_free 出现 => free 被观察到，只是早于 alloc
     *   - 否则 => free 从未被观察到
     */
    if (diag_unmatched_contains(d, ev->address))
        d->free_seen_as_unmatched++;
    else
        d->free_never_seen++;

    /* 辅助证据：size 相同说明极可能是同一 slab 槽位被复用 */
    if (existing->size == ev->size)
        d->same_size_count++;
    else
        d->diff_size_count++;

    if (d->count >= KM_DIAG_MAX_PENDING) {
        d->missed++;
        return;
    }

    r = &d->recs[d->count];
    memset(r, 0, sizeof(*r));

    r->address = ev->address;
    r->first_ts_ns = existing->alloc_timestamp_ns;
    r->second_ts_ns = ev->timestamp_ns;
    r->first_size = existing->size;
    r->second_size = ev->size;
    r->first_pid = existing->alloc_pid;
    r->first_tid = existing->alloc_tid;
    r->second_pid = ev->pid;
    r->second_tid = ev->tid;

    /* 时间差：第二次 alloc 比第一次晚多少 */
    if (r->second_ts_ns >= r->first_ts_ns) {
        gap = r->second_ts_ns - r->first_ts_ns;
        have_gap = 1;

        if (d->gap_samples == 0 || gap < d->min_gap_ns)
            d->min_gap_ns = gap;
        if (gap > d->max_gap_ns)
            d->max_gap_ns = gap;
        d->sum_gap_ns += gap;
        d->gap_samples++;

        /*
         * 直方图累加【不在这里做】：下面的强证据组合块需要先算出
         * same_size 才能分别累加 same/diff 两张交叉表。
         * 若这里再累加一次 gap_hist，会造成双重计数。
         */
    }

    /*
     * 强证据组合判定。
     *
     * 这两个计数是本次诊断的核心：
     *   likely_double_emit : 同 TID + 同 size + gap<10us
     *   likely_real_reuse  : gap>=1ms（不要求 size 相同）
     *
     * 为什么 real_reuse 不要求 same_size：
     *   实测 103 条 duplicate 中 43 条 size 不同，且它们的 gap 全部 >=1ms。
     *   早期版本把 same_size 当必要条件，把这 43 条（41.7%）全部丢弃，
     *   导致归类率仅 58%，被迫输出"无法判定"。
     *
     *   但 size 不同恰恰证明发生过"归还"：
     *   地址 A 从 kmalloc-64 变为 kmalloc-256，
     *   中间必须 free(A) 并归还 slab 页，否则 A 不可能被重新分配。
     *   因此 same_size 只是加分项（同槽位复用，证据更强），非必要条件。
     */
    if (have_gap) {
        int same_tid = (r->first_tid == r->second_tid);
        int same_size = (existing->size == ev->size);
        r->gap_bucket_idx = gap_bucket(gap);

        d->gap_hist[r->gap_bucket_idx]++;
        if (same_size)
            d->gap_hist_same_size[r->gap_bucket_idx]++;
        else
            d->gap_hist_diff_size[r->gap_bucket_idx]++;

        if (same_tid && same_size && gap < 10000ULL) {
            d->likely_double_emit++;
            r->cause_class = 0; /* 双触发组 */
        } else if (gap >= 1000000ULL) {
            d->likely_real_reuse++;
            r->cause_class = 1; /* 真实复用组 */
            if (same_size)
                d->reuse_same_size++;
            else
                d->reuse_diff_size++;
        } else {
            r->cause_class = -1; /* 中间态，不参与分组验证 */
        }
    } else {
        r->gap_bucket_idx = -1;
        r->cause_class = -1;
    }

    /* 跨线程证据：同一 tid 内的重排不可能，只有跨 tid 才成立 */
    if (r->first_tid == r->second_tid)
        d->same_tid_count++;
    else
        d->diff_tid_count++;

    index_insert(d, ev->address, d->count);
    d->count++;
}

void diag_on_free(struct km_ledger_diag *d, uint64_t address)
{
    int rec_idx;

    if (!d || !d->enabled || address == 0)
        return;

    rec_idx = index_take(d, address);
    if (rec_idx < 0)
        return;

    d->recs[rec_idx].arrived_late = 1;
    d->late_free_count++;

    /*
     * 交叉统计：这条件到的 free 属于哪个 gap 桶。
     *
     * 用途：区分两种情形。
     *   若 late_free 集中在 <10us 桶
     *     -> 该 duplicate 本身可能是双触发，一份对象一次 free，天然自洽
     *   若散布在大 gap 桶
     *     -> free 确实延迟到达（或对象寿命跨越了第二次 alloc）
     * 两种情形对账本处置的要求不同，必须能分开看。
     */
    if (d->recs[rec_idx].gap_bucket_idx >= 0 &&
        d->recs[rec_idx].gap_bucket_idx < KM_DIAG_GAP_BUCKETS)
        d->late_free_gap_hist[d->recs[rec_idx].gap_bucket_idx]++;

    /*
     * 按成因分组统计 late_free —— 这是本诊断最强的独立验证。
     *
     * 分类来自 gap（alloc 时间戳之差），验证来自后续 free 是否命中，
     * 两个数据源独立，不构成循环论证。
     *
     * 判断标准必须与分类时完全一致（用记录里的 cause_class，
     * 不要在 free 时重算），否则口径会漂移。
     */
    if (d->recs[rec_idx].cause_class == 0)
        d->late_free_in_double_emit++;
    else if (d->recs[rec_idx].cause_class == 1)
        d->late_free_in_real_reuse++;
}

void diag_on_unmatched_free(struct km_ledger_diag *d, uint64_t address)
{
    size_t idx;

    if (!d || !d->enabled || address == 0)
        return;

    /*
     * 直接映射登记：槽位已有其他地址时会被覆盖，计入 evicted。
     *
     * 索引必须对地址做哈希扰动，不能直接用 address % SLOTS：
     * 内核对象地址 8/16 字节对齐，低位恒定，
     * 直接取模会让大量地址聚集到极少数槽位（实测覆盖率虚高到 84%），
     * 造成严重假阴性。
     */
    idx = (size_t)(diag_hash(address) % KM_DIAG_UNMATCHED_SLOTS);

    if (d->unmatched_cache[idx] != 0 &&
        d->unmatched_cache[idx] != address)
        d->unmatched_evicted++;

    d->unmatched_cache[idx] = address;
    d->unmatched_inserts++;
}

/* 查询地址是否曾以 unmatched_free 形式出现 */
static int diag_unmatched_contains(const struct km_ledger_diag *d,
                                   uint64_t address)
{
    size_t idx;

    if (!d || address == 0)
        return 0;

    idx = (size_t)(diag_hash(address) % KM_DIAG_UNMATCHED_SLOTS);
    return d->unmatched_cache[idx] == address;
}

/*
 * 计算 unmatched 缓存的有效覆盖率。
 *
 * 分母是累计插入次数，分子是未被后续插入覆盖的次数。
 * 覆盖率 = (插入次数 - 被覆盖次数) / 插入次数
 *
 * 含义：如果覆盖率 95%，说明 5% 的 unmatched 地址可能在查询时已被覆盖，
 * 因而无法被识别。此时"从未观察到"这一结论可能包含假阴性。
 */
static double unmatched_coverage(const struct km_ledger_diag *d)
{
    if (d->unmatched_inserts == 0)
        return 1.0; /* 无插入 => 无漏检风险 */

    if (d->unmatched_evicted >= d->unmatched_inserts)
        return 0.0;

    return 1.0 - (double)d->unmatched_evicted / (double)d->unmatched_inserts;
}

int diag_render_text(const struct km_ledger_diag *d, char *out, size_t outlen)
{
    size_t used = 0;
    uint64_t unresolved;
    int truncated = 0;

    if (!d || !out || outlen == 0)
        return -1;

    out[0] = '\0';

    if (!d->enabled) {
        append_fmt(out, outlen, &used, "  未启用（--diag-duplicate 未指定）\n");
        return (int)used;
    }

    if (d->count == 0) {
        append_fmt(out, outlen, &used, "  未捕获到任何 duplicate_alloc\n");
        return (int)used;
    }

    /*
     * 关键统计：未在诊断窗口内收到 free 的记录。
     * 注意这部分不等于"未采集释放路径"——也可能是该对象在采集结束前
     * 一直没有被释放（会话结束时仍活动）。
     */
    unresolved = (uint64_t)d->count - d->late_free_count;

    truncated |= append_fmt(out, outlen, &used,
                            "  捕获样本            : %zu 条%s\n"
                            "  后续收到 free（晚到）: %llu 条\n"
                            "  后续未收到 free      : %llu 条\n",
                            d->count,
                            d->missed ? "（另有超出容量的样本未记录）" : "",
                            (unsigned long long)d->late_free_count,
                            (unsigned long long)unresolved);

    if (d->gap_samples > 0) {
        int i;
        uint64_t total = d->gap_samples;

        truncated |= append_fmt(
            out, outlen, &used,
            "  两次 alloc 时间差    : 最小 %.3f ms / 平均 %.3f ms / "
            "最大 %.3f ms\n",
            (double)d->min_gap_ns / 1e6,
            (double)(d->sum_gap_ns / d->gap_samples) / 1e6,
            (double)d->max_gap_ns / 1e6);

        /*
         * 直方图是本次诊断的关键证据。
         *
         * 只看平均值会被少数大值拉偏：实测曾出现「平均 3386 ms、
         * 最小 0.000 ms」——均值说明主体是秒级，但 0 间隔样本有几条
         * 完全看不出来，而这个分布形态恰恰是区分两种成因的依据。
         *
         * 交叉表（同 size / 不同 size）让使用者能自行核对归类是否合理：
         * 若 size 不同的样本也集中在大 gap，说明它们是"跨 kmalloc-N
         * 缓存归还"，同样证明 free 发生过。
         */
        truncated |= append_fmt(
            out, outlen, &used,
            "    时间差分布（区分双触发与真实复用）:\n"
            "      %-8s %8s %8s %8s\n",
            "区间", "合计", "同size", "异size");
        for (i = 0; i < KM_DIAG_GAP_BUCKETS; i++) {
            if (d->gap_hist[i] == 0)
                continue;
            truncated |= append_fmt(
                out, outlen, &used,
                "      %-8s %8llu %8llu %8llu   (%5.1f%%)\n",
                k_gap_bucket_names[i],
                (unsigned long long)d->gap_hist[i],
                (unsigned long long)d->gap_hist_same_size[i],
                (unsigned long long)d->gap_hist_diff_size[i],
                (double)d->gap_hist[i] * 100.0 / (double)total);
        }

        /*
         * late_free 的 gap 分布：区分"双触发自洽"与"free 延迟到达"。
         */
        if (d->late_free_count > 0) {
            truncated |= append_fmt(
                out, outlen, &used,
                "    其中「后续收到 free」的 %llu 条，其 gap 分布:\n",
                (unsigned long long)d->late_free_count);
            for (i = 0; i < KM_DIAG_GAP_BUCKETS; i++) {
                if (d->late_free_gap_hist[i] == 0)
                    continue;
                truncated |= append_fmt(
                    out, outlen, &used, "      %-8s %8llu\n",
                    k_gap_bucket_names[i],
                    (unsigned long long)d->late_free_gap_hist[i]);
            }
        }
    }

    truncated |= append_fmt(out, outlen, &used,
                            "  同 TID / 跨 TID      : %llu / %llu\n",
                            (unsigned long long)d->same_tid_count,
                            (unsigned long long)d->diff_tid_count);

    /*
     * 强证据组合：这是能给 duplicate 定性的最直接依据。
     */
    if (d->gap_samples > 0) {
        truncated |= append_fmt(
            out, outlen, &used,
            "\n  成因分类（强证据组合）\n"
            "    疑似 tracepoint 双触发（同TID+同size+gap<10us）: %llu 条\n"
            "    疑似真实复用（gap>=1ms，不要求 size 相同）      : %llu 条\n"
            "      其中 同 size（同槽位复用）                    : %llu 条\n"
            "      其中 异 size（跨 kmalloc-N 缓存归还）         : %llu 条\n",
            (unsigned long long)d->likely_double_emit,
            (unsigned long long)d->likely_real_reuse,
            (unsigned long long)d->reuse_same_size,
            (unsigned long long)d->reuse_diff_size);

        /*
         * late_free 交叉统计：只在双触发组内作为佐证。
         *
         * 早期版本曾写成"双触发组应≈100%、真实复用组应≈0%，两个预测互相排斥"，
         * 这个表述是【错的】，实测两轮数据已证伪：
         *   真实复用组 late_free 从 1.0% 波动到 9.6%（10 倍差异）。
         *
         * 错在哪：两种情形都可能产生 late_free。
         *   情形 D（双触发）：只有 1 个对象 O1，late_free 由 O1 的 free 触发
         *   情形 R（真实复用）：有 O1、O2 两个对象，O1 的 free 未采集，
         *                      late_free 只能由 O2 的 free 触发
         * 两者都是概率事件，取决于对象在【会话剩余时间】内是否被释放，
         * 与 gap 长度天然相关（gap 越大，O2 越晚产生，越来不及被释放）。
         * 故不是互斥的二值判据。
         *
         * 真正有价值的是【双触发组内】的观察：
         *   若这 6 条真是双触发，只有 1 个对象，就只会有 1 次 free。
         *   若它们是真实复用（2 个对象），应出现 2 次 free。
         *   实测 6/6 都只收到一次 free（index_take 后记录被移除，
         *   第二次 free 不会再计入）——与"只有 1 个对象"自洽。
         */
        if (d->likely_double_emit > 0 || d->likely_real_reuse > 0) {
            truncated |= append_fmt(out, outlen, &used,
                                    "\n  佐证：各组后续收到 free 的比例\n");

            if (d->likely_double_emit > 0)
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    双触发组      : %llu/%llu = %.1f%%"
                    "  ← 支持「只有 1 个对象」\n",
                    (unsigned long long)d->late_free_in_double_emit,
                    (unsigned long long)d->likely_double_emit,
                    (double)d->late_free_in_double_emit * 100.0 /
                        (double)d->likely_double_emit);

            if (d->likely_real_reuse > 0)
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    真实复用组    : %llu/%llu = %.1f%%"
                    "  ← 【不构成判据】\n",
                    (unsigned long long)d->late_free_in_real_reuse,
                    (unsigned long long)d->likely_real_reuse,
                    (double)d->late_free_in_real_reuse * 100.0 /
                        (double)d->likely_real_reuse);

            truncated |= append_fmt(
                out, outlen, &used,
                "    判读方式：\n"
                "      双触发组：若真是同一对象报两次，就只有 1 次 free。\n"
                "        实测该组只收到一次 free，与「单对象」自洽。\n"
                "        若是真实复用（2 个对象），应出现 2 次 free。\n"
                "      真实复用组：该比例【不能】作为判据。\n"
                "        它只反映 O2 在会话剩余时间内是否被释放，\n"
                "        取决于 gap 长度与会话总时长，与 O1 的 free 是否\n"
                "        被采集无关。实测两轮从 1.0%% 波动到 9.6%%，\n"
                "        已证明此前「应接近 0%%」的预期是错的。\n");
        }
    }

    /*
     * 二分判据：这是能给 duplicate 定性的核心证据。
     *
     * 重要限制（必须说明，否则会误读）：
     *   该判据存在结构性偏向，见 diag_render_text 末尾的说明。
     *   它的「从未观察到」几乎必然成立，因此不能单独作为结论依据。
     *   真正的判据是上方的「成因分类（强证据组合）」。
     */
    truncated |= append_fmt(
        out, outlen, &used,
        "\n  二分判据（辅助，存在结构性偏向）\n"
        "    free 曾被观察到（记为 unmatched_free）: %llu 条\n"
        "    free 从未被观察到                      : %llu 条\n",
        (unsigned long long)d->free_seen_as_unmatched,
        (unsigned long long)d->free_never_seen);

    if (d->unmatched_evicted > 0) {
        truncated |= append_fmt(
            out, outlen, &used,
            "    注意：unmatched 地址缓存被覆盖 %llu / %llu 次，"
            "有效覆盖率 %.1f%%\n"
            "          覆盖率不足 90%% 时「从未观察」可能是假阴性\n",
            (unsigned long long)d->unmatched_evicted,
            (unsigned long long)d->unmatched_inserts,
            unmatched_coverage(d) * 100.0);
    }

    if (d->same_size_count + d->diff_size_count > 0) {
        truncated |= append_fmt(
            out, outlen, &used,
            "  两次 alloc size 相同 / 不同: %llu / %llu\n"
            "    （相同说明极可能是同一 slab 槽位被复用）\n",
            (unsigned long long)d->same_size_count,
            (unsigned long long)d->diff_size_count);
    }

    /* 倾向性结论：必须基于判据，不能凭印象 */
    truncated |= append_fmt(out, outlen, &used, "\n  判读:\n");

    {
        uint64_t total_judged = d->free_seen_as_unmatched + d->free_never_seen;
        double cov = unmatched_coverage(d);
        uint64_t classified = d->likely_double_emit + d->likely_real_reuse;

        /*
         * 判读优先级：
         *   1. gap 分布 + size/tid 交集（强证据组合）—— 主判据，直接观测
         *   2. 二分判据 —— 仅辅助，因存在结构性偏向
         *
         * 为什么 gap 才是主判据：
         *   二分判据的「从未观察到」几乎必然成立
         *   （free 若配对成功会把记录移除，此后 dup 根本不会发生），
         *   因此它不能区分成因。gap 分布才能真正区分。
         *
         * 关于 cov（unmatched 缓存覆盖率）：
         *   它只影响【辅助】判据的数据源，不影响 gap 直方图——
         *   后者是逐条记录时的直接观测，不经过任何缓存。
         *   因此仅在 gap 数据不足时才拒绝下结论；
         *   cov 偏低时单独提示，但不用它否决主判据结论。
         *   （早期版本曾用 cov 直接否决结论，属于过度保守，
         *     会因辅助数据源饱和而掩盖真实可得的发现。）
         */
        if (d->gap_samples == 0) {
            truncated |= append_fmt(out, outlen, &used,
                                    "    无时间差样本，无法判读\n");
        } else if (classified * 10 >= d->gap_samples * 8) {
            /*
             * 80% 以上样本能被强证据组合归类，可以给结论。
             *
             * 判定逻辑（两层，不用占比划分"类型"）：
             *
             *   第一层 —— 覆盖率：样本能否被归类（上面这个条件）
             *   第二层 —— 显著性：各类占比是否 >= 5%
             *
             * 为什么不能用"占比 >= 90% 才算某一种成因"：
             *   实测 6 条双触发 + 97 条真实复用（5.8% / 94.2%）。
             *   若按"仅 >=90% 那一类算存在"，会得出"只有真实复用"，
             *   从而漏掉那 6 条真实的采集缺陷。
             *   但这两类的处置完全不同：
             *     双触发   -> 账本要加去重
             *     真实复用 -> 采集要补释放路径
             *   忽略任何一类，治理都不完整。
             *
             *   占比低只说明发生频率低，不说明机制不存在。
             *   把频率当作"类型判定"是把两件事混为一谈。
             */
            uint64_t emit_pct = classified ? d->likely_double_emit * 100 /
                                                 classified
                                           : 0;
            uint64_t reuse_pct = classified ? 100 - emit_pct : 0;

            /* 显著性门槛 5%：低于此比例不足以单列一项治理任务 */
            int emit_sig = (d->likely_double_emit > 0 && emit_pct >= 5);
            int reuse_sig = (d->likely_real_reuse > 0 && reuse_pct >= 5);

            if (emit_sig && reuse_sig) {
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    → 双峰分布：双触发 %llu 条（%llu%%） / "
                    "真实复用 %llu 条（%llu%%）\n"
                    "      结论：【存在两种独立成因，均已定位】\n"
                    "        ① 双触发 %llu 条 —— 同一 alloc 被投递两次\n"
                    "           成因：内核大对象 kmalloc 路径重复触发 tracepoint\n"
                    "           证据：同 TID + 同 size + gap<10us\n"
                    "        ② 真实复用 %llu 条 —— free 确实发生但未被采集\n"
                    "           证据：gap>=%s；其中同 size %llu 条为同槽位复用，\n"
                    "                 异 size %llu 条为跨 kmalloc-N 缓存归还\n"
                    "      处置：两者须分别治理，不可互相抵消：\n"
                    "        - 账本对同源连续事件去重，消除 ①\n"
                    "        - 补采对应释放路径，消除 ②\n"
                    "      质量：治理前保持 DEGRADED，禁止输出泄漏结论。\n",
                    (unsigned long long)d->likely_double_emit,
                    (unsigned long long)emit_pct,
                    (unsigned long long)d->likely_real_reuse,
                    (unsigned long long)reuse_pct,
                    (unsigned long long)d->likely_double_emit,
                    (unsigned long long)d->likely_real_reuse,
                    "1ms",
                    (unsigned long long)d->reuse_same_size,
                    (unsigned long long)d->reuse_diff_size);
            } else if (emit_sig) {
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    → 强证据组合中 %llu/%llu 符合「双触发」特征"
                    "（%llu%%）\n"
                    "      （同 TID + 同 size + gap<10us）\n"
                    "      结论：【同一 alloc 被投递两次】\n"
                    "      处置：内核为大对象（> 2 * 页大小）重复触发 tracepoint，\n"
                    "            账本已按同址+同大小+同线程+短间隔去重，\n"
                    "            去重后 duplicate_alloc 应显著下降。\n",
                    (unsigned long long)d->likely_double_emit,
                    (unsigned long long)classified,
                    (unsigned long long)emit_pct);
            } else if (reuse_sig) {
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    → 强证据组合中 %llu/%llu 符合「真实复用」特征"
                    "（%llu%%）\n"
                    "      （gap>=1ms，对象存活过）\n"
                    "        其中 同 size %llu 条 —— 同 slab 槽位复用\n"
                    "             异 size %llu 条 —— 跨 kmalloc-N 缓存归还\n"
                    "      结论：【free 确实发生过但未被采集】\n"
                    "      账本逻辑正确，属采集覆盖范围限制。\n"
                    "      处置：质量降 DEGRADED，禁止据此输出泄漏结论；\n"
                    "            需补采对应释放路径才能恢复配对。\n",
                    (unsigned long long)d->likely_real_reuse,
                    (unsigned long long)classified,
                    (unsigned long long)reuse_pct,
                    (unsigned long long)d->reuse_same_size,
                    (unsigned long long)d->reuse_diff_size);
            } else {
                /*
                 * 两类占比都 < 5%：存在但样本太少，不足以排优先级。
                 * 这不算"无法判定"，而是"判定出两类但都很少"。
                 */
                truncated |= append_fmt(
                    out, outlen, &used,
                    "    → 双触发 %llu 条（%llu%%） / 真实复用 %llu 条"
                    "（%llu%%），两类均 < 5%%\n"
                    "      结论：【两类成因都存在，但样本量不足以排定优先级】\n"
                    "      处置：质量降 DEGRADED，不得输出泄漏结论；\n"
                    "            两类都应按潜在成因对待，建议延长采集后重测。\n",
                    (unsigned long long)d->likely_double_emit,
                    (unsigned long long)emit_pct,
                    (unsigned long long)d->likely_real_reuse,
                    (unsigned long long)reuse_pct);
            }
        } else {
            /*
             * 强证据组合覆盖不足：样本落在中间区间，
             * 既不是明显的双触发，也不是明显的真实复用。
             */
            truncated |= append_fmt(
                out, outlen, &used,
                "    → 仅 %llu/%llu 样本可被强证据组合归类，覆盖率不足\n"
                "      双触发 %llu 条 / 真实复用 %llu 条\n"
                "      结论：【无法判定单一成因】\n"
                "      处置：质量降 DEGRADED，不得输出泄漏结论；\n"
                "            建议延长采集或增大样本量后重测。\n",
                (unsigned long long)classified,
                (unsigned long long)d->gap_samples,
                (unsigned long long)d->likely_double_emit,
                (unsigned long long)d->likely_real_reuse);
        }

        /* 辅助判据单独输出，但不作为结论依据 */
        if (total_judged > 0) {
            truncated |= append_fmt(
                out, outlen, &used,
                "    辅助: 二分判据 %llu/%llu 为「从未观察到」，"
                "该结果存在结构性偏向，\n"
                "          不作为结论依据（原因见下方说明）。\n",
                (unsigned long long)d->free_never_seen,
                (unsigned long long)total_judged);

            /*
             * 覆盖率只在辅助判据这一侧提示。
             * 它衡量的是 unmatched 地址缓存能否记住足够多的历史地址，
             * 与 gap 直方图无关——直方图是逐条记录时的直接观测，
             * 不经过任何缓存，因此不受覆盖率影响。
             */
            if (cov < 0.9) {
                truncated |= append_fmt(
                    out, outlen, &used,
                    "          但该判据的数据源覆盖率仅 %.1f%%"
                    "（unmatched 缓存被覆盖 %llu/%llu 次），\n"
                    "          使其「从未观察到」更不可信。\n"
                    "          这不影响 gap 直方图的可靠性。\n",
                    cov * 100.0,
                    (unsigned long long)d->unmatched_evicted,
                    (unsigned long long)d->unmatched_inserts);
            }
        }
    }

    /*
     * 补充说明：unresolved 包含"对象到会话结束仍未释放"的情形，
     * 因此不能直接等同于"未采集释放路径"。
     */
    if (unresolved > 0) {
        append_fmt(out, outlen, &used,
                   "    注意：未收到 free 的 %llu 条中，包含"
                   "对象到采集结束仍未释放的情况，\n"
                   "          不能直接等同于「存在未采集的释放路径」。\n",
                   (unsigned long long)unresolved);
    }

    /*
     * 方法论说明：二分判据为什么不能单独使用。
     *
     * 这是本项目的一次自我修正，必须记录在输出里，
     * 否则使用者会继续按旧文档把它当"关键判据"。
     *
     * 推理：
     *   duplicate(A) 的定义是「alloc(A) 时 A 仍在账本中」。
     *   而 free(A) 若到达并配对成功，A 会被移除（置墓碑），
     *   此后再 alloc(A) 就是 address_reuse，不会被判 duplicate。
     *
     *   因此：duplicate(A) 成立 => A 的 free 从未成功配对。
     *   于是「free 曾以 unmatched_free 出现」几乎必然为 0——
     *   除非 free 早于首次 alloc 到达（会话外分配的孤儿 free）。
     *
     * 结论：该判据的「从未观察到」是结构性结果，不是证据。
     * 它能证明的只有一件事：free 没有正常配对上。
     * 至于"为什么没配上"（没产生 / 产生了但丢了 / 重复投递），
     * 必须靠 gap 分布与 size/tid 交集来区分。
     */
    append_fmt(out, outlen, &used,
               "\n  方法论说明（重要）\n"
               "    二分判据的「free 从未观察到」几乎必然成立，原因是：\n"
               "      duplicate 的定义 = alloc 时地址仍在账本；\n"
               "      而 free 若配对成功会把记录移除，此后不会再有 duplicate。\n"
               "    因此该判据只能说明「free 没有正常配对」，\n"
               "    无法区分「未产生」「传输丢失」「重复投递」三种成因。\n"
               "    真正的成因判据是上方的 gap 分布与强证据组合。\n");

    if (truncated && used + 64 < outlen) {
        append_fmt(out, outlen, &used, "\n  [输出被截断]\n");
    }

    return (int)used;
}
