/*
 * fingerprint.c - 按调用路径聚合实现
 *
 * 设计依据：设计文档 V1.1 §11
 *
 * 数据结构
 * ========
 * 开放寻址哈希，key = stack_id（int32）。
 * stack_id 本身就是内核栈的哈希值，分布均匀，不需要额外扰动。
 *
 * 为什么用 -1 作为独立键：未获取栈的事件必须能单独统计，
 * 否则"无栈的那部分对象"会消失在总数里，使用者会误以为
 * 全部对象都有归属路径。
 */
#include "fingerprint.h"

#include <stdlib.h>
#include <string.h>

#include "common.h"

static uint32_t stack_hash(int32_t stack_id)
{
    /* 简单混合，避免连续 stack_id 造成聚集 */
    uint32_t x = (uint32_t)stack_id;

    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

static size_t next_pow2(size_t v)
{
    size_t p = 1;

    while (p < v) {
        if (p > ((size_t)-1) / 2)
            return 0;
        p <<= 1;
    }
    return p;
}

/*
 * 槽位扩容：容量翻倍并重新插入全部有效槽位。
 *
 * 为什么必须扩容而不是拒绝新路径：
 *   指纹统计是热点列表的唯一数据来源。一旦停止记录新路径，
 *   报告里的“指纹总数”看起来正常，实际却漏掉了后续所有分配。
 *   宁可多占几百 KB，也不能静默丢数据。
 *
 * 返回 0 成功，-1 表示已到槽位上限或内存不足。
 */
static int grow(struct fingerprint_set *fs)
{
    struct fingerprint_stat *new_slots;
    size_t new_cap;
    size_t i;

    if (!fs || fs->capacity >= KM_FP_MAX_SLOTS)
        return -1;

    new_cap = fs->capacity * 2;
    if (new_cap > KM_FP_MAX_SLOTS)
        new_cap = KM_FP_MAX_SLOTS;

    new_slots = calloc(new_cap, sizeof(*new_slots));
    if (!new_slots)
        return -1;

    for (i = 0; i < fs->capacity; i++) {
        struct fingerprint_stat *s = &fs->slots[i];
        size_t idx;

        if (!s->valid)
            continue;

        idx = stack_hash(s->stack_id) & (new_cap - 1);
        while (new_slots[idx].valid)
            idx = (idx + 1) & (new_cap - 1);

        new_slots[idx] = *s;
    }

    free(fs->slots);
    fs->slots = new_slots;
    fs->capacity = new_cap;
    return 0;
}

/*
 * 查找或创建槽位；返回 NULL 表示已到路径上限（计入 overflow）。
 *
 * 关键顺序：先查找、后扩容。
 * 已存在的路径必须无条件累加，不受装载因子影响——这正是旧实现的缺陷。
 */
static struct fingerprint_stat *find_or_create(struct fingerprint_set *fs,
                                                int32_t stack_id)
{
    size_t idx;
    size_t probe;

    if (!fs || fs->capacity == 0)
        return NULL;

retry:
    idx = stack_hash(stack_id) & (fs->capacity - 1);

    for (probe = 0; probe < fs->capacity; probe++) {
        struct fingerprint_stat *s = &fs->slots[idx];

        if (!s->valid) {
            /*
             * 路径数达到上限：拒绝新路径。
             * 已有路径在上面的循环里已经命中并返回，不受此限制影响。
             */
            if (fs->used >= KM_FP_MAX) {
                fs->overflow++;
                return NULL;
            }

            /*
             * 只有确实要新建槽位时才考虑扩容。
             * 装载因子 0.75 以内直接使用；超过则扩容后重新探测。
             */
            if (fs->used * 4 >= fs->capacity * 3) {
                if (grow(fs) == 0)
                    goto retry;

                fs->overflow++;
                return NULL;
            }

            memset(s, 0, sizeof(*s));
            s->valid = 1;
            s->stack_id = stack_id;
            fs->used++;
            return s;
        }

        if (s->stack_id == stack_id)
            return s;

        idx = (idx + 1) & (fs->capacity - 1);
    }

    /* 理论上不可达：装载因子上限保证一定存在空槽 */
    fs->overflow++;
    return NULL;
}

static struct fingerprint_stat *find_existing(const struct fingerprint_set *fs,
                                              int32_t stack_id)
{
    size_t idx;
    size_t probe;

    if (!fs || fs->capacity == 0)
        return NULL;

    idx = stack_hash(stack_id) & (fs->capacity - 1);

    for (probe = 0; probe < fs->capacity; probe++) {
        struct fingerprint_stat *s = &fs->slots[idx];

        if (!s->valid)
            return NULL;
        if (s->stack_id == stack_id)
            return s;
        idx = (idx + 1) & (fs->capacity - 1);
    }
    return NULL;
}

int fingerprint_init(struct fingerprint_set **out, size_t initial_capacity)
{
    struct fingerprint_set *fs;
    size_t cap;

    if (!out)
        return -1;

    *out = NULL;

    /*
     * 默认 1024 槽位（约 80 KB）：常见会话的路径数远小于此，
     * 超过时由 grow() 按需翻倍，不需要调用方预估。
     */
    cap = next_pow2(initial_capacity ? initial_capacity : 1024);
    if (cap == 0)
        return -1;
    if (cap > KM_FP_MAX_SLOTS)
        cap = KM_FP_MAX_SLOTS;

    fs = calloc(1, sizeof(*fs));
    if (!fs)
        return -1;

    fs->slots = calloc(cap, sizeof(*fs->slots));
    if (!fs->slots) {
        free(fs);
        return -1;
    }

    fs->capacity = cap;
    *out = fs;
    return 0;
}

void fingerprint_destroy(struct fingerprint_set *fs)
{
    if (!fs)
        return;
    free(fs->slots);
    free(fs);
}

void fingerprint_on_alloc(struct fingerprint_set *fs,
                          const struct km_mem_event *ev, uint64_t size)
{
    struct fingerprint_stat *s;

    if (!fs || !ev)
        return;

    s = find_or_create(fs, ev->stack_id);
    if (!s)
        return;

    s->alloc_count++;
    s->active_object_count++;
    s->active_bytes += size;
    s->total_allocated_bytes += size;

    if (s->first_seen_ns == 0 || ev->timestamp_ns < s->first_seen_ns)
        s->first_seen_ns = ev->timestamp_ns;
    if (ev->timestamp_ns > s->last_seen_ns)
        s->last_seen_ns = ev->timestamp_ns;

    if (size > s->max_object_size)
        s->max_object_size = size;
}

void fingerprint_on_free(struct fingerprint_set *fs, int32_t stack_id,
                         uint64_t size, uint64_t timestamp_ns)
{
    struct fingerprint_stat *s;

    if (!fs)
        return;

    s = find_existing(fs, stack_id);
    if (!s) {
        /*
         * 该栈没有分配记录：可能是 free 匹配了会话外对象。
         * 不创建新槽位——那会让"只有释放没有分配"的栈
         * 出现在热点列表里，误导使用者。
         */
        return;
    }

    s->free_count++;
    s->total_freed_bytes += size;

    /*
     * 防御：active_object_count 与 active_bytes 不能下溢。
     * 正常情况下调用方只会对已入账对象调用本函数，
     * 但若上层逻辑变化，这里必须保护而不是产生巨大无符号值。
     */
    if (s->active_object_count > 0)
        s->active_object_count--;
    if (s->active_bytes >= size)
        s->active_bytes -= size;
    else
        s->active_bytes = 0;

    if (timestamp_ns > s->last_seen_ns)
        s->last_seen_ns = timestamp_ns;
}

/* 排序用的临时结构：只保存指针，避免拷贝整个 stat */
static int cmp_by_bytes_desc(const void *a, const void *b)
{
    const struct fingerprint_stat *x = *(const struct fingerprint_stat *const *)a;
    const struct fingerprint_stat *y = *(const struct fingerprint_stat *const *)b;

    if (x->active_bytes > y->active_bytes)
        return -1;
    if (x->active_bytes < y->active_bytes)
        return 1;
    /* 字节相同时按对象数降序，保证输出稳定 */
    if (x->active_object_count > y->active_object_count)
        return -1;
    if (x->active_object_count < y->active_object_count)
        return 1;
    return 0;
}

size_t fingerprint_top_by_bytes(const struct fingerprint_set *fs,
                                struct fingerprint_stat *out, size_t n)
{
    const struct fingerprint_stat **ptrs;
    size_t i;
    size_t count = 0;
    size_t written;

    if (!fs || !out || n == 0)
        return 0;

    ptrs = calloc(fs->used ? fs->used : 1, sizeof(*ptrs));
    if (!ptrs)
        return 0;

    for (i = 0; i < fs->capacity; i++) {
        if (fs->slots[i].valid)
            ptrs[count++] = &fs->slots[i];
    }

    qsort(ptrs, count, sizeof(*ptrs), cmp_by_bytes_desc);

    written = (count < n) ? count : n;
    for (i = 0; i < written; i++)
        out[i] = *ptrs[i];

    free(ptrs);
    return written;
}

void fingerprint_totals(const struct fingerprint_set *fs, uint64_t *objects,
                        uint64_t *bytes)
{
    size_t i;
    uint64_t o = 0;
    uint64_t b = 0;

    if (objects)
        *objects = 0;
    if (bytes)
        *bytes = 0;

    if (!fs)
        return;

    for (i = 0; i < fs->capacity; i++) {
        if (!fs->slots[i].valid)
            continue;
        o += fs->slots[i].active_object_count;
        b += fs->slots[i].active_bytes;
    }

    if (objects)
        *objects = o;
    if (bytes)
        *bytes = b;
}

size_t fingerprint_memory_bytes(const struct fingerprint_set *fs)
{
    if (!fs)
        return 0;
    return sizeof(*fs) + fs->capacity * sizeof(struct fingerprint_stat);
}

void fingerprint_window_tick(struct fingerprint_set *fs, uint64_t window_index)
{
    size_t i;

    if (!fs)
        return;

    for (i = 0; i < fs->capacity; i++) {
        struct fingerprint_stat *s = &fs->slots[i];

        if (!s->valid)
            continue;

        /*
         * 首次见到：记住起始窗口与当时的活动字节。
         * 注意"首次被 tick 看到"可能晚于首次分配——
         * 那些分配发生在第一个窗口内，起始值就取窗口末尾值，
         * 因此该指纹的 window_growth 会偏小（少算了窗口内早期部分）。
         * 这是有界的近似，报告里用 has_window_growth 标注可用性，
         * 不给使用者一个看起来精确实则不可靠的数字。
         */
        if (!s->has_window_snapshot) {
            s->has_window_snapshot = 1;
            s->first_window_index = window_index;
            s->first_window_bytes = s->active_bytes;
        }

        s->last_window_index = window_index;
        s->last_window_bytes = s->active_bytes;
    }
}

int fingerprint_window_growth(const struct fingerprint_set *fs,
                              int32_t stack_id, int64_t *growth, int *has)
{
    size_t i;

    if (growth)
        *growth = 0;
    if (has)
        *has = 0;

    if (!fs)
        return -1;

    /*
     * 线性扫描而不是走哈希：查找路径需要非 const 的 find_existing，
     * 而本函数是只读语义。调用次数等于输出的指纹数（≤10），
     * 每次最多 8192 槽位，总计可忽略。
     */
    for (i = 0; i < fs->capacity; i++) {
        const struct fingerprint_stat *s = &fs->slots[i];
        int64_t delta;

        if (!s->valid || s->stack_id != stack_id)
            continue;

        /*
         * 至少在两个不同窗口被观测到，增长才有定义。
         * 只有一个观测点时，那段时间内的变化没有第二个采样点，
         * 任何数字都是编的——此时 has 保持 0。
         */
        if (s->has_window_snapshot && s->last_window_index >
                                          s->first_window_index) {
            delta = (int64_t)s->last_window_bytes -
                    (int64_t)s->first_window_bytes;

            if (growth)
                *growth = delta;
            if (has)
                *has = 1;
        }
        return 0;
    }

    return -1;
}
