/*
 * ledger.c - Object Ledger 实现
 *
 * 设计依据：设计文档 V1.1 §10（各小节逐条对应）、§20.2（12 个必测用例）
 *
 * 数据结构选择说明
 * ================
 * 活动对象表使用"开放寻址 + 线性探测"的哈希表：
 *   - 相比链式哈希，内存连续、无额外指针开销，容量固定后内存完全不增长；
 *   - 删除需要"墓碑"标记，否则探测链会断开；
 *   - 负载因子超过阈值时扩容，扩容上限受 max_capacity 约束。
 *
 * 地址复用检测使用"直接映射缓存"（freed cache）：
 *   - 索引 = address % cache_size，只记录该槽位最近一次被释放的地址；
 *   - 命中且地址相同 => 确信是复用（无假阳性）；
 *   - 槽位被其他地址覆盖 => 漏检（有假阴性）；
 *   - 内存固定，绝不无界增长。
 *
 * 为什么不用 Bloom filter：
 *   Bloom filter 会产生假阳性（把"从未释放的地址"误判为"已释放过"），
 *   导致 address_reuse 计数虚高。账本异常计数必须可信，
 *   宁可漏检也不能误报，故选择无假阳性的直接映射。
 */
#include "ledger.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"

/*
 * 大对象重投递去重窗口默认值（纳秒）。
 * 依据：同一次分配的两条 tracepoint 之间只隔几条指令，
 * 实测间隔在微秒级；100us 留出余量覆盖采集开销与短暂抢占，
 * 同时远小于真实地址复用所需的"释放 + RCU 宽限期"（毫秒级）。
 */
#define KM_LEDGER_DOUBLE_EMIT_GAP_NS_DEFAULT 100000ULL

/* 槽位状态 */
enum slot_state {
    SLOT_EMPTY = 0,
    SLOT_ACTIVE = 1,
    SLOT_TOMBSTONE = 2
};

struct ledger_slot {
    struct km_allocation_record rec;
    uint8_t state;
};

struct km_ledger {
    struct ledger_slot *slots;
    size_t capacity;      /* 槽位总数（2 的幂） */
    size_t max_capacity;
    size_t used;          /* ACTIVE 数量 */
    size_t tombstones;    /* 墓碑数量，用于判断是否需要重建 */

    /*
     * 近期释放地址缓存：直接映射，固定大小。
     * 值为 0 表示该槽位有效记录为空（内核对象地址不会是 0）。
     */
    uint64_t *freed_cache;
    size_t freed_cache_size;

    /* 重复分配诊断（默认关闭，不产生额外开销） */
    struct km_ledger_diag *diag;

    /*
     * 大对象 alloc 事件重投递去重（见 ledger.h 的 double_emit_dropped）。
     *   double_emit_gap_ns   : 0 表示关闭去重
     *   double_emit_min_size : 大对象下限，= 2 * 页大小（KMALLOC_MAX_CACHE_SIZE）
     */
    uint64_t double_emit_gap_ns;
    uint64_t double_emit_min_size;

    struct km_ledger_stats stats;
};

/* ------------------------------------------------------------------ */
/* 哈希与槽位定位                                                      */
/* ------------------------------------------------------------------ */

/*
 * 地址哈希。内核对象地址通常 8 或 16 字节对齐，
 * 直接使用低位会严重聚集，因此先做一次乘法扰动。
 */
static uint64_t hash_address(uint64_t addr)
{
    addr ^= addr >> 33;
    addr *= 0xff51afd7ed558ccdULL;
    addr ^= addr >> 33;
    addr *= 0xc4ceb9fe1a85ec53ULL;
    addr ^= addr >> 33;
    return addr;
}

static size_t slot_index(uint64_t hash, size_t capacity)
{
    /* capacity 恒为 2 的幂，可用掩码代替取模 */
    return (size_t)(hash & (uint64_t)(capacity - 1));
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
 * 查找地址。找到返回槽位索引，未找到返回 SIZE_MAX。
 * out_empty_hint 返回探测链上第一个可插入位置（EMPTY 或 TOMBSTONE）。
 */
static size_t find_slot(struct km_ledger *l, uint64_t address,
                        size_t *out_empty_hint)
{
    uint64_t h = hash_address(address);
    size_t idx = slot_index(h, l->capacity);
    size_t first_free = (size_t)-1;
    size_t probe;

    for (probe = 0; probe < l->capacity; probe++) {
        struct ledger_slot *s = &l->slots[idx];

        if (s->state == SLOT_EMPTY) {
            if (out_empty_hint)
                *out_empty_hint =
                    (first_free != (size_t)-1) ? first_free : idx;
            return (size_t)-1;
        }

        if (s->state == SLOT_ACTIVE && s->rec.address == address) {
            if (out_empty_hint)
                *out_empty_hint = idx;
            return idx;
        }

        if (s->state == SLOT_TOMBSTONE && first_free == (size_t)-1)
            first_free = idx;

        idx = (idx + 1) & (l->capacity - 1);
    }

    if (out_empty_hint)
        *out_empty_hint = first_free;
    return (size_t)-1;
}

/* ------------------------------------------------------------------ */
/* 扩容与重建                                                          */
/* ------------------------------------------------------------------ */

/*
 * 重建表：把现有 ACTIVE 记录迁移到 new_capacity 的新表。
 * 用于扩容与墓碑过多时的清理。
 */
static int rehash(struct km_ledger *l, size_t new_capacity)
{
    struct ledger_slot *old = l->slots;
    size_t old_capacity = l->capacity;
    size_t old_used = l->used;
    size_t old_tombstones = l->tombstones;
    struct ledger_slot *fresh;
    size_t i;

    fresh = calloc(new_capacity, sizeof(*fresh));
    if (!fresh)
        return -1;

    l->slots = fresh;
    l->capacity = new_capacity;
    l->used = 0;
    l->tombstones = 0;

    for (i = 0; i < old_capacity; i++) {
        size_t hint = (size_t)-1;
        size_t idx;

        if (old[i].state != SLOT_ACTIVE)
            continue;

        idx = find_slot(l, old[i].rec.address, &hint);
        (void)idx;

        if (hint == (size_t)-1) {
            /*
             * 理论上不可达（新表容量不小于旧表）。
             * 若发生，必须完整回滚，否则 used/tombstones 会与
             * slots 内容不一致，后续插入判断将永久错乱。
             */
            free(fresh);
            l->slots = old;
            l->capacity = old_capacity;
            l->used = old_used;
            l->tombstones = old_tombstones;
            return -1;
        }

        l->slots[hint].rec = old[i].rec;
        l->slots[hint].state = SLOT_ACTIVE;
        l->used++;
    }

    free(old);

    /*
     * 关键：统计快照中的 capacity 必须与真实容量保持同步。
     * 漏掉这一步会导致 ledger_get_stats() 永远返回初始容量，
     * 使"是否已扩容""是否已达上限"等判读全部失真。
     */
    l->stats.capacity = l->capacity;

    return 0;
}

/* 按需扩容。返回 0 表示可以插入，负值表示已到上限。 */
static int ensure_capacity(struct km_ledger *l)
{
    size_t load_limit = l->capacity * KM_LEDGER_LOAD_NUM / KM_LEDGER_LOAD_DEN;

    if (l->used + l->tombstones < load_limit)
        return 0;

    /*
     * 第一步：只有在【墓碑占多数】时才做原地清理。
     * 若 used 本身已接近负载上限，清理无效（used 不变），
     * 必须直接扩容，否则会白做一次 O(n) 重建。
     */
    if (l->tombstones > 0 && l->used * 2 < l->capacity) {
        if (rehash(l, l->capacity) == 0) {
            /*
             * 清理后契约仍然满足才可直接返回；
             * 否则继续走扩容路径。
             */
            if (l->used < load_limit)
                return 0;
        }
    }

    if (l->capacity >= l->max_capacity)
        return -1;

    {
        size_t new_capacity = l->capacity * 2;

        if (new_capacity > l->max_capacity)
            new_capacity = l->max_capacity;

        /* new_capacity 与当前相同说明已到上限，不必重建 */
        if (new_capacity == l->capacity)
            return -1;

        if (rehash(l, new_capacity) != 0)
            return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 地址复用缓存                                                        */
/* ------------------------------------------------------------------ */

static void freed_cache_put(struct km_ledger *l, uint64_t address)
{
    if (!l->freed_cache || address == 0)
        return;
    l->freed_cache[address % l->freed_cache_size] = address;
}

/*
 * 检测复用。返回 1 表示确信该地址近期被释放过。
 * 命中后清除该条目，避免同一次释放被重复计为多次复用。
 */
static int freed_cache_take(struct km_ledger *l, uint64_t address)
{
    size_t idx;

    if (!l->freed_cache || address == 0)
        return 0;

    idx = (size_t)(address % l->freed_cache_size);
    if (l->freed_cache[idx] == address) {
        l->freed_cache[idx] = 0;
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 生命周期                                                           */
/* ------------------------------------------------------------------ */

int ledger_init(struct km_ledger **out, size_t initial_capacity,
                size_t max_capacity)
{
    struct km_ledger *l;
    size_t cap;
    size_t maxcap;

    if (!out)
        return -KM_ERR_INVALID_ARG;

    *out = NULL;

    cap = initial_capacity ? initial_capacity : KM_LEDGER_DEFAULT_CAPACITY;
    maxcap = max_capacity ? max_capacity : KM_LEDGER_DEFAULT_MAX_CAPACITY;

    cap = next_pow2(cap);
    maxcap = next_pow2(maxcap);
    if (cap == 0 || maxcap == 0)
        return -KM_ERR_INVALID_ARG;
    if (cap > maxcap)
        cap = maxcap;

    l = calloc(1, sizeof(*l));
    if (!l)
        return -KM_ERR_NOMEM;

    l->slots = calloc(cap, sizeof(*l->slots));
    if (!l->slots) {
        free(l);
        return -KM_ERR_NOMEM;
    }

    l->freed_cache = calloc(KM_LEDGER_FREED_CACHE, sizeof(*l->freed_cache));
    if (!l->freed_cache) {
        free(l->slots);
        free(l);
        return -KM_ERR_NOMEM;
    }

    l->capacity = cap;
    l->max_capacity = maxcap;
    l->freed_cache_size = KM_LEDGER_FREED_CACHE;

    l->stats.capacity = cap;
    l->stats.max_capacity = maxcap;

    /*
     * 大对象重投递去重默认开启。
     * 上限用内核的 KMALLOC_MAX_CACHE_SIZE = 2 * 页大小 推导，
     * 不写死 8192：不同页大小的架构（如 64K 页）上限不同。
     */
    l->double_emit_gap_ns = KM_LEDGER_DOUBLE_EMIT_GAP_NS_DEFAULT;
    {
        long page_size = sysconf(_SC_PAGESIZE);

        l->double_emit_min_size =
            page_size > 0 ? (uint64_t)page_size * 2 : 8192;
    }

    *out = l;
    return KM_OK;
}

void ledger_destroy(struct km_ledger *l)
{
    if (!l)
        return;
    free(l->diag);
    free(l->slots);
    free(l->freed_cache);
    free(l);
}

void ledger_enable_diag(struct km_ledger *l, int enable)
{
    if (!l)
        return;

    if (!enable) {
        free(l->diag);
        l->diag = NULL;
        return;
    }

    if (l->diag)
        return;

    l->diag = malloc(sizeof(*l->diag));
    if (!l->diag)
        return;

    diag_init(l->diag, 1);
}

struct km_ledger_diag *ledger_diag(struct km_ledger *l)
{
    return l ? l->diag : NULL;
}

void ledger_set_double_emit_dedup(struct km_ledger *l, uint64_t gap_ns)
{
    if (!l)
        return;
    l->double_emit_gap_ns = gap_ns;
}

/* ------------------------------------------------------------------ */
/* alloc 处理（§10.3）                                                 */
/* ------------------------------------------------------------------ */

static int handle_alloc(struct km_ledger *l, const struct km_mem_event *ev,
                        int *dedup)
{
    struct ledger_slot *s;
    size_t hint = (size_t)-1;
    size_t idx;

    if (dedup)
        *dedup = 0;

    l->stats.alloc_events++;

    if (ev->size == 0)
        l->stats.zero_size_alloc++;

    /*
     * §10.3 第 2-4 步：查询地址是否已有活动记录。
     * 已存在时增加 duplicate_alloc，且【禁止静默覆盖】。
     */
    idx = find_slot(l, ev->address, &hint);
    if (idx != (size_t)-1) {
        /*
         * 大对象 alloc 事件重投递去重。
         *
         * 内核 __do_kmalloc_node() 对 size > KMALLOC_MAX_CACHE_SIZE
         * （2 * 页大小）的分配调用 __kmalloc_large_node_noprof()，
         * 后者自己触发一次 trace_kmalloc，外层返回后再触发一次，
         * 于是同一次分配产生两条同址、同大小、同线程、间隔极短的事件。
         * 同一虚拟地址在第一条记录仍活动时不可能被再次分配出去，
         * 因此第二条必定是同一次分配的重投递，不是真实重复分配。
         *
         * 只对大于 2 * 页大小的事件生效：小对象走 slab 缓存，只触发
         * 一次 tracepoint；真实的大对象地址复用必须先经过释放，
         * 间隔远大于去重窗口，不会被误吞。
         */
        {
            const struct km_allocation_record *rec = &l->slots[idx].rec;

            if (l->double_emit_gap_ns > 0 &&
                rec->size == ev->size &&
                rec->size > l->double_emit_min_size &&
                rec->alloc_pid == ev->pid &&
                rec->alloc_tid == ev->tid &&
                ev->timestamp_ns >= rec->alloc_timestamp_ns &&
                ev->timestamp_ns - rec->alloc_timestamp_ns <=
                    l->double_emit_gap_ns) {
                l->stats.double_emit_dropped++;
                if (dedup)
                    *dedup = 1;
                return 0; /* 未入账，且不计入异常 */
            }
        }

        /*
         * 重复 alloc 的可能原因（§10.3）：
         *   - 事件乱序
         *   - free 事件丢失
         *   - 地址复用
         *   - 数据源语义问题
         * 不能归因为真实泄漏。
         *
         * 保留原记录（不覆盖），因为原记录包含"分配时上下文"，
         * 一旦覆盖就永久丢失，无法再还原。
         *
         * 注意：这里【不能】把 ev->size 计入 total_allocated_bytes。
         * 该字节数只统计真正进入账本的分配，否则会破坏不变式：
         *     active_bytes == total_allocated_bytes - total_freed_bytes
         */
        l->stats.duplicate_alloc++;

        /* 诊断模式：记录上下文并放入待查表，供后续定性 */
        if (l->diag)
            diag_record_duplicate(l->diag, &l->slots[idx].rec, ev);
        return 0; /* 未入账 */
    }

    if (ensure_capacity(l) != 0) {
        /*
         * 容量不足导致未插入：同样不计入 total_allocated_bytes，
         * 理由同 duplicate 分支。
         */
        l->stats.capacity_exceeded++;
        return 0; /* 未入账 */
    }

    /* 扩容会重建表，之前的 hint 已失效，必须重新定位 */
    idx = find_slot(l, ev->address, &hint);
    if (idx != (size_t)-1 || hint == (size_t)-1) {
        /* 扩容后仍冲突或表已满，属内部状态异常 */
        l->stats.capacity_exceeded++;
        return 0; /* 未入账 */
    }

    /* §10.5：释放后同址再分配属于新生命周期，计一次复用 */
    if (freed_cache_take(l, ev->address))
        l->stats.address_reuse++;

    s = &l->slots[hint];

    /*
     * 复用墓碑槽位时，必须递减墓碑计数，
     * 否则墓碑数虚高会提前触发扩容与无谓重建。
     */
    if (s->state == SLOT_TOMBSTONE) {
        if (l->tombstones > 0)
            l->tombstones--;
    }

    memset(&s->rec, 0, sizeof(s->rec));
    s->rec.address = ev->address;
    s->rec.size = ev->size;
    s->rec.alloc_timestamp_ns = ev->timestamp_ns;
    s->rec.stack_id = ev->stack_id;
    /*
     * §10.4 第 4 条：归属分析优先使用【分配时】的上下文。
     * 释放可能发生在完全不同的进程里。
     */
    s->rec.alloc_pid = ev->pid;
    s->rec.alloc_tid = ev->tid;
    s->rec.flags = ev->flags;
    s->state = SLOT_ACTIVE;
    l->used++;

    /* 仅在成功入账后累加，保证字节不变式成立 */
    l->stats.total_allocated_bytes += ev->size;

    l->stats.active_objects = l->used;
    l->stats.active_bytes += ev->size;

    if (l->stats.active_objects > l->stats.peak_active_objects)
        l->stats.peak_active_objects = l->stats.active_objects;
    if (l->stats.active_bytes > l->stats.peak_active_bytes)
        l->stats.peak_active_bytes = l->stats.active_bytes;

    return 1; /* 已入账 */
}

/*
 * 判断一条事件是否应当进入账本。
 *
 * 背景：补采 kmem_cache_free 会收到所有 slab cache 的释放事件
 * （dentry/inode/skb/task_struct 等），其中绝大多数与本项目无关。
 * 这些事件必须在【进入账本之前】被过滤掉，否则会：
 *   - 让 unmatched_free 从数千暴涨到十几万，失去诊断意义
 *   - 冲刷地址复用缓存，把真实的复用记录挤掉
 *   - 污染 free_events 等基础计数
 *
 * 过滤依据：账本中是否存在该地址的活动记录。
 * 命中 => 这是一次 kmalloc 对象的 cache_free 释放（正是要找的路径）
 * 未命中 => 无关 cache，直接丢弃并单独计数
 *
 * 该判定必须在 handle_free 之前完成，不能"先记账再判断"。
 */
int ledger_is_tracked_address(struct km_ledger *l, uint64_t address)
{
    size_t hint = (size_t)-1;

    if (!l || address == 0)
        return 0;

    return find_slot(l, address, &hint) != (size_t)-1 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* free 处理（§10.4）                                                  */
/* ------------------------------------------------------------------ */

static int handle_free(struct km_ledger *l, const struct km_mem_event *ev)
{
    size_t hint = (size_t)-1;
    size_t idx;

    l->stats.free_events++;

    /*
     * 诊断模式：无论该 free 能否匹配，都要检查它是否属于
     * 某个待查 duplicate。这是"事件重排"假说的核心证据来源——
     * 若 duplicate 之后收到了 free，说明 free 只是晚到。
     */
    if (l->diag)
        diag_on_free(l->diag, ev->address);

    idx = find_slot(l, ev->address, &hint);

    if (idx == (size_t)-1) {
        /*
         * §10.4 第 3 条：找不到活动记录时增加 unmatched_free。
         *
         * 常见原因：
         *   - alloc 事件丢失（Ring Buffer 或队列丢弃）
         *   - 采集开始时对象已存在（会话外分配）
         *   - 该对象由未采集的分配路径创建（如 kmem_cache_alloc）
         * 因此 unmatched_free 不能直接等同于"错误"，
         * 但它确实说明账本不完整。
         */
        l->stats.unmatched_free++;

        /*
         * 诊断：登记该地址，供后续判断某次 duplicate 的 free
         * 是否"被观察到但早到"。
         */
        if (l->diag)
            diag_on_unmatched_free(l->diag, ev->address);

        /*
         * 即使是未匹配的 free，也要登记到复用缓存：
         * 该地址确实被释放过，后续同址 alloc 视为新生命周期。
         */
        freed_cache_put(l, ev->address);
        return 0; /* 未配对 */
    }

    {
        struct ledger_slot *s = &l->slots[idx];

        /*
         * §10.4 第 5 条：free 事件若不含大小（我们的 kfree 路径必然如此），
         * 使用 alloc 记录中的大小统计释放量。
         */
        l->stats.total_freed_bytes += s->rec.size;

        /* 清理活动状态 */
        l->stats.active_bytes -= s->rec.size;
        l->used--;
        l->stats.active_objects = l->used;

        /*
         * 标记为墓碑而不是 EMPTY：开放寻址删除必须保留墓碑，
         * 否则同一探测链上后续的元素将无法被找到。
         */
        s->state = SLOT_TOMBSTONE;
        l->tombstones++;

        freed_cache_put(l, ev->address);
    }

    return 1; /* 已配对 */
}

/* ------------------------------------------------------------------ */
/* 对外接口                                                           */
/* ------------------------------------------------------------------ */

int ledger_process_event_full(struct km_ledger *l,
                              const struct km_mem_event *ev,
                              struct km_ledger_match *out)
{
    if (!l || !ev)
        return -KM_ERR_INVALID_ARG;

    if (out) {
        out->matched = 0;
        out->dedup = 0;
    }

    /*
     * 地址为 0 的事件不进入账本。
     * 但这类事件在采集层已被分类计数（null_addr_free / null_addr_alloc），
     * 这里再记一次 invalid_events 会造成重复计数。
     * 因此仅在账本被直接调用（绕过采集层）时才计。
     */
    if (ev->address == 0) {
        l->stats.invalid_events++;
        return KM_OK;
    }

    if (l->stats.first_event_ns == 0 || ev->timestamp_ns < l->stats.first_event_ns)
        l->stats.first_event_ns = ev->timestamp_ns;
    if (ev->timestamp_ns > l->stats.last_event_ns)
        l->stats.last_event_ns = ev->timestamp_ns;

    switch (ev->type) {
    case KM_MEM_EVENT_ALLOC: {
        int entered = handle_alloc(l, ev, out ? &out->dedup : NULL);

        if (out)
            out->matched = entered;
        break;
    }
    case KM_MEM_EVENT_FREE: {
        int paired;

        /*
         * 先探测是否命中，用于回填 matched（供按路径聚合使用），
         * 再交给 handle_free 完整处理。
         */
        {
            size_t hint = (size_t)-1;

            if (out) {
                out->matched =
                    (find_slot(l, ev->address, &hint) != (size_t)-1) ? 1 : 0;
            }
        }

        paired = handle_free(l, ev);

        /* 以 handle_free 的实际结果为准，覆盖上面的预探测 */
        if (out)
            out->matched = paired;
        break;
    }
    default:
        l->stats.invalid_events++;
        break;
    }

    return KM_OK;
}

int ledger_process_event(struct km_ledger *l, const struct km_mem_event *ev)
{
    return ledger_process_event_full(l, ev, NULL);
}

void ledger_get_stats(const struct km_ledger *l, struct km_ledger_stats *out)
{
    if (!l || !out)
        return;
    *out = l->stats;
}

const struct km_allocation_record *ledger_find(const struct km_ledger *l,
                                               uint64_t address)
{
    size_t hint = (size_t)-1;
    size_t idx;

    if (!l || address == 0)
        return NULL;

    idx = find_slot((struct km_ledger *)l, address, &hint);
    if (idx == (size_t)-1)
        return NULL;
    return &l->slots[idx].rec;
}

size_t ledger_memory_bytes(const struct km_ledger *l)
{
    if (!l)
        return 0;

    return sizeof(*l) + l->capacity * sizeof(struct ledger_slot) +
           l->freed_cache_size * sizeof(uint64_t);
}
