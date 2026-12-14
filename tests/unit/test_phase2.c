/*
 * test_phase2.c - 阶段 2 单元测试：Object Ledger
 *
 * 逐条覆盖设计文档 V1.1 §20.2「Ledger 必测用例」的 12 项：
 *   1. 单次 alloc + free
 *   2. 多次 alloc + free
 *   3. alloc 后长期不 free
 *   4. free 不存在的地址
 *   5. 同地址 alloc、free、再次 alloc
 *   6. 同地址重复 alloc 且没有中间 free
 *   7. alloc 丢失后收到 free
 *   8. free 丢失后收到同地址 alloc
 *   9. 事件队列满（在阶段 1 已覆盖，此处验证账本不受影响）
 *  10. 不同 PID 分配和释放
 *  11. 大小为 0 或异常地址
 *  12. 高频事件下哈希表扩容和内存上限
 *
 * 另外验证设计文档 §19.1 的"长时间运行内存有界"。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "ledger.h"
#include "ledger_diag.h"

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

#define CHECK_EQ_U64(actual, expected, msg)                           \
    do {                                                              \
        unsigned long long a_ = (unsigned long long)(actual);         \
        unsigned long long e_ = (unsigned long long)(expected);       \
        g_checks++;                                                   \
        if (a_ != e_) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu (%s:%d)\n", \
                    msg, e_, a_, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

static uint64_t g_ts = 1000;

static struct km_mem_event ev_alloc(uint64_t addr, uint64_t size)
{
    struct km_mem_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ns = g_ts++;
    ev.address = addr;
    ev.size = size;
    ev.stack_id = -1;
    ev.pid = 1000;
    ev.tid = 1000;
    ev.type = KM_MEM_EVENT_ALLOC;
    ev.flags = 0;
    return ev;
}

static struct km_mem_event ev_free(uint64_t addr)
{
    struct km_mem_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ns = g_ts++;
    ev.address = addr;
    ev.size = 0;
    ev.stack_id = -1;
    ev.pid = 1000;
    ev.tid = 1000;
    ev.type = KM_MEM_EVENT_FREE;
    ev.flags = KM_MEM_EVENT_F_SIZE_UNKNOWN;
    return ev;
}

static struct km_ledger *new_ledger(void)
{
    struct km_ledger *l = NULL;

    if (ledger_init(&l, 64, 1024) != 0)
        return NULL;
    return l;
}

/* ------------------------------------------------------------------ */
/* 用例 1：单次 alloc + free                                           */
/* ------------------------------------------------------------------ */
static void test_single_alloc_free(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a, f;

    printf("用例 1: 单次 alloc + free\n");
    CHECK(l != NULL, "账本初始化");

    a = ev_alloc(0x1000, 128);
    f = ev_free(0x1000);

    CHECK(ledger_process_event(l, &a) == KM_OK, "处理 alloc");
    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.alloc_events, 1, "alloc 计数");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象 1");
    CHECK_EQ_U64(st.active_bytes, 128, "活动字节 128");
    CHECK(ledger_find(l, 0x1000) != NULL, "记录存在");

    CHECK(ledger_process_event(l, &f) == KM_OK, "处理 free");
    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.free_events, 1, "free 计数");
    CHECK_EQ_U64(st.active_objects, 0, "活动对象 0");
    CHECK_EQ_U64(st.active_bytes, 0, "活动字节 0");
    CHECK_EQ_U64(st.unmatched_free, 0, "无未匹配 free");
    CHECK(ledger_find(l, 0x1000) == NULL, "记录已移除");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 2：多次 alloc + free                                           */
/* ------------------------------------------------------------------ */
static void test_multi_alloc_free(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    int i;

    printf("用例 2: 多次 alloc + free\n");
    CHECK(l != NULL, "账本初始化");

    for (i = 0; i < 100; i++) {
        struct km_mem_event a = ev_alloc(0x10000 + (uint64_t)i * 0x100, 64);

        ledger_process_event(l, &a);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 100, "活动对象 100");
    CHECK_EQ_U64(st.active_bytes, 6400, "活动字节 6400");
    CHECK_EQ_U64(st.total_allocated_bytes, 6400, "累计分配字节");

    /* 释放其中 40 个 */
    for (i = 0; i < 40; i++) {
        struct km_mem_event f = ev_free(0x10000 + (uint64_t)i * 0x100);

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 60, "释放后活动对象 60");
    CHECK_EQ_U64(st.active_bytes, 3840, "释放后活动字节 3840");
    CHECK_EQ_U64(st.total_freed_bytes, 2560, "累计释放字节");
    CHECK_EQ_U64(st.unmatched_free, 0, "无未匹配 free");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 3：alloc 后长期不 free                                         */
/* ------------------------------------------------------------------ */
static void test_alloc_never_freed(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a;

    printf("用例 3: alloc 后长期不 free\n");
    CHECK(l != NULL, "账本初始化");

    a = ev_alloc(0x2000, 4096);
    ledger_process_event(l, &a);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 1, "对象仍在账本中");
    CHECK_EQ_U64(st.active_bytes, 4096, "字节仍在账本中");
    CHECK_EQ_U64(st.unmatched_free, 0, "未匹配 free 为 0");

    /*
     * §10.7：会话结束时仍活动的对象，只能称为
     * "未观察到释放的对象"，不能称为泄漏。
     * 这里验证的是账本状态，不是泄漏判定。
     */
    CHECK(ledger_find(l, 0x2000) != NULL, "可查询到该活动记录");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 4：free 不存在的地址                                           */
/* ------------------------------------------------------------------ */
static void test_free_unknown_address(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event f;

    printf("用例 4: free 不存在的地址\n");
    CHECK(l != NULL, "账本初始化");

    f = ev_free(0xDEADBEEF);
    CHECK(ledger_process_event(l, &f) == KM_OK, "处理未知地址 free");

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.unmatched_free, 1, "未匹配 free 计数 1");
    CHECK_EQ_U64(st.active_objects, 0, "活动对象仍为 0");
    CHECK_EQ_U64(st.total_freed_bytes, 0, "未知地址不计入释放字节");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 5：同地址 alloc、free、再次 alloc                              */
/* ------------------------------------------------------------------ */
static void test_address_reuse(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a1, f1, a2;

    printf("用例 5: 同地址 alloc、free、再次 alloc（地址复用）\n");
    CHECK(l != NULL, "账本初始化");

    a1 = ev_alloc(0x3000, 64);
    f1 = ev_free(0x3000);
    a2 = ev_alloc(0x3000, 256);

    ledger_process_event(l, &a1);
    ledger_process_event(l, &f1);
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.address_reuse, 1, "检测到地址复用 1 次");
    CHECK_EQ_U64(st.active_objects, 1, "新生命周期活动对象 1");
    CHECK_EQ_U64(st.active_bytes, 256, "使用新的大小 256");
    CHECK_EQ_U64(st.duplicate_alloc, 0, "复用不算重复 alloc");

    {
        const struct km_allocation_record *r = ledger_find(l, 0x3000);

        CHECK(r != NULL, "新记录存在");
        if (r)
            CHECK_EQ_U64(r->size, 256, "新记录的 size 正确");
    }

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 6：同地址重复 alloc 且没有中间 free                            */
/* ------------------------------------------------------------------ */
static void test_duplicate_alloc(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a1, a2;

    printf("用例 6: 同地址重复 alloc 且无中间 free\n");
    CHECK(l != NULL, "账本初始化");

    a1 = ev_alloc(0x4000, 100);
    a2 = ev_alloc(0x4000, 999); /* 同地址，不同大小 */

    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.duplicate_alloc, 1, "重复 alloc 计数 1");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象仍为 1");

    /*
     * 关键：禁止静默覆盖。原记录必须保留（含分配时上下文），
     * 否则"分配时 PID/size"永久丢失，无法再还原。
     */
    {
        const struct km_allocation_record *r = ledger_find(l, 0x4000);

        CHECK(r != NULL, "原记录存在");
        if (r)
            CHECK_EQ_U64(r->size, 100, "保留原记录的 size，未被覆盖为 999");
    }

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 6b：大对象 alloc 事件重投递去重                                 */
/* ------------------------------------------------------------------ */
/*
 * 内核为大对象（> 2 * 页大小）触发两次 kmalloc tracepoint，
 * 产生同址、同大小、同线程、间隔极短的两条事件。账本必须把第二条
 * 识别为重投递并单独计数，而不是误报 duplicate_alloc。
 */
static void test_double_emit_dedup(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a1, a2;

    printf("用例 6b: 大对象 alloc 重投递去重\n");
    CHECK(l != NULL, "账本初始化");

    a1 = ev_alloc(0x7000, 16384);
    a2 = ev_alloc(0x7000, 16384);
    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.double_emit_dropped, 1, "大对象重投递已去重");
    CHECK_EQ_U64(st.duplicate_alloc, 0, "不计入 duplicate_alloc");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象仍为 1");

    /* 小对象只触发一次 tracepoint，重复出现必须按异常计数 */
    a1 = ev_alloc(0x7100, 64);
    a2 = ev_alloc(0x7100, 64);
    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.double_emit_dropped, 1, "小对象不去重");
    CHECK_EQ_U64(st.duplicate_alloc, 1, "小对象仍计入重复分配");

    /* 间隔超出去重窗口的大对象事件不得去重（可能是真实复用） */
    a1 = ev_alloc(0x7200, 16384);
    ledger_process_event(l, &a1);
    a2 = ev_alloc(0x7200, 16384);
    a2.timestamp_ns = a1.timestamp_ns + 10ULL * 1000 * 1000;
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.double_emit_dropped, 1, "超出窗口不去重");
    CHECK_EQ_U64(st.duplicate_alloc, 2, "超出窗口计入重复分配");

    /*
     * 完整接口必须回传 dedup 标志：消费线程依赖它决定是否把该事件
     * 计入窗口 alloc。只回传 matched=0 不够——真实 duplicate 与容量
     * 拒绝同样是 matched=0，三者口径不同。
     */
    {
        struct km_ledger_match m;
        struct km_mem_event b1 = ev_alloc(0x7300, 16384);
        struct km_mem_event b2 = ev_alloc(0x7300, 16384);

        ledger_process_event_full(l, &b1, &m);
        CHECK_EQ_U64(m.dedup, 0, "首条大对象分配不标记去重");
        CHECK_EQ_U64(m.matched, 1, "首条大对象分配已入账");

        ledger_process_event_full(l, &b2, &m);
        CHECK_EQ_U64(m.dedup, 1, "重投递回传 dedup=1");
        CHECK_EQ_U64(m.matched, 0, "重投递未入账");
    }

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 7：alloc 丢失后收到 free                                       */
/* ------------------------------------------------------------------ */
static void test_lost_alloc_then_free(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a, f;

    printf("用例 7: alloc 丢失后收到 free\n");
    CHECK(l != NULL, "账本初始化");

    /* 正常配对一次，确认账本工作正常 */
    a = ev_alloc(0x5000, 32);
    f = ev_free(0x5000);
    ledger_process_event(l, &a);
    ledger_process_event(l, &f);

    /* 再模拟一次 alloc 丢失：只有 free */
    f = ev_free(0x5008);
    ledger_process_event(l, &f);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.unmatched_free, 1, "丢失 alloc 导致 1 次未匹配 free");
    CHECK_EQ_U64(st.active_objects, 0, "活动对象 0");

    /*
     * §10.6：事件丢失会让账本偏离真实状态，
     * 必须由采集质量信息体现，不能只看账本数字。
     * 账本本身只负责如实计数。
     */

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 8：free 丢失后收到同地址 alloc                                 */
/* ------------------------------------------------------------------ */
static void test_lost_free_then_realloc(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a1, a2;

    printf("用例 8: free 丢失后收到同地址 alloc\n");
    CHECK(l != NULL, "账本初始化");

    a1 = ev_alloc(0x6000, 64);
    a2 = ev_alloc(0x6000, 64); /* 上一次 free 丢失 */

    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    ledger_get_stats(l, &st);
    /*
     * free 丢失后同址 alloc 表现为 duplicate_alloc，而非 address_reuse。
     * 这是正确的区分：我们没有观测到释放，
     * 因此不能断言这是复用。
     */
    CHECK_EQ_U64(st.duplicate_alloc, 1, "表现为重复 alloc");
    CHECK_EQ_U64(st.address_reuse, 0, "不能误判为地址复用");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象 1");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 10：不同 PID 分配和释放                                        */
/* ------------------------------------------------------------------ */
static void test_different_pid(void)
{
    struct km_ledger *l = new_ledger();
    struct km_mem_event a, f;
    const struct km_allocation_record *r;

    printf("用例 10: 不同 PID 分配和释放\n");
    CHECK(l != NULL, "账本初始化");

    a = ev_alloc(0x7000, 512);
    a.pid = 1111;
    a.tid = 1111;

    /* 释放来自完全不同的进程 */
    f = ev_free(0x7000);
    f.pid = 2222;
    f.tid = 2222;

    ledger_process_event(l, &a);
    r = ledger_find(l, 0x7000);
    CHECK(r != NULL, "记录存在");

    /*
     * §10.4 第 4 条：不得把释放时 PID 当作分配归属 PID。
     */
    if (r) {
        CHECK_EQ_U64(r->alloc_pid, 1111, "归属 PID 为分配时 PID，不是释放时");
        CHECK_EQ_U64(r->alloc_tid, 1111, "归属 TID 为分配时 TID");
    }

    ledger_process_event(l, &f);

    {
        struct km_ledger_stats st;

        ledger_get_stats(l, &st);
        CHECK_EQ_U64(st.active_objects, 0, "跨 PID 释放成功配对");
        CHECK_EQ_U64(st.unmatched_free, 0, "不算未匹配 free");
    }

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 11：大小为 0 或异常地址                                        */
/* ------------------------------------------------------------------ */
static void test_zero_size_and_invalid_address(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a, f, zero_addr;

    printf("用例 11: 大小为 0 或异常地址\n");
    CHECK(l != NULL, "账本初始化");

    /* 大小为 0 的 alloc：内核确实存在，合法 */
    a = ev_alloc(0x8000, 0);
    ledger_process_event(l, &a);
    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 1, "零大小 alloc 仍入账");
    CHECK_EQ_U64(st.zero_size_alloc, 1, "零大小计数 1");
    CHECK_EQ_U64(st.active_bytes, 0, "活动字节为 0");

    /* 零地址：不能入账 */
    zero_addr = ev_alloc(0, 64);
    ledger_process_event(l, &zero_addr);
    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.invalid_events, 1, "零地址 alloc 计入 invalid");
    CHECK_EQ_U64(st.active_objects, 1, "零地址未影响活动对象数");

    /* 零地址 free */
    f = ev_free(0);
    ledger_process_event(l, &f);
    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.invalid_events, 2, "零地址 free 计入 invalid");
    CHECK_EQ_U64(st.unmatched_free, 0, "零地址不算未匹配 free");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 用例 12：高频事件下哈希表扩容与内存上限                             */
/* ------------------------------------------------------------------ */
static void test_capacity_and_growth(void)
{
    struct km_ledger *l = NULL;
    struct km_ledger_stats st;
    size_t mem_before;
    size_t mem_after;
    int i;

    printf("用例 12: 高频事件下哈希表扩容和内存上限\n");

    /* 初始 64 槽，上限 1024 槽 */
    CHECK(ledger_init(&l, 64, 1024) == 0, "账本初始化");
    mem_before = ledger_memory_bytes(l);

    /* 插入 500 个不同地址，必然触发扩容 */
    for (i = 0; i < 500; i++) {
        struct km_mem_event a = ev_alloc(0x100000 + (uint64_t)i * 0x1000, 16);

        ledger_process_event(l, &a);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 500, "全部插入成功");
    CHECK_EQ_U64(st.capacity_exceeded, 0, "未触及容量上限");
    CHECK(st.capacity > 64, "哈希表已扩容");
    CHECK(st.capacity <= 1024, "扩容不超过上限");

    mem_after = ledger_memory_bytes(l);
    CHECK(mem_after > mem_before, "扩容后内存增加");

    /*
     * 关键验证（§19.1）：达到上限后不再增长，
     * 而是拒绝插入并计数，绝不无限分配内存。
     */
    for (i = 0; i < 1000; i++) {
        struct km_mem_event a =
            ev_alloc(0x2000000 + (uint64_t)i * 0x1000, 16);

        ledger_process_event(l, &a);
    }

    ledger_get_stats(l, &st);
    CHECK(st.capacity_exceeded > 0, "超过容量上限后有拒绝计数");
    CHECK_EQ_U64(st.capacity, 1024, "容量停在上限，不再增长");

    {
        size_t mem_final = ledger_memory_bytes(l);

        CHECK_EQ_U64(mem_final, mem_after, "达到上限后内存不再增长");
    }

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 长时间运行内存有界（§19.1）                                         */
/* ------------------------------------------------------------------ */
static void test_long_running_bounded(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    size_t mem_after_warmup;
    size_t mem_final;
    int i;

    printf("长时间运行内存有界\n");
    CHECK(l != NULL, "账本初始化");

    /* 反复 alloc/free 同一批地址，模拟稳定的对象复用场景 */
    for (i = 0; i < 200; i++) {
        struct km_mem_event a = ev_alloc(0x900000 + (uint64_t)(i % 50) * 0x100,
                                         64);

        ledger_process_event(l, &a);
    }
    for (i = 0; i < 200; i++) {
        struct km_mem_event f =
            ev_free(0x900000 + (uint64_t)(i % 50) * 0x100);

        ledger_process_event(l, &f);
    }

    mem_after_warmup = ledger_memory_bytes(l);

    /* 再跑 10 万次循环，内存不应增长 */
    for (i = 0; i < 100000; i++) {
        struct km_mem_event a =
            ev_alloc(0x900000 + (uint64_t)(i % 50) * 0x100, 64);
        struct km_mem_event f =
            ev_free(0x900000 + (uint64_t)(i % 50) * 0x100);

        ledger_process_event(l, &a);
        ledger_process_event(l, &f);
    }

    mem_final = ledger_memory_bytes(l);

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(mem_final, mem_after_warmup, "10 万次循环后内存不增长");
    CHECK_EQ_U64(st.active_objects, 0, "循环结束后无活动对象");
    CHECK_EQ_U64(st.active_bytes, 0, "循环结束后活动字节为 0");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 墓碑不导致探测链断裂                                                */
/* ------------------------------------------------------------------ */
static void test_tombstone_probing(void)
{
    struct km_ledger *l = NULL;
    struct km_ledger_stats st;
    int i;

    printf("墓碑不导致探测链断裂\n");

    /* 极小容量（8 槽）用于强制产生哈希冲突与墓碑 */
    CHECK(ledger_init(&l, 8, 8) == 0, "账本初始化（8 槽，不扩容）");

    /* 依次插入 4 个地址 */
    for (i = 0; i < 4; i++) {
        struct km_mem_event a = ev_alloc(0xA000 + (uint64_t)i, 8);

        ledger_process_event(l, &a);
    }

    /* 删除中间两个，产生墓碑 */
    for (i = 1; i < 3; i++) {
        struct km_mem_event f = ev_free(0xA000 + (uint64_t)i);

        ledger_process_event(l, &f);
    }

    /* 首尾两个必须仍可查到（探测链未断裂） */
    CHECK(ledger_find(l, 0xA000) != NULL, "首个地址仍可查到");
    CHECK(ledger_find(l, 0xA003) != NULL, "末个地址仍可查到（墓碑未断链）");
    CHECK(ledger_find(l, 0xA001) == NULL, "已释放地址查不到");

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 2, "活动对象 2");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 字节账目在未匹配事件下仍自洽                                        */
/* ------------------------------------------------------------------ */
static void test_byte_accounting_consistency(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    int i;

    printf("字节账目自洽（仅正常配对）\n");
    CHECK(l != NULL, "账本初始化");

    for (i = 0; i < 30; i++) {
        struct km_mem_event a = ev_alloc(0xB000 + (uint64_t)i * 8, 100);

        ledger_process_event(l, &a);
    }
    /* 只释放 20 个 */
    for (i = 0; i < 20; i++) {
        struct km_mem_event f = ev_free(0xB000 + (uint64_t)i * 8);

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    /*
     * 不变式：活动字节 = 累计分配 - 累计释放
     * 这是账本自洽性的基础校验。
     */
    CHECK_EQ_U64(st.active_bytes,
                 st.total_allocated_bytes - st.total_freed_bytes,
                 "活动字节 = 累计分配 - 累计释放");
    CHECK_EQ_U64(st.active_bytes, 1000, "剩余 10 个 × 100 字节");

    ledger_destroy(l);
}

/*
 * 回归测试：字节不变式必须在【存在重复 alloc】时仍然成立。
 *
 * 历史缺陷：total_allocated_bytes 在 duplicate 检查之前就累加了，
 * 导致 248 次重复分配（平均 135 字节）的字节被计入总量，
 * 却从未进入账本，使
 *     active_bytes(74380) != allocated(7596743) - freed(7488751)
 * 差出 33612 字节。
 *
 * 这个 bug 之所以没被 test_byte_accounting_consistency 抓到，
 * 是因为那个用例【只有正常 pair，从不产生 duplicate】——
 * 不变式在唯一无法违反它的场景下被测试了。
 * 本测试补齐真正会违反不变式的场景。
 */
static void test_byte_invariant_with_anomalies(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    int i;

    printf("字节不变式（含重复分配与未匹配释放）\n");
    CHECK(l != NULL, "账本初始化");

    /* 10 次正常分配，各 100 字节 */
    for (i = 0; i < 10; i++) {
        struct km_mem_event a = ev_alloc(0xC000 + (uint64_t)i * 0x10, 100);

        ledger_process_event(l, &a);
    }

    /* 制造重复分配：同地址再次 alloc，size 故意不同 */
    for (i = 0; i < 10; i++) {
        struct km_mem_event dup = ev_alloc(0xC000 + (uint64_t)i * 0x10, 999);

        ledger_process_event(l, &dup);
    }

    /* 制造未匹配释放：释放从未分配过的地址 */
    for (i = 0; i < 5; i++) {
        struct km_mem_event orphan = ev_free(0xD000 + (uint64_t)i * 0x10);

        ledger_process_event(l, &orphan);
    }

    /* 正常释放 6 个 */
    for (i = 0; i < 6; i++) {
        struct km_mem_event f = ev_free(0xC000 + (uint64_t)i * 0x10);

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);

    CHECK_EQ_U64(st.duplicate_alloc, 10, "重复分配计数 10");
    CHECK_EQ_U64(st.unmatched_free, 5, "未匹配释放计数 5");

    /* 关键断言：重复分配的字节不得计入累计分配 */
    CHECK_EQ_U64(st.total_allocated_bytes, 1000,
                 "累计分配只含真正入账的 10 × 100");

    CHECK_EQ_U64(st.active_objects, 4, "10 分配 - 6 释放 = 4 个活动");
    CHECK_EQ_U64(st.active_bytes, 400, "4 × 100 字节");

    CHECK_EQ_U64(st.active_bytes,
                 st.total_allocated_bytes - st.total_freed_bytes,
                 "含异常时字节不变式仍成立");

    ledger_destroy(l);
}

/*
 * 回归测试：容量不足导致未插入时，字节同样不得累加。
 */
static void test_byte_invariant_capacity_exceeded(void)
{
    struct km_ledger *l = NULL;
    struct km_ledger_stats st;
    int i;

    printf("字节不变式（容量超限时）\n");

    /* 上限极小：64 槽 × 0.7 ≈ 44 个可插入 */
    CHECK(ledger_init(&l, 64, 64) == 0, "账本初始化（上限 64）");

    for (i = 0; i < 200; i++) {
        struct km_mem_event a =
            ev_alloc(0xE000 + (uint64_t)i * 0x100, 64);

        ledger_process_event(l, &a);
    }

    ledger_get_stats(l, &st);

    CHECK(st.capacity_exceeded > 0, "发生容量拒绝");
    CHECK_EQ_U64(st.active_bytes,
                 st.total_allocated_bytes - st.total_freed_bytes,
                 "容量拒绝时字节不变式仍成立");
    CHECK_EQ_U64(st.active_bytes, st.active_objects * 64,
                 "活动字节 = 活动对象 × 64");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 重复分配诊断：验证其判据逻辑本身是否正确                            */
/* ------------------------------------------------------------------ */

/*
 * 诊断工具如果自己有 bug，会给出错误结论——比没有诊断更危险。
 * 因此必须验证：
 *   1. duplicate 被正确捕获并记录上下文
 *   2. 后续收到 free 时能标记 arrived_late
 *   3. 未收到 free 的不被误标
 *   4. 判读结论随比例变化而改变（假说 A / B / 未定 三种路径都要走到）
 */
static void test_diag_disabled_by_default(void)
{
    struct km_ledger *l = new_ledger();

    printf("诊断：默认关闭\n");
    CHECK(l != NULL, "账本初始化");
    CHECK(ledger_diag(l) == NULL, "默认未启用诊断");

    ledger_destroy(l);
}

static void test_diag_captures_duplicate(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    struct km_mem_event a1, a2;

    printf("诊断：捕获 duplicate 上下文\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    a1 = ev_alloc(0xF000, 128);
    a1.pid = 100;
    a1.tid = 100;

    a2 = ev_alloc(0xF000, 256);
    a2.pid = 200;
    a2.tid = 200;

    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    CHECK_EQ_U64(dg->count, 1, "捕获 1 条 duplicate");
    if (dg->count == 1) {
        CHECK_EQ_U64(dg->recs[0].address, 0xF000, "地址正确");
        CHECK_EQ_U64(dg->recs[0].first_size, 128, "首次 size 正确");
        CHECK_EQ_U64(dg->recs[0].second_size, 256, "第二次 size 正确");
        CHECK_EQ_U64(dg->recs[0].first_pid, 100, "首次 pid 正确");
        CHECK_EQ_U64(dg->recs[0].second_pid, 200, "第二次 pid 正确");
        CHECK(dg->recs[0].arrived_late == 0, "此时尚未标记晚到");
        CHECK(dg->recs[0].second_ts_ns >= dg->recs[0].first_ts_ns,
              "时间戳顺序正确");
    }

    /* 跨 tid 计数：100 vs 200 应计入 diff_tid */
    CHECK_EQ_U64(dg->diff_tid_count, 1, "跨 TID 计数 1");
    CHECK_EQ_U64(dg->same_tid_count, 0, "同 TID 计数 0");

    ledger_destroy(l);
}

static void test_diag_marks_late_free(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    struct km_mem_event a1, a2, f;

    printf("诊断：标记晚到的 free（支持「事件乱序」假说）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    a1 = ev_alloc(0xF100, 64);
    a2 = ev_alloc(0xF100, 64); /* duplicate */
    f = ev_free(0xF100);       /* 之后收到 free => 说明 free 只是晚到 */

    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);
    ledger_process_event(l, &f);

    CHECK_EQ_U64(dg->count, 1, "捕获 1 条 duplicate");
    CHECK_EQ_U64(dg->late_free_count, 1, "标记为晚到 1 条");
    CHECK_EQ_U64(dg->no_free_count, 0, "无 free 计数 0");
    if (dg->count == 1)
        CHECK(dg->recs[0].arrived_late == 1, "记录被标记 arrived_late");

    ledger_destroy(l);
}

static void test_diag_no_free_counts_as_unresolved(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    struct km_mem_event a1, a2;
    char buf[4096];

    printf("诊断：无后续 free 时的计数与保留说明\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    a1 = ev_alloc(0xF200, 64);
    a2 = ev_alloc(0xF200, 64);

    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);
    /* 故意不发 free */

    CHECK_EQ_U64(dg->late_free_count, 0, "无晚到 free");
    CHECK_EQ_U64(dg->free_never_seen, 1, "二分判据：free 从未被观察到");

    /*
     * 本用例只验证两件事：
     *   1. 计数正确（无 free 时 late_free=0）
     *   2. 输出中保留「未收到 free ≠ 未采集路径」的警示
     *
     * 【不再断言具体结论文本】。
     * 原因：合成测试用 g_ts++ 制造了 1ns 间隔，
     * 新判据会把它归为「双触发」而不是「释放路径未采集」。
     * 这恰好说明旧断言是绑死在判据实现上的，属于脆弱断言。
     */
    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    CHECK(strstr(buf, "不能直接等同于") != NULL,
          "保留 unresolved 不等于未采集路径的说明");

    ledger_destroy(l);
}

static void test_diag_verdict_double_emit(void)
{
    /*
     * 判读逻辑已改为以「强证据组合」为主（gap 分布 + size/tid 交集）。
     *
     * 这里构造典型的「双触发」特征：
     *   同一 TID、同一 size、gap 极小（合成测试里 g_ts++ 造成 1ns 间隔）
     *   => 应判为「同一 alloc 被投递两次」
     *
     * 为什么这条判据比旧的二分判据可靠：
     *   旧的「free 从未被观察到」是结构性必然结果（见 diag 输出末尾的
     *   方法论说明），它无法区分「未产生」「传输丢失」「重复投递」。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    char buf[4096];

    printf("诊断：判读为双触发（同 TID + 同 size + 极小 gap）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    {
        struct km_mem_event a1 = ev_alloc(0xF500, 32);
        struct km_mem_event a2 = ev_alloc(0xF500, 32);

        /* 明确设为同 TID，构成双触发特征 */
        a1.tid = 777;
        a2.tid = 777;

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    /* 前提：确实产生了一条 duplicate 且有 gap 样本 */
    CHECK_EQ_U64(dg->count, 1, "捕获 1 条 duplicate");
    CHECK_EQ_U64(dg->gap_samples, 1, "有 1 个 gap 样本");

    /* 前提：gap 极小（合成测试是 1ns） */
    CHECK(dg->min_gap_ns < 1000, "gap 小于 1us");

    /* 强证据组合应命中 */
    CHECK_EQ_U64(dg->likely_double_emit, 1, "计入疑似双触发");
    CHECK_EQ_U64(dg->likely_real_reuse, 0, "不计入真实复用");

    /* 直方图应落在第一个桶 */
    CHECK_EQ_U64(dg->gap_hist[0], 1, "gap 落在 <1us 桶");

    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    CHECK(strstr(buf, "同一 alloc 被投递两次") != NULL,
          "结论指向双触发");
    CHECK(strstr(buf, "<1us") != NULL, "输出直方图桶名");
    CHECK(strstr(buf, "方法论说明") != NULL,
          "输出二分判据的局限性说明");

    ledger_destroy(l);
}

static void test_diag_verdict_real_reuse(void)
{
    /*
     * 构造「真实复用」特征：同 size 但 gap 达到毫秒级。
     *
     * 这是与双触发对照的案例：两者 size 相同、tid 相同，
     * 唯一的区别是 gap。因此必须验证判据确实按 gap 分流，
     * 而不是只看 size。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    char buf[4096];

    printf("诊断：判读为真实复用（同 size 但 gap 达毫秒级）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    {
        struct km_mem_event a1 = ev_alloc(0xF510, 64);
        struct km_mem_event a2 = ev_alloc(0xF510, 64);

        a1.tid = 555;
        a2.tid = 555;
        a2.timestamp_ns = a1.timestamp_ns + 5000000ULL; /* +5 ms */

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    CHECK_EQ_U64(dg->count, 1, "捕获 1 条 duplicate");
    CHECK(dg->min_gap_ns == 5000000ULL, "gap 为 5ms");

    /* 关键：同 size、同 tid，但因 gap 大，应归为真实复用 */
    CHECK_EQ_U64(dg->likely_double_emit, 0, "不计入双触发");
    CHECK_EQ_U64(dg->likely_real_reuse, 1, "计入真实复用");

    /* 5ms 应落在 <10ms 桶（索引 4） */
    CHECK_EQ_U64(dg->gap_hist[4], 1, "gap 落在 <10ms 桶");

    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    CHECK(strstr(buf, "free 确实发生过但未被采集") != NULL,
          "结论指向释放未被采集");

    ledger_destroy(l);
}

static void test_diag_verdict_time_order(void)
{
    /*
     * 构造"free 曾以 unmatched_free 被观察到"的场景：
     *   free(A) 先到（此时账本无 A）=> unmatched_free
     *   alloc(A) => 插入
     *   alloc(A) 再次 => duplicate，且该地址曾出现在 unmatched 中
     *   => free_seen_as_unmatched 应为 1
     *
     * 注意：这个计数虽为 1，但新判读逻辑不会因它下结论——
     * 它只作为辅助证据输出。真正的结论依据是 gap 分布。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    char buf[4096];

    printf("诊断：free 早于 alloc 到达（辅助证据）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    {
        struct km_mem_event f = ev_free(0xF600);      /* 先到 */
        struct km_mem_event a1 = ev_alloc(0xF600, 32);
        struct km_mem_event a2 = ev_alloc(0xF600, 32); /* duplicate */

        ledger_process_event(l, &f);
        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    CHECK_EQ_U64(dg->free_seen_as_unmatched, 1, "free 曾被观察到");
    CHECK_EQ_U64(dg->free_never_seen, 0, "无从未观察记录");

    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    /* 该计数作为辅助证据输出 */
    CHECK(strstr(buf, "二分判据（辅助") != NULL,
          "二分判据标为辅助");

    ledger_destroy(l);
}

static void test_diag_gap_histogram_buckets(void)
{
    /*
     * 验证直方图分桶边界。
     *
     * 为什么要单独测边界：
     * 判据完全依赖「<10us」与「>=1ms」两个分界点，
     * 边界写错会让归类整体偏移，而输出看上去仍然正常。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;

    printf("诊断：gap 直方图分桶边界\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /*
     * 逐个构造不同 gap 的 duplicate，检查落在预期桶。
     * 每次用不同地址避免相互干扰。
     */
    {
        static const uint64_t gaps[] = {
            500ULL,          /* <1us   -> 桶 0 */
            5000ULL,         /* <10us  -> 桶 1 */
            50000ULL,        /* <100us -> 桶 2 */
            500000ULL,       /* <1ms   -> 桶 3 */
            5000000ULL,      /* <10ms  -> 桶 4 */
            500000000ULL,    /* <1s    -> 桶 5 */
            5000000000ULL,   /* >=1s   -> 桶 6 */
        };
        size_t i;

        for (i = 0; i < sizeof(gaps) / sizeof(gaps[0]); i++) {
            uint64_t addr = 0xA000 + i * 0x100;
            struct km_mem_event a1 = ev_alloc(addr, 32);
            struct km_mem_event a2 = ev_alloc(addr, 32);

            a2.timestamp_ns = a1.timestamp_ns + gaps[i];

            ledger_process_event(l, &a1);
            ledger_process_event(l, &a2);

            CHECK_EQ_U64(dg->gap_hist[i], 1, "gap 落入预期桶");
        }

        CHECK_EQ_U64(dg->gap_samples, 7, "共 7 个 gap 样本");
    }

    /*
     * 双触发判据：同 size + gap < 10us。
     * 桶 0（500ns）与桶 1（5us）满足 => 2 条。
     * 桶 2（50us）已超过 10us，不计入。
     */
    CHECK_EQ_U64(dg->likely_double_emit, 2,
                 "仅 <10us 的两条计入双触发");

    /*
     * 真实复用判据：gap >= 1ms（1000000 ns）。
     * 【注意】修正后不再要求 size 相同——见 ledger_diag.h 的说明。
     *
     * 逐个核对：
     *   桶 3 = 500000 ns = 0.5ms  -> < 1ms  -> 【不算】
     *   桶 4 = 5000000 ns = 5ms              -> 算
     *   桶 5 = 500000000 ns = 0.5s           -> 算
     *   桶 6 = 5000000000 ns = 5s            -> 算
     * 合计 3 条。
     */
    CHECK_EQ_U64(dg->likely_real_reuse, 3,
                 ">=1ms 的三条计入真实复用（0.5ms 那条不算）");

    /*
     * 交叉统计核对：本测试所有样本都是同 size，
     * 因此 same_size 应等于 3，diff_size 应为 0。
     */
    CHECK_EQ_U64(dg->reuse_same_size, 3, "三条都是同 size 复用");
    CHECK_EQ_U64(dg->reuse_diff_size, 0, "无 size 不同的复用");

    /*
     * 交叉直方图：全部同 size，因此 same 表与总表一致，diff 表全 0。
     */
    {
        size_t k;
        int same_ok = 1;
        int diff_ok = 1;

        for (k = 0; k < KM_DIAG_GAP_BUCKETS; k++) {
            if (dg->gap_hist_same_size[k] != dg->gap_hist[k])
                same_ok = 0;
            if (dg->gap_hist_diff_size[k] != 0)
                diff_ok = 0;
        }
        CHECK(same_ok, "同 size 交叉表与总表一致");
        CHECK(diff_ok, "异 size 交叉表全为 0");
    }

    /*
     * 未被强证据组合归类的样本数 = 7 - 2 - 3 = 2 条
     * （桶 2 的 50us 与桶 3 的 0.5ms）。
     */
    CHECK_EQ_U64(dg->gap_samples - dg->likely_double_emit -
                     dg->likely_real_reuse,
                 2, "另有 2 条中间态样本无法归类");

    /*
     * 验证判读分支：5/7 可归类（71%）< 80% 阈值，
     * 应输出"无法判定单一成因"，而不是硬给一个结论。
     *
     * 这条断言锁定"分类覆盖率不足时不给结论"这个纪律。
     */
    {
        char buf[4096];

        CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
        CHECK(strstr(buf, "无法判定单一成因") != NULL,
              "中间态样本占比高时不给单一结论");
    }

    ledger_destroy(l);
}


static void test_diag_verdict_bimodal(void)
{
    /*
     * 回归测试：复现实测中的「双峰并存」形态。
     *
     * 实测 103 条 duplicate：
     *   <10us : 6 条（双触发）
     *   >=1ms : 97 条（真实复用，其中 54 同 size / 43 异 size）
     *
     * 这里缩小规模复现同一形态：
     *   2 条 gap<10us + 6 条 gap>=1ms（含 2 条 size 不同）
     *
     * 必须验证：
     *   1. size 不同的样本也能计入 real_reuse（旧判据会把它们丢掉）
     *   2. 两类都 >=5% 时输出"双峰并存"，而不是"无法判定"
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    char buf[8192];
    size_t i;

    printf("诊断：双峰并存（双触发与真实复用各自成立）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /* 2 条双触发：同 tid、同 size、gap 极小 */
    for (i = 0; i < 2; i++) {
        uint64_t addr = 0xC000 + i * 0x100;
        struct km_mem_event a1 = ev_alloc(addr, 96);
        struct km_mem_event a2 = ev_alloc(addr, 96);

        a1.tid = 900;
        a2.tid = 900;
        a2.timestamp_ns = a1.timestamp_ns + 200; /* 200ns */

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    /* 4 条真实复用且同 size：gap 2 秒 */
    for (i = 0; i < 4; i++) {
        uint64_t addr = 0xC800 + i * 0x100;
        struct km_mem_event a1 = ev_alloc(addr, 128);
        struct km_mem_event a2 = ev_alloc(addr, 128);

        a2.timestamp_ns = a1.timestamp_ns + 2000000000ULL;

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    /* 2 条真实复用但 size 不同：gap 2 秒（旧判据会漏掉这两条） */
    for (i = 0; i < 2; i++) {
        uint64_t addr = 0xD000 + i * 0x100;
        struct km_mem_event a1 = ev_alloc(addr, 64);
        struct km_mem_event a2 = ev_alloc(addr, 512);

        a2.timestamp_ns = a1.timestamp_ns + 2000000000ULL;

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    CHECK_EQ_U64(dg->count, 8, "共捕获 8 条 duplicate");
    CHECK_EQ_U64(dg->likely_double_emit, 2, "双触发 2 条");
    CHECK_EQ_U64(dg->likely_real_reuse, 6, "真实复用 6 条");

    /*
     * 关键：size 不同的两条必须被计入。
     * 这是修正 real_reuse 判据的直接验证。
     */
    CHECK_EQ_U64(dg->reuse_same_size, 4, "同 size 复用 4 条");
    CHECK_EQ_U64(dg->reuse_diff_size, 2,
                 "异 size 复用 2 条（旧判据会漏掉）");

    /*
     * 8 条全部可归类 => 覆盖率 100% >= 80%。
     * 双触发 2/8 = 25%，真实复用 6/8 = 75%，两类都 >= 5%
     * => 应输出"双峰并存"。
     */
    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    CHECK(strstr(buf, "双峰") != NULL || strstr(buf, "两种独立成因") != NULL,
          "输出双峰并存结论");
    CHECK(strstr(buf, "跨 kmalloc-N 缓存归还") != NULL,
          "说明异 size 复用的含义");

    ledger_destroy(l);
}

static void test_diag_cross_validation_by_cause(void)
{
    /*
     * 按成因分组的 late_free 统计。
     *
     * 【本测试经过一次重要修正】
     *
     * 早期版本断言「真实复用组 late_free 应接近 0%」，
     * 并把两组当成互相排斥的判据。两轮实测已证伪：
     *   上一轮 1/99 = 1.0%，本轮 8/83 = 9.6%，差 10 倍。
     *
     * 原因：两种情形都可能产生 late_free。
     *   双触发：1 个对象，late_free 由它的 free 触发
     *   真实复用：2 个对象，O1 的 free 未采集，late_free 由 O2 触发
     * 都取决于对象在会话剩余时间内是否被释放。
     *
     * 因此本测试只锁定两件事：
     *   1. 计数正确（分组统计不发生串组）
     *   2. 双触发组内 late_free 只计一次 —— 支持「单对象」
     * 不再断言真实复用组的具体比例。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    char buf[8192];
    size_t i;

    printf("诊断：按成因分组的 late_free 统计\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /* 3 条双触发，且每条之后都收到 free */
    for (i = 0; i < 3; i++) {
        uint64_t addr = 0xE000 + i * 0x100;
        struct km_mem_event a1 = ev_alloc(addr, 96);
        struct km_mem_event a2 = ev_alloc(addr, 96);
        struct km_mem_event f = ev_free(addr);

        a1.tid = 700;
        a2.tid = 700;
        a2.timestamp_ns = a1.timestamp_ns + 100; /* 100ns */

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2); /* duplicate */
        ledger_process_event(l, &f);  /* 命中保留的首条记录 */
    }

    /* 3 条真实复用，都不发 free */
    for (i = 0; i < 3; i++) {
        uint64_t addr = 0xE800 + i * 0x100;
        struct km_mem_event a1 = ev_alloc(addr, 128);
        struct km_mem_event a2 = ev_alloc(addr, 128);

        a2.timestamp_ns = a1.timestamp_ns + 2000000000ULL;

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    CHECK_EQ_U64(dg->count, 6, "共 6 条 duplicate");
    CHECK_EQ_U64(dg->likely_double_emit, 3, "双触发 3 条");
    CHECK_EQ_U64(dg->likely_real_reuse, 3, "真实复用 3 条");

    /*
     * 分组统计必须不串组，且双触发组每条只计一次 free。
     *
     * 若这 3 条真是双触发，只有 3 个真实对象，应恰好 3 次 free。
     * 若它们其实是"2 个对象"的真实复用，就该有 6 次 free。
     * 实测 3 次 = 与"单对象"自洽。
     *
     * 注意：真实复用组这里为 0 只是"本测试没构造 free"，
     * 不代表"真实复用必然收不到 free"——后者已被实测证伪
     * （两轮从 1.0% 波动到 9.6%）。
     */
    CHECK_EQ_U64(dg->late_free_in_double_emit, 3,
                 "双触发组 3/3 收到 free，且每条只计一次");
    CHECK_EQ_U64(dg->late_free_in_real_reuse, 0,
                 "真实复用组 0/3（本测试未构造 free）");

    /*
     * 输出必须明确标注"真实复用组不构成判据"，
     * 防止使用者按旧版错误预期去读这个数字。
     */
    CHECK(diag_render_text(dg, buf, sizeof(buf)) > 0, "可渲染诊断文本");
    CHECK(strstr(buf, "佐证") != NULL, "输出佐证小节");
    CHECK(strstr(buf, "不构成判据") != NULL,
          "明确标注真实复用组比例不构成判据");
    CHECK(strstr(buf, "互相排斥") == NULL,
          "不再声称两个预测互相排斥（已被实测证伪）");

    ledger_destroy(l);
}

static void test_diag_size_evidence(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;

    printf("诊断：size 相同/不同作为辅助证据\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /* size 相同 => 极可能同一 slab 槽位复用 */
    {
        struct km_mem_event a1 = ev_alloc(0xF700, 64);
        struct km_mem_event a2 = ev_alloc(0xF700, 64);

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    /* size 不同 */
    {
        struct km_mem_event a1 = ev_alloc(0xF800, 64);
        struct km_mem_event a2 = ev_alloc(0xF800, 256);

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    CHECK_EQ_U64(dg->same_size_count, 1, "size 相同计数 1");
    CHECK_EQ_U64(dg->diff_size_count, 1, "size 不同计数 1");

    ledger_destroy(l);
}

/*
 * 回归测试：unmatched 缓存必须对地址做哈希扰动。
 *
 * 历史缺陷：曾直接用 address % SLOTS 作索引。内核对象地址 8/16 字节对齐，
 * 低位恒定 => 大量地址聚集到极少数槽位 => 实测覆盖率虚高到 84%，
 * 造成 0/237 的假阴性结论。
 *
 * 本测试用对齐的地址序列验证：扰动后覆盖率应保持高位。
 */
static void test_diag_unmatched_hash_spread(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    int i;

    printf("诊断：unmatched 缓存哈希扰动（避免地址对齐导致的聚集）\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /*
     * 构造 2000 个 8 字节对齐的地址（模拟真实内核对象地址），
     * 全部以 unmatched_free 形式登记。
     * 若索引未做扰动，这些地址只会落在 1/8 的槽位上，必然大量覆盖。
     */
    for (i = 0; i < 2000; i++) {
        struct km_mem_event f = ev_free(0x100000 + (uint64_t)i * 8);

        ledger_process_event(l, &f);
    }

    CHECK_EQ_U64(dg->unmatched_inserts, 2000, "登记 2000 次");
    CHECK(dg->unmatched_evicted < 100,
          "对齐地址下覆盖次数应很少（哈希扰动生效）");

    ledger_destroy(l);
}

static void test_diag_tombstone_no_break(void)
{
    /*
     * 回归测试：待查索引删除后必须留墓碑。
     *
     * 若删除后直接置空槽，同一探测链上后续条目会无法被找回，
     * late_free 就会漏检。这里构造多个可能冲突的地址，
     * 先删中间的再查后面的，验证仍能找到。
     */
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    uint64_t addrs[8];
    int i;
    int marked = 0;

    printf("诊断：待查索引墓碑不断链\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /* 制造 8 条 duplicate，地址取连续值以增加探测链重叠概率 */
    for (i = 0; i < 8; i++) {
        struct km_mem_event a1, a2;

        addrs[i] = 0x500000 + (uint64_t)i * 0x10;
        a1 = ev_alloc(addrs[i], 16);
        a2 = ev_alloc(addrs[i], 16);
        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }
    CHECK_EQ_U64(dg->count, 8, "捕获 8 条");

    /* 先释放中间几个（产生墓碑） */
    for (i = 2; i < 6; i++) {
        struct km_mem_event f = ev_free(addrs[i]);

        ledger_process_event(l, &f);
    }
    CHECK_EQ_U64(dg->late_free_count, 4, "中间 4 条被标记");

    /* 再释放首尾：墓碑不得阻断查找 */
    for (i = 0; i < 8; i++) {
        if (i >= 2 && i < 6)
            continue;
        {
            struct km_mem_event f = ev_free(addrs[i]);

            ledger_process_event(l, &f);
            marked++;
        }
    }
    CHECK_EQ_U64(marked, 4, "首尾各 2 条共 4 次释放");
    CHECK_EQ_U64(dg->late_free_count, 8, "全部 8 条都被标记（墓碑未断链）");

    ledger_destroy(l);
}

/* ------------------------------------------------------------------ */
/* 待查索引正确性                                                      */
/* ------------------------------------------------------------------ */
static void test_diag_index_no_false_positive(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_diag *dg;
    struct km_mem_event a1, a2, other_free;
    int i;

    printf("诊断：索引不得误标无关地址\n");
    CHECK(l != NULL, "账本初始化");

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    a1 = ev_alloc(0xF400, 64);
    a2 = ev_alloc(0xF400, 64);
    ledger_process_event(l, &a1);
    ledger_process_event(l, &a2);

    /* 释放一批无关地址，不得影响待查记录 */
    for (i = 0; i < 100; i++) {
        other_free = ev_free(0x20000 + (uint64_t)i * 0x8);

        ledger_process_event(l, &other_free);
    }

    CHECK_EQ_U64(dg->late_free_count, 0, "无关地址的 free 未被误标");
    if (dg->count == 1)
        CHECK(dg->recs[0].arrived_late == 0, "待查记录仍未被标记");

    /* 真正释放该地址后才应标记 */
    {
        struct km_mem_event f = ev_free(0xF400);

        ledger_process_event(l, &f);
    }
    CHECK_EQ_U64(dg->late_free_count, 1, "真实 free 才被标记");

    ledger_destroy(l);
}

static void test_diag_capacity_bound(void)
{
    /*
     * 关键：这里的账本容量必须足够大。
     *
     * 历史缺陷：本测试原先用 new_ledger()（容量上限 1024 槽，
     * 负载因子 0.7 => 只能插入 716 个对象）。超过 716 后 alloc 因
     * capacity_exceeded 被拒绝，根本走不到 duplicate 判定路径，
     * 于是诊断捕获数停在 716 而非 4096。
     *
     * 这不是诊断的 bug，而是测试未给账本足够容量。
     * 需要容纳 KM_DIAG_MAX_PENDING + 500 = 4596 个活动地址，
     * 按 0.7 负载因子反推 => 至少 6566 槽 => 取 8192。
     */
    struct km_ledger *l = NULL;
    struct km_ledger_diag *dg;
    struct km_ledger_stats st;
    int i;

    printf("诊断：捕获数量有上限，不无界增长\n");

    CHECK(ledger_init(&l, 8192, 8192) == 0, "账本初始化（8192 槽）");
    if (!l)
        return;

    ledger_enable_diag(l, 1);
    dg = ledger_diag(l);
    CHECK(dg != NULL, "诊断已启用");
    if (!dg) {
        ledger_destroy(l);
        return;
    }

    /* 制造超过诊断上限的 duplicate 数 */
    for (i = 0; i < KM_DIAG_MAX_PENDING + 500; i++) {
        uint64_t addr = 0x300000 + (uint64_t)i * 0x10;
        struct km_mem_event a1 = ev_alloc(addr, 8);
        struct km_mem_event a2 = ev_alloc(addr, 8);

        ledger_process_event(l, &a1);
        ledger_process_event(l, &a2);
    }

    ledger_get_stats(l, &st);

    /* 先确认账本本身没有被容量卡住，否则本测试会失去意义 */
    CHECK_EQ_U64(st.capacity_exceeded, 0,
                 "账本容量充足（否则无法验证诊断上限）");
    CHECK_EQ_U64(st.duplicate_alloc, KM_DIAG_MAX_PENDING + 500,
                 "账本记录了全部 duplicate");

    CHECK_EQ_U64(dg->count, KM_DIAG_MAX_PENDING, "捕获数停在上限");
    CHECK(dg->missed > 0, "超出部分计入 missed");
    CHECK(dg->enabled == 1, "诊断仍处于启用状态");

    ledger_destroy(l);
}

/*
 * 回归测试：未命中账本的 cache_free 事件不得污染账本。
 *
 * 历史缺陷：补采 kmem_cache_free 时把全部 13.6 万条事件直接交给账本，
 * 导致 unmatched_free 从 1956 暴涨到 138416、
 * address_reuse 从 7125 跌到 4859（无关地址冲刷了复用缓存）。
 *
 * 本测试锁定正确用法：先用 ledger_is_tracked_address 过滤，
 * 只有命中的才进入账本。
 */
static void test_cache_free_prefilter(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a;
    int i;

    printf("cache_free 事件必须预过滤\n");
    CHECK(l != NULL, "账本初始化");

    /* 建立一条活动记录 */
    a = ev_alloc(0x9000, 128);
    ledger_process_event(l, &a);
    CHECK(ledger_is_tracked_address(l, 0x9000) == 1, "活动地址被识别");
    CHECK(ledger_is_tracked_address(l, 0x9999) == 0, "未知地址不被识别");
    CHECK(ledger_is_tracked_address(l, 0) == 0, "零地址不被识别");

    /* 模拟 1000 条无关 cache_free：预过滤后不得进入账本 */
    for (i = 0; i < 1000; i++) {
        struct km_mem_event f = ev_free(0x500000 + (uint64_t)i * 0x10);

        f.flags |= KM_MEM_EVENT_F_FROM_CACHE_FREE;

        if (!ledger_is_tracked_address(l, f.address))
            continue; /* 生产代码在消费线程里就是这么做的 */

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.unmatched_free, 0, "无关事件未污染 unmatched_free");
    CHECK_EQ_U64(st.free_events, 0, "无关事件未污染 free_events");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象不受影响");

    /* 命中账本的 cache_free 才应真正释放对象 */
    {
        struct km_mem_event f = ev_free(0x9000);

        f.flags |= KM_MEM_EVENT_F_FROM_CACHE_FREE;

        CHECK(ledger_is_tracked_address(l, f.address) == 1, "命中确认");
        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 0, "命中的 cache_free 成功释放");
    CHECK_EQ_U64(st.unmatched_free, 0, "仍无未匹配计数");

    ledger_destroy(l);
}

/*
 * 回归测试：未命中账本的 bulk_free 事件不得污染账本。
 *
 * kmem_cache_free_bulk 也可能被非 kmalloc 的调用方使用。
 * 必须与 cache_free 一样先在消费线程预过滤，
 * 否则无关地址会冲刷复用缓存并虚增 unmatched_free。
 */
static void test_bulk_free_prefilter(void)
{
    struct km_ledger *l = new_ledger();
    struct km_ledger_stats st;
    struct km_mem_event a;
    int i;

    printf("bulk_free 事件必须预过滤\n");
    CHECK(l != NULL, "账本初始化");

    a = ev_alloc(0xA000, 256);
    ledger_process_event(l, &a);
    CHECK(ledger_is_tracked_address(l, 0xA000) == 1, "活动地址被识别");

    for (i = 0; i < 1000; i++) {
        struct km_mem_event f = ev_free(0x700000 + (uint64_t)i * 0x10);

        f.flags |= KM_MEM_EVENT_F_FROM_BULK_FREE;

        if (!ledger_is_tracked_address(l, f.address))
            continue;

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.unmatched_free, 0, "无关 bulk_free 未污染 unmatched_free");
    CHECK_EQ_U64(st.free_events, 0, "无关 bulk_free 未污染 free_events");
    CHECK_EQ_U64(st.active_objects, 1, "活动对象不受影响");

    {
        struct km_mem_event f = ev_free(0xA000);

        f.flags |= KM_MEM_EVENT_F_FROM_BULK_FREE;

        CHECK(ledger_is_tracked_address(l, f.address) == 1, "命中确认");
        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.active_objects, 0, "命中的 bulk_free 成功释放");
    CHECK_EQ_U64(st.unmatched_free, 0, "仍无未匹配计数");

    /*
     * kfree_rcu sheaf 补采走同一套预过滤：
     * 它同样对所有 slab 对象生效，未命中账本的地址必须被丢弃。
     */
    for (i = 0; i < 1000; i++) {
        struct km_mem_event f = ev_free(0x900000 + (uint64_t)i * 0x10);

        f.flags |= KM_MEM_EVENT_F_FROM_KFREE_RCU;

        if (!ledger_is_tracked_address(l, f.address))
            continue;

        ledger_process_event(l, &f);
    }

    ledger_get_stats(l, &st);
    CHECK_EQ_U64(st.unmatched_free, 0, "无关 kfree_rcu 未污染 unmatched_free");
    CHECK_EQ_U64(st.active_objects, 0, "kfree_rcu 预过滤不影响账本状态");

    ledger_destroy(l);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 2 单元测试（Object Ledger）\n");
    printf("====================================================\n");
    printf("覆盖设计文档 §20.2 的 12 个必测用例\n\n");

    test_single_alloc_free();              /* 1 */
    test_multi_alloc_free();               /* 2 */
    test_alloc_never_freed();              /* 3 */
    test_free_unknown_address();           /* 4 */
    test_address_reuse();                  /* 5 */
    test_duplicate_alloc();                /* 6 */
    test_double_emit_dedup();              /* 6b */
    test_lost_alloc_then_free();           /* 7 */
    test_lost_free_then_realloc();         /* 8 */
    /* 9 队列满在阶段 1 的 test_phase1 中覆盖 */
    test_different_pid();                  /* 10 */
    test_zero_size_and_invalid_address();   /* 11 */
    test_capacity_and_growth();            /* 12 */

    /* 额外：稳定性与自洽性 */
    test_tombstone_probing();
    test_byte_accounting_consistency();
    test_byte_invariant_with_anomalies();
    test_byte_invariant_capacity_exceeded();
    test_long_running_bounded();

    /* 重复分配诊断（其判据逻辑本身必须正确） */
    test_diag_disabled_by_default();
    test_diag_captures_duplicate();
    test_diag_marks_late_free();
    test_diag_no_free_counts_as_unresolved();
    test_diag_verdict_double_emit();
    test_diag_verdict_real_reuse();
    test_diag_verdict_time_order();
    test_diag_gap_histogram_buckets();
    test_diag_verdict_bimodal();
    test_diag_cross_validation_by_cause();
    test_diag_size_evidence();
    test_diag_unmatched_hash_spread();
    test_diag_tombstone_no_break();
    test_diag_index_no_false_positive();
    test_diag_capacity_bound();
    test_cache_free_prefilter();
    test_bulk_free_prefilter();

    printf("\n----------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
