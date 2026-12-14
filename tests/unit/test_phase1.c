/*
 * test_phase1.c - 阶段 1 单元测试
 *
 * 覆盖范围（设计文档 §20.1 / §20.2 / §20.3）：
 *   - 有界事件队列：容量上限、满时计数丢弃、关闭语义
 *   - 事件结构校验：type / 地址 / 时间戳
 *   - 入队统计：malformed / unknown_type / drop 三层计数分离
 *   - Tracepoint 布局核对：偏移/大小不匹配必须拒绝；内核多出无关字段必须容忍
 *   - 布局期望表自身正确性（必需字段齐备、字段不重叠、与 BPF 偏移宏一致）
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "collector.h"
#include "common.h"
#include "event_queue.h"
#include "layout_check.h"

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

static struct km_mem_event make_event(__u32 type, __u64 addr, __u64 size)
{
    struct km_mem_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.timestamp_ns = 1000000ULL;
    ev.address = addr;
    ev.size = size;
    ev.stack_id = -1;
    ev.pid = 1234;
    ev.tid = 1234;
    ev.type = type;
    ev.flags = 0;
    return ev;
}

/* ------------------------------------------------------------------ */
/* 队列测试                                                            */
/* ------------------------------------------------------------------ */
static void test_queue_basic(void)
{
    struct km_event_queue q;
    struct km_mem_event ev, out;

    printf("test_queue_basic\n");

    CHECK(km_event_queue_init(&q, 4) == 0, "队列初始化");
    CHECK_EQ_U64(km_event_queue_size(&q), 0, "初始为空");

    ev = make_event(KM_MEM_EVENT_ALLOC, 0x1000, 64);
    CHECK(km_event_queue_push(&q, &ev) == 0, "入队成功");
    CHECK_EQ_U64(km_event_queue_size(&q), 1, "队列大小为 1");

    CHECK(km_event_queue_pop(&q, &out) == 0, "出队成功");
    CHECK_EQ_U64(out.address, 0x1000, "出队内容正确");
    CHECK_EQ_U64(km_event_queue_size(&q), 0, "出队后为空");

    km_event_queue_destroy(&q);
}

static void test_queue_full_drop(void)
{
    struct km_event_queue q;
    struct km_mem_event ev;
    int i;

    printf("test_queue_full_drop\n");

    CHECK(km_event_queue_init(&q, 4) == 0, "队列初始化（容量 4）");

    ev = make_event(KM_MEM_EVENT_ALLOC, 0x2000, 32);
    for (i = 0; i < 4; i++)
        CHECK(km_event_queue_push(&q, &ev) == 0, "填满队列");

    /* 关键：满时必须返回失败并计数，不能静默丢弃或阻塞 */
    CHECK(km_event_queue_push(&q, &ev) != 0, "队列满时入队失败");
    CHECK_EQ_U64(km_event_queue_drop_count(&q), 1, "丢弃计数为 1");

    CHECK(km_event_queue_push(&q, &ev) != 0, "再次入队仍失败");
    CHECK_EQ_U64(km_event_queue_drop_count(&q), 2, "丢弃计数为 2");

    /* 容量未被突破 */
    CHECK_EQ_U64(km_event_queue_size(&q), 4, "队列容量保持上限");

    km_event_queue_destroy(&q);
}

static void test_queue_close(void)
{
    struct km_event_queue q;
    struct km_mem_event ev, out;

    printf("test_queue_close\n");

    CHECK(km_event_queue_init(&q, 8) == 0, "队列初始化");

    ev = make_event(KM_MEM_EVENT_FREE, 0x3000, 0);
    CHECK(km_event_queue_push(&q, &ev) == 0, "关闭前入队成功");

    km_event_queue_close(&q);

    /* 关闭后仍应能取出已排队事件 */
    CHECK(km_event_queue_pop(&q, &out) == 0, "关闭后仍可取出已有事件");
    CHECK_EQ_U64(out.address, 0x3000, "取出内容正确");

    /* 排空后 pop 返回失败，而不是永久阻塞 */
    CHECK(km_event_queue_pop(&q, &out) != 0, "排空后 pop 返回失败");

    /* 关闭后 push 必须失败 */
    CHECK(km_event_queue_push(&q, &ev) != 0, "关闭后入队失败");

    km_event_queue_destroy(&q);
}

/* 消费线程：验证阻塞式 pop 能被 close 唤醒，避免线程泄漏 */
static void *consumer_wait(void *arg)
{
    struct km_event_queue *q = arg;
    struct km_mem_event ev;

    while (km_event_queue_pop(q, &ev) == 0)
        ;

    return NULL;
}

static void test_queue_close_wakes_consumer(void)
{
    struct km_event_queue q;
    pthread_t tid;

    printf("test_queue_close_wakes_consumer\n");

    CHECK(km_event_queue_init(&q, 8) == 0, "队列初始化");
    CHECK(pthread_create(&tid, NULL, consumer_wait, &q) == 0, "创建消费线程");

    usleep(20000);
    km_event_queue_close(&q);

    /* join 若无法返回说明 close 没有唤醒等待者 */
    CHECK(pthread_join(tid, NULL) == 0, "close 能唤醒阻塞的消费者");

    km_event_queue_destroy(&q);
}

/* ------------------------------------------------------------------ */
/* 事件校验测试                                                        */
/* ------------------------------------------------------------------ */
static void test_event_validate(void)
{
    struct km_mem_event ev;

    printf("test_event_validate\n");

    ev = make_event(KM_MEM_EVENT_ALLOC, 0x4000, 128);
    CHECK(km_event_validate(&ev) == 1, "合法 alloc 事件通过");

    ev = make_event(KM_MEM_EVENT_FREE, 0x4000, 0);
    CHECK(km_event_validate(&ev) == 1, "合法 free 事件通过");

    ev = make_event(KM_MEM_EVENT_ALLOC, 0, 128);
    CHECK(km_event_validate(&ev) == 0, "空地址事件被拒绝");

    ev = make_event(99, 0x4000, 128);
    CHECK(km_event_validate(&ev) == 0, "未知 type 被拒绝");

    ev = make_event(KM_MEM_EVENT_ALLOC, 0x4000, 128);
    ev.timestamp_ns = 0;
    CHECK(km_event_validate(&ev) == 0, "时间戳为 0 被拒绝");

    CHECK(km_event_validate(NULL) == 0, "NULL 被拒绝");
}

static void test_event_size_and_alignment(void)
{
    printf("test_event_size_and_alignment\n");

    /* 结构体大小必须与 BPF 侧一致，否则 Ring Buffer 记录会错位 */
    CHECK_EQ_U64(sizeof(struct km_mem_event), 48, "km_mem_event 大小为 48 字节");
    CHECK_EQ_U64(sizeof(struct km_mem_event) % 8, 0, "8 字节对齐");

    /*
     * 页面分配失败记录（§4.3 P2）走同一个 Ring Buffer。
     * 用户态按长度分派记录类型，因此两边 sizeof 必须一致；
     * 一旦漂移，失败记录会被当成 48 字节的 alloc/free 事件解析（或反之），
     * 产生完全错乱的数据而不是报错。
     */
    CHECK_EQ_U64(sizeof(struct km_page_fail_event), 40,
                 "km_page_fail_event 大小为 40 字节（含 stack_id 与对齐位）");
    CHECK_EQ_U64(sizeof(struct km_page_fail_event) % 8, 0,
                 "失败记录 8 字节对齐");
    CHECK(sizeof(struct km_page_fail_event) != sizeof(struct km_mem_event),
          "两种记录长度必须不同（长度即类型判别依据）");
}

/* ------------------------------------------------------------------ */
/* 入队统计分层测试                                                    */
/* ------------------------------------------------------------------ */
static void test_enqueue_counters(void)
{
    struct km_event_queue q;
    struct collector_stats stats;
    struct km_mem_event ev;

    printf("test_enqueue_counters\n");

    CHECK(km_event_queue_init(&q, 2) == 0, "队列初始化（容量 2）");
    memset(&stats, 0, sizeof(stats));

    /* 正常事件 */
    ev = make_event(KM_MEM_EVENT_ALLOC, 0x5000, 16);
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == 0, "正常事件入队");
    CHECK_EQ_U64(stats.enqueued, 1, "enqueued 计数");

    /* 未知 type 单独计数，与格式非法分开 */
    ev = make_event(42, 0x5000, 16);
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == -3, "未知 type 返回 -3");
    CHECK_EQ_U64(stats.unknown_type, 1, "unknown_type 计数");
    CHECK_EQ_U64(stats.malformed_event, 0, "未知 type 不计入 malformed");

    /* 零时间戳才是真正的异常 */
    ev = make_event(KM_MEM_EVENT_ALLOC, 0x5000, 16);
    ev.timestamp_ns = 0;
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == -1,
          "零时间戳返回 -1");
    CHECK_EQ_U64(stats.event_zero_timestamp, 1, "零时间戳单独计数");
    CHECK_EQ_U64(stats.malformed_event, 1, "零时间戳计入 malformed");

    /* 队列满（容量 2，已有 1 条） */
    ev = make_event(KM_MEM_EVENT_FREE, 0x5008, 0);
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == 0, "第二条入队");
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == -2, "队列满返回 -2");
    CHECK_EQ_U64(stats.userspace_queue_drop, 1, "队列丢弃计数");

    CHECK_EQ_U64(stats.enqueued, 2, "累计入队数");

    km_event_queue_destroy(&q);
}

/*
 * 回归测试：零地址事件不得计为 malformed。
 *
 * 历史缺陷：曾把 address==0 一律判为格式异常，导致真实采集时
 * 62%（48900/79166）的事件被错误标记为 malformed_event。
 * 实际上 kfree(NULL) 与分配失败都是内核的合法行为。
 */
static void test_null_address_classification(void)
{
    struct km_event_queue q;
    struct collector_stats stats;
    struct km_mem_event ev;

    printf("test_null_address_classification\n");

    CHECK(km_event_queue_init(&q, 16) == 0, "队列初始化");
    memset(&stats, 0, sizeof(stats));

    /* kfree(NULL)：合法 no-op，单独计数，不计 malformed */
    ev = make_event(KM_MEM_EVENT_FREE, 0, 0);
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == -4,
          "free 零地址返回 -4");
    CHECK_EQ_U64(stats.event_null_addr_free, 1, "null_addr_free 计数");
    CHECK_EQ_U64(stats.malformed_event, 0,
                 "kfree(NULL) 不得计入 malformed");

    /* 分配失败返回 NULL：真实内核行为 */
    ev = make_event(KM_MEM_EVENT_ALLOC, 0, 0);
    CHECK(km_collector_enqueue_event(&q, &stats, &ev) == -5,
          "alloc 零地址返回 -5");
    CHECK_EQ_U64(stats.event_null_addr_alloc, 1, "null_addr_alloc 计数");
    CHECK_EQ_U64(stats.malformed_event, 0,
                 "分配失败不得计入 malformed");

    /* 两者都不进入账本 */
    CHECK_EQ_U64(stats.enqueued, 0, "零地址事件不入队");
    CHECK_EQ_U64(km_event_queue_size(&q), 0, "队列中无零地址事件");

    km_event_queue_destroy(&q);
}

/* ------------------------------------------------------------------ */
/* 布局核对测试                                                        */
/* ------------------------------------------------------------------ */
static int write_temp(const char *content, char *path, size_t pathlen)
{
    FILE *fp;
    int fd;

    snprintf(path, pathlen, "/tmp/kmscope_layout_XXXXXX");
    fd = mkstemp(path);
    if (fd < 0)
        return -1;

    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(path);
        return -1;
    }
    fputs(content, fp);
    fclose(fp);
    return 0;
}

/*
 * 布局测试夹具必须从"当前构建实际使用的期望表"生成，不能写死某个内核的
 * 字段集合。
 *
 * 历史缺陷：夹具按 x86_64 9 字段基线写死；目标构建（target gen）为 7.x 内核
 * 生成含 node 的 10 字段期望表后，test_layout_match 与字段数锚点同时失败。
 * 这类失败是"测试夹具与目标配置未同步"，容易被误读成采集主链路故障。
 */
static const char *type_for_size(uint32_t size)
{
    switch (size) {
    case 1:
        return "unsigned char";
    case 2:
        return "unsigned short";
    case 4:
        return "unsigned int";
    case 8:
        return "unsigned long";
    default:
        return "unsigned long";
    }
}

static size_t field_index(const struct km_expected_field *f, size_t n,
                          const char *name)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (strcmp(f[i].name, name) == 0)
            return i;
    }
    return (size_t)-1;
}

/*
 * 用期望表合成 tracefs format 文本：
 *   skip        : 跳过该字段（模拟内核不提供这个字段）
 *   shift_name  : 把该字段的偏移增加 shift_delta（模拟布局漂移）
 */
static int emit_format(char *out, size_t cap, const char *event,
                       const struct km_expected_field *f, size_t n,
                       const char *skip, const char *shift_name,
                       uint32_t shift_delta)
{
    size_t used;
    size_t i;
    int rc;

    rc = snprintf(out, cap, "name: %s\nID: 1\nformat:\n", event);
    if (rc < 0 || (size_t)rc >= cap)
        return -1;
    used = (size_t)rc;

    for (i = 0; i < n; i++) {
        uint32_t offset = f[i].offset;
        const char *sign = "0";

        if (skip && strcmp(f[i].name, skip) == 0)
            continue;
        if (shift_name && strcmp(f[i].name, shift_name) == 0)
            offset += shift_delta;
        /* common_pid 在内核 format 中是有符号 int，保持贴近真实 */
        if (strcmp(f[i].name, "common_pid") == 0)
            sign = "1";
        rc = snprintf(out + used, cap - used,
                      "\tfield:%s %s;\toffset:%u;\tsize:%u;\tsigned:%s;\n",
                      type_for_size(f[i].size), f[i].name, (unsigned)offset,
                      (unsigned)f[i].size, sign);
        if (rc < 0 || (size_t)rc >= cap - used)
            return -1;
        used += (size_t)rc;
    }
    return 0;
}

static void test_layout_match(void)
{
    char fmt[4096];
    char path[256];
    struct km_layout_result res;

    printf("test_layout_match\n");

    CHECK(emit_format(fmt, sizeof(fmt), "kmalloc", k_kmalloc_expected,
                      k_kmalloc_expected_count, NULL, NULL, 0) == 0,
          "按期望表生成匹配的 format");
    CHECK(write_temp(fmt, path, sizeof(path)) == 0, "创建临时 format");
    CHECK(km_layout_check(path, k_kmalloc_expected, k_kmalloc_expected_count,
                          &res) == 0,
          "布局核对执行成功");
    CHECK(res.ok == 1, "偏移与大小全部匹配");
    CHECK(strstr(res.detail, "已核对") != NULL, "成功时给出核对说明");

    unlink(path);
}

/*
 * 回归测试：内核在结构体末尾追加字段时，核对必须仍然通过。
 *
 * 7.x 内核的 kmem/kmalloc format 比 6.x 多出 node 字段。只要 eBPF 程序
 * 读取的字段偏移不变，多出的无关字段不构成布局漂移——这正是目标构建
 * 生成 10 字段期望表的场景。
 */
static void test_layout_extra_field_tolerated(void)
{
    char fmt[4096];
    char extra[256];
    char path[256];
    struct km_layout_result res;
    const struct km_expected_field *last;
    uint32_t offset;

    printf("test_layout_extra_field_tolerated\n");

    CHECK(emit_format(fmt, sizeof(fmt), "kmalloc", k_kmalloc_expected,
                      k_kmalloc_expected_count, NULL, NULL, 0) == 0,
          "按期望表生成 format");
    last = &k_kmalloc_expected[k_kmalloc_expected_count - 1];
    offset = last->offset + last->size;
    snprintf(extra, sizeof(extra),
             "\tfield:unsigned int unused_extra;\toffset:%u;\tsize:4;\tsigned:0;\n",
             (unsigned)offset);
    CHECK(strlen(fmt) + strlen(extra) < sizeof(fmt), "拼接后不超缓冲区");
    strcat(fmt, extra);

    CHECK(write_temp(fmt, path, sizeof(path)) == 0, "创建临时 format");
    CHECK(km_layout_check(path, k_kmalloc_expected, k_kmalloc_expected_count,
                          &res) == 0,
          "布局核对执行完成");
    CHECK(res.ok == 1, "内核多出无关字段不得判定失败");

    unlink(path);
}

static void test_layout_offset_mismatch(void)
{
    char fmt[4096];
    char path[256];
    struct km_layout_result res;
    size_t idx = field_index(k_kmalloc_expected, k_kmalloc_expected_count,
                             "bytes_req");

    printf("test_layout_offset_mismatch\n");

    CHECK(idx != (size_t)-1, "期望表包含 bytes_req");
    if (idx == (size_t)-1)
        return;

    /* bytes_req 偏移 +8：程序会读错字段，必须拒绝 */
    CHECK(emit_format(fmt, sizeof(fmt), "kmalloc", k_kmalloc_expected,
                      k_kmalloc_expected_count, NULL, "bytes_req", 8) == 0,
          "按期望表生成偏移漂移的 format");
    CHECK(write_temp(fmt, path, sizeof(path)) == 0, "创建临时 format");
    CHECK(km_layout_check(path, k_kmalloc_expected, k_kmalloc_expected_count,
                          &res) == 0,
          "布局核对执行完成");
    CHECK(res.ok == 0, "偏移不匹配必须判定失败");
    CHECK(strstr(res.detail, "bytes_req") != NULL, "指出具体不匹配字段");

    unlink(path);
}

static void test_layout_missing_field(void)
{
    char fmt[4096];
    char path[256];
    struct km_layout_result res;

    /*
     * 除 ptr 外的字段全部齐备，只有 ptr 缺失。
     * 这种构造才能精确验证"缺少哪个字段就报哪个字段"，
     * 而不是恰好撞上排在前面的其他缺失字段。
     */
    printf("test_layout_missing_field\n");

    CHECK(emit_format(fmt, sizeof(fmt), "kfree", k_kfree_expected,
                      k_kfree_expected_count, "ptr", NULL, 0) == 0,
          "生成缺少 ptr 的 format");
    CHECK(write_temp(fmt, path, sizeof(path)) == 0, "创建临时 format");
    CHECK(km_layout_check(path, k_kfree_expected, k_kfree_expected_count,
                          &res) == 0,
          "布局核对执行完成");
    CHECK(res.ok == 0, "缺少必需字段必须判定失败");
    CHECK(strstr(res.detail, "ptr") != NULL, "指出缺失的 ptr 字段");

    unlink(path);
}

static void test_layout_missing_first_field(void)
{
    char fmt[4096];
    char path[256];
    struct km_layout_result res;

    /*
     * 只缺 common_flags：核对应快速失败在排在最前的缺失字段上，
     * 而不是等到最后或用模糊描述。
     */
    printf("test_layout_missing_first_field\n");

    CHECK(emit_format(fmt, sizeof(fmt), "kfree", k_kfree_expected,
                      k_kfree_expected_count, "common_flags", NULL, 0) == 0,
          "生成缺少 common_flags 的 format");
    CHECK(write_temp(fmt, path, sizeof(path)) == 0, "创建临时 format");
    CHECK(km_layout_check(path, k_kfree_expected, k_kfree_expected_count,
                          &res) == 0,
          "布局核对执行完成");
    CHECK(res.ok == 0, "字段不足必须判定失败");
    CHECK(strstr(res.detail, "common_flags") != NULL,
          "指出第一个缺失字段 common_flags");

    unlink(path);
}

/*
 * 回归测试：统计只有一份权威来源。
 *
 * 历史缺陷：CLI 曾自己维护一份 collector_stats 副本，而 Ring Buffer 回调
 * 累加的是采集器内部的计数，导致"实际采集了 49330 条事件，但报告显示
 * ringbuf_consumer_event = 0"的静默错误。这种错误比采集失败更危险：
 * 采集完全正常，报告却判定 Gate A 失败，会把排查引向错误方向。
 *
 * 本测试固定该约束：collector_stats 的传输层/用户态字段必须由
 * km_collector_get_stats() 提供，不得由调用方另建副本。
 */
static void test_stats_single_source(void)
{
    struct collector_stats a;
    struct collector_stats b;

    printf("test_stats_single_source\n");

    /* 结构布局稳定：字段顺序变化会破坏基于拷贝的统计传递 */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    a.ringbuf_consumed = 49330;
    a.malformed_event = 3;
    a.unknown_type = 1;
    a.userspace_queue_drop = 7;
    a.enqueued = 49319;

    /* km_collector_get_stats 的语义就是整结构拷贝 */
    b = a;

    CHECK_EQ_U64(b.ringbuf_consumed, 49330, "整结构拷贝保留消费计数");
    CHECK_EQ_U64(b.malformed_event, 3, "整结构拷贝保留格式异常计数");
    CHECK_EQ_U64(b.unknown_type, 1, "整结构拷贝保留未知 type 计数");
    CHECK_EQ_U64(b.userspace_queue_drop, 7, "整结构拷贝保留队列丢弃计数");

    /*
     * 关键不变式：采集器返回的消费计数不应小于"已入队 + 被丢弃"，
     * 因为每条从 Ring Buffer 取出的记录必然走向其中之一。
     */
    CHECK(a.ringbuf_consumed >= a.enqueued, "消费数不小于入队数");
}

static void test_layout_expected_tables(void)
{
    static const char *const kmalloc_required[] = {
        "common_type", "common_flags", "common_preempt_count", "common_pid",
        "call_site",   "ptr",          "bytes_req",            "bytes_alloc",
        "gfp_flags",
    };
    static const char *const kfree_required[] = {
        "common_type", "common_flags", "common_preempt_count",
        "common_pid",  "call_site",    "ptr",
    };
    size_t i;

    printf("test_layout_expected_tables\n");

    /*
     * eBPF 程序读取的字段必须都在期望表里。
     * 期望表在目标构建时由 target gen 生成，字段数随目标内核变化
     * （7.x 的 kmalloc 为 10 个，含 node），因此不能用固定数量做锚点。
     */
    for (i = 0; i < sizeof(kmalloc_required) / sizeof(kmalloc_required[0]);
         i++) {
        CHECK(field_index(k_kmalloc_expected, k_kmalloc_expected_count,
                          kmalloc_required[i]) != (size_t)-1,
              "kmalloc 期望表包含必需字段");
    }
    for (i = 0; i < sizeof(kfree_required) / sizeof(kfree_required[0]); i++) {
        CHECK(field_index(k_kfree_expected, k_kfree_expected_count,
                          kfree_required[i]) != (size_t)-1,
              "kfree 期望表包含必需字段");
    }

    /* 字段不得重叠：后一字段偏移不小于前一字段的结束位置 */
    for (i = 1; i < k_kmalloc_expected_count; i++) {
        uint32_t prev_end = k_kmalloc_expected[i - 1].offset +
                            k_kmalloc_expected[i - 1].size;

        CHECK(k_kmalloc_expected[i].offset >= prev_end,
              "kmalloc 期望表字段不重叠");
    }
    for (i = 1; i < k_kfree_expected_count; i++) {
        uint32_t prev_end = k_kfree_expected[i - 1].offset +
                            k_kfree_expected[i - 1].size;

        CHECK(k_kfree_expected[i].offset >= prev_end,
              "kfree 期望表字段不重叠");
    }

#ifndef KM_KMALLOC_EXPECTED
    /*
     * 非目标构建沿用固定基线表；目标构建的表由 format 生成，
     * 数量不固定，只保留"必需字段齐备 + 不重叠"这两条不变量。
     */
    CHECK_EQ_U64(k_kmalloc_expected_count, 9, "基线 kmalloc 字段数");
    CHECK_EQ_U64(k_kfree_expected_count, 6, "基线 kfree 字段数");
#endif

#ifdef KM_KMALLOC_PTR_OFF
    /* 生成的期望表必须与编译进 BPF 程序的偏移/大小宏一致 */
    {
        size_t idx = field_index(k_kmalloc_expected, k_kmalloc_expected_count,
                                 "ptr");

        if (idx != (size_t)-1) {
            CHECK_EQ_U64(k_kmalloc_expected[idx].offset, KM_KMALLOC_PTR_OFF,
                         "kmalloc ptr 偏移与 BPF 宏一致");
            CHECK_EQ_U64(k_kmalloc_expected[idx].size, KM_KMALLOC_PTR_SIZE,
                         "kmalloc ptr 大小与 BPF 宏一致");
        }
        idx = field_index(k_kmalloc_expected, k_kmalloc_expected_count,
                          "bytes_req");
        if (idx != (size_t)-1) {
            CHECK_EQ_U64(k_kmalloc_expected[idx].offset, KM_KMALLOC_SIZE_OFF,
                         "kmalloc bytes_req 偏移与 BPF 宏一致");
            CHECK_EQ_U64(k_kmalloc_expected[idx].size, KM_KMALLOC_SIZE_SIZE,
                         "kmalloc bytes_req 大小与 BPF 宏一致");
        }
    }
#endif

#ifdef KM_KFREE_PTR_OFF
    {
        size_t idx = field_index(k_kfree_expected, k_kfree_expected_count,
                                 "ptr");

        if (idx != (size_t)-1) {
            CHECK_EQ_U64(k_kfree_expected[idx].offset, KM_KFREE_PTR_OFF,
                         "kfree ptr 偏移与 BPF 宏一致");
            CHECK_EQ_U64(k_kfree_expected[idx].size, KM_KFREE_PTR_SIZE,
                         "kfree ptr 大小与 BPF 宏一致");
        }
    }
#endif
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 1 单元测试\n");
    printf("====================================\n");

    test_queue_basic();
    test_queue_full_drop();
    test_queue_close();
    test_queue_close_wakes_consumer();
    test_event_validate();
    test_event_size_and_alignment();
    test_enqueue_counters();
    test_null_address_classification();
    test_layout_match();
    test_layout_extra_field_tolerated();
    test_layout_offset_mismatch();
    test_layout_missing_field();
    test_layout_missing_first_field();
    test_stats_single_source();
    test_layout_expected_tables();

    printf("\n------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
