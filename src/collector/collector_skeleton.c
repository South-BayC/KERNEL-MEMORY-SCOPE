/*
 * collector_skeleton.c - 加载路径 A：bpftool gen skeleton
 *
 * 设计依据：设计文档 V1.1 §5.1（BPF Loader）、§6.2（libbpf 主流工作流）
 *
 * 与 manual 路径的差异仅在于"如何打开/加载/附加"：
 *   - skeleton 把 map、program、link 全部生成为强类型字段，
 *     编译期即可发现名字拼错，无需字符串查找；
 *   - open/load/attach 各自一行，样板代码极少。
 *
 * 版本风险（必须在构建时处理）：
 *   生成 skeleton 的 bpftool 自带 libbpf 版本可能高于系统运行库。
 *   CMake 已校验生成文件的所需版本，不满足时该路径不参与构建。
 *
 * 注意：skeleton 的 op 选项结构体是生成产物的一部分，
 * 因此本文件必须在 mem_events.skel.h 生成之后才能编译。
 */
#include "collector.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "layout_check.h"
#include "mem_events.skel.h"
#include "page_fail.h"
#include "tracefs.h"

/*
 * perf 传输（KM_HAVE_RINGBUF=0）尚未在 skeleton 路径实现：
 * skeleton 代码直接引用 skel->maps.events，而 perf 构建里该 map 名为
 * events_perf。与其在运行时给出难以理解的错误，不如在编译期明确拒绝，
 * 并指向默认的 manual 加载路径。
 */
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
#error "skeleton 加载路径暂不支持 perf 传输；请用 -DKMSCOPE_LOADER=manual 构建 <5.8 目标"
#endif

struct km_collector {
    struct mem_events_bpf *skel;

    /*
     * 注意：libbpf 生成的 skeleton 结构体里没有 ring_buffer 字段。
     * Ring Buffer 消费者必须由调用方自行创建和持有，不能挂到 skel 上。
     */
    struct ring_buffer *rb;

    struct collector_config cfg;
    struct collector_stats stats;
    char tracefs_root[256];
    int stopped;
    int attached;

    struct km_event_queue *queue;
};

static int libbpf_print_cb(enum libbpf_print_level level, const char *format,
                           va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, format, args);
}

static void install_libbpf_logger(void)
{
    static int installed = 0;

    if (!installed) {
        libbpf_set_print(libbpf_print_cb);
        installed = 1;
    }
}

static int check_layout(const char *root, const char *event,
                        const struct km_expected_field *expected, size_t count,
                        char *errbuf, size_t errlen)
{
    char path[512];
    struct km_layout_result res;
    int n = snprintf(path, sizeof(path), "%s/events/%s/format", root, event);

    if (n < 0 || (size_t)n >= sizeof(path)) {
        snprintf(errbuf, errlen, "构造 format 路径失败: %s", event);
        return -1;
    }

    if (km_layout_check(path, expected, count, &res) != 0) {
        snprintf(errbuf, errlen, "布局核对异常: %s", event);
        return -1;
    }

    if (!res.ok) {
        snprintf(errbuf, errlen, "%s 布局核对失败: %.400s", event, res.detail);
        return -1;
    }
    return 0;
}

static int on_ringbuf_event(void *ctx, void *data, size_t size)
{
    struct km_collector *c = ctx;

    if (!c)
        return 0;

    c->stats.ringbuf_consumed++;

    if (size == sizeof(struct km_page_fail_event)) {
        if (!c->cfg.enable_page_fail) {
            c->stats.malformed_event++;
            return 0;
        }
        page_fail_stats_on_event(&c->stats.page_fail,
                                 (const struct km_page_fail_event *)data);
        return 0;
    }

    if (size != sizeof(struct km_mem_event)) {
        c->stats.event_size_mismatch++;
        c->stats.malformed_event++;
        return 0;
    }

    if (!c->queue) {
        c->stats.malformed_event++;
        return 0;
    }

    km_collector_enqueue_event(c->queue, &c->stats,
                              (const struct km_mem_event *)data);
    return 0;
}

int km_collector_open(const struct collector_config *cfg,
                      struct km_collector **out, char *errbuf, size_t errlen)
{
    struct km_collector *c;
    struct tracefs_location loc;
    int rc;

    if (!out)
        return -1;

    *out = NULL;
    install_libbpf_logger();

    c = calloc(1, sizeof(*c));
    if (!c) {
        if (errbuf)
            snprintf(errbuf, errlen, "内存分配失败");
        return -1;
    }

    if (cfg)
        c->cfg = *cfg;
    else {
        c->cfg.bpf_obj_path = NULL;
        c->cfg.enable_alloc = 1;
        c->cfg.enable_free = 1;
        c->cfg.enable_cache_free = 0;
        c->cfg.enable_bulk_free = 0;
        c->cfg.ring_buffer_bytes = 8u << 20;
        c->cfg.queue_capacity = 65536;
    }

    /*
     * 与 manual 路径一致：失败事件统计不能只靠 calloc 清零。
     * page_fail_stats_init 把"探针自证"字段置为 -1（未核对），
     * 避免未启用 --page-fail 的会话把"没采集"渲染成"采集了且为零"。
     */
    page_fail_stats_init(&c->stats.page_fail);

    /*
     * skeleton 路径尚未实现 cache_free 补采。
     * 必须显式拒绝，不能静默忽略用户的 --cache-free 请求——
     * 否则用户会以为补采已生效，拿到无法解释的数据。
     */
    if (c->cfg.enable_cache_free) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "skeleton 加载路径尚未实现 --cache-free；"
                     "请使用默认的 manual 路径（-DKMSCOPE_LOADER=manual）");
        free(c);
        return -1;
    }

    /*
     * skeleton 路径同样未实现 bulk_free 补采：它需要按 CPU 逐条挂载
     * kprobe，skeleton 的自动附加无法表达这种挂载方式。
     */
    if (c->cfg.enable_bulk_free) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "skeleton 加载路径尚未实现 --bulk-free；"
                     "请使用默认的 manual 路径（-DKMSCOPE_LOADER=manual）");
        free(c);
        return -1;
    }

    /*
     * 页面分配失败探针同理必须显式拒绝。
     *
     * 原因不是"没写"，而是 skeleton 的 attach 会对 SEC("kprobe")
     * 之外的全部程序做自动附加，而失败探针需要按目标内核实际存在的
     * 符号（__alloc_frozen_pages_noprof / __alloc_pages_noprof /
     * __alloc_pages）三选一挂载；skeleton 强类型路径无法在运行时选择
     * 符号，静默只挂一半会给出"0 次失败"的错误结论。
     * 因此宁可拒绝，也不给不可解释的数据。
     */
    if (c->cfg.enable_page_fail) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "skeleton 加载路径尚未实现 --page-fail；"
                     "请使用默认的 manual 路径（-DKMSCOPE_LOADER=manual）");
        free(c);
        return -1;
    }

    /* skeleton 已嵌入对象文件，不依赖外部 .o 路径 */
    if (tracefs_locate(&loc) != KM_OK || !loc.found) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "tracefs 不可用，无法核对 Tracepoint 布局；"
                     "请以 root 运行或先挂载 tracefs");
        free(c);
        return -1;
    }
    km_strlcpy(c->tracefs_root, loc.root, sizeof(c->tracefs_root));

    c->skel = mem_events_bpf__open();
    if (!c->skel) {
        if (errbuf)
            snprintf(errbuf, errlen, "skeleton open 失败");
        free(c);
        return -1;
    }

    if (c->cfg.ring_buffer_bytes > 0) {
        /* skeleton 暴露强类型的 map 指针，直接设置即可 */
        rc = bpf_map__set_max_entries(c->skel->maps.events,
                                      c->cfg.ring_buffer_bytes);
        if (rc != 0) {
            if (errbuf)
                snprintf(errbuf, errlen, "设置 Ring Buffer 大小失败: %.300s",
                         strerror(-rc));
            mem_events_bpf__destroy(c->skel);
            free(c);
            return -1;
        }
    }

    rc = mem_events_bpf__load(c->skel);
    if (rc != 0) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "加载 BPF 对象失败: %.300s（verifier 输出见 stderr）",
                     strerror(-rc));
        mem_events_bpf__destroy(c->skel);
        free(c);
        return -1;
    }

    *out = c;
    return 0;
}

int km_collector_attach(struct km_collector *c, char *errbuf, size_t errlen)
{
    int attached = 0;

    if (!c)
        return -1;

    if (c->cfg.enable_alloc) {
        if (check_layout(c->tracefs_root, "kmem/kmalloc", k_kmalloc_expected,
                         k_kmalloc_expected_count, errbuf, errlen) != 0)
            return -1;
        attached++;
    }

    if (c->cfg.enable_free) {
        if (check_layout(c->tracefs_root, "kmem/kfree", k_kfree_expected,
                         k_kfree_expected_count, errbuf, errlen) != 0)
            return -1;
        attached++;
    }

    if (attached == 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "没有任何 tracepoint 被附加（配置均为关闭）");
        return -1;
    }

    /*
     * skeleton 的 attach 会附加对象中全部带 SEC("tracepoint/...") 的程序。
     * 若配置只想采集 alloc，需要额外的选择性附加逻辑；
     * 阶段 1 的配置默认为两者全开，此处先按全量附加实现，并在
     * 报告中如实说明"实际启用"与"配置期望"的差异来源。
     */
    if (mem_events_bpf__attach(c->skel) != 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "skeleton attach 失败（详见 stderr）");
        return -1;
    }
    c->attached = 1;
    return 0;
}

int km_collector_open_transport(struct km_collector *c, struct km_event_queue *q)
{
    if (!c || !q)
        return -1;

    c->queue = q;

    if (!c->skel || !c->skel->maps.events)
        return -1;

    if (!c->rb) {
        c->rb = ring_buffer__new(bpf_map__fd(c->skel->maps.events),
                                 on_ringbuf_event, c, NULL);
        if (!c->rb)
            return -1;
    }
    return 0;
}

int km_collector_poll(struct km_collector *c, struct km_event_queue *q,
                      int timeout_ms)
{
    int rc;

    if (!c || !q)
        return -1;

    if (km_collector_open_transport(c, q) != 0)
        return -1;

    rc = ring_buffer__poll(c->rb, timeout_ms);
    if (rc < 0 && rc != -EINTR)
        return -1;
    return 0;
}

void km_collector_refresh_stats(struct km_collector *c,
                                struct collector_stats *stats)
{
    __u32 key = 0;
    __u64 value = 0;

    if (!c || !stats || !c->skel || !c->skel->maps.submit_fail)
        return;

    if (bpf_map__lookup_elem(c->skel->maps.submit_fail, &key, sizeof(key),
                             &value, sizeof(value), 0) == 0) {
        stats->kernel_submit_fail = value;
        stats->kernel_submit_fail_readable = 1;
    } else {
        stats->kernel_submit_fail_readable = 0;
    }
}

void km_collector_get_stats(const struct km_collector *c,
                            struct collector_stats *out)
{
    if (!c || !out)
        return;

    *out = c->stats;
}

void km_collector_get_cache_free_diag(const struct km_collector *c,
                                      struct collector_cache_free_diag *out)
{
    struct bpf_map *stat_map;
    __u32 key;
    __u64 val;

    if (!out)
        return;

    memset(out, 0, sizeof(*out));
    if (!c || !c->skel)
        return;

    /*
     * 用 bpf_object__find_map_by_name 而不是 skel->maps.xxx：
     * skeleton 的 map 字段是编译期生成的，map 增删会导致编译失败。
     * 按名字查找可以在 map 缺席时安全返回 NULL。
     */
    stat_map = bpf_object__find_map_by_name(c->skel->obj, "cache_free_stat");
    if (stat_map) {
        key = 0;
        val = 0;
        if (bpf_map__lookup_elem(stat_map, &key, sizeof(key), &val,
                                 sizeof(val), 0) == 0) {
            out->seen = val;
            out->stat_readable = 1;
        }
        key = 1;
        val = 0;
        if (bpf_map__lookup_elem(stat_map, &key, sizeof(key), &val,
                                 sizeof(val), 0) == 0)
            out->matched = val;
    }
}

void km_collector_get_bulk_free_diag(const struct km_collector *c,
                                     struct collector_bulk_free_diag *out)
{
    struct bpf_map *stat_map;
    __u32 key;
    __u64 val;

    if (!out)
        return;

    memset(out, 0, sizeof(*out));
    if (!c || !c->skel)
        return;

    stat_map = bpf_object__find_map_by_name(c->skel->obj, "bulk_free_stat");
    if (!stat_map)
        return;

    key = 0;
    val = 0;
    if (bpf_map__lookup_elem(stat_map, &key, sizeof(key), &val, sizeof(val),
                             0) == 0) {
        out->seen = val;
        out->stat_readable = 1;
    }
    key = 1;
    val = 0;
    if (bpf_map__lookup_elem(stat_map, &key, sizeof(key), &val, sizeof(val),
                             0) == 0)
        out->emitted = val;
    key = 2;
    val = 0;
    if (bpf_map__lookup_elem(stat_map, &key, sizeof(key), &val, sizeof(val),
                             0) == 0)
        out->skipped = val;
}

int km_collector_get_stack(const struct km_collector *c, int32_t stack_id,
                           uint64_t *frames, size_t max_frames)
{
    struct bpf_map *stacks_map;
    __u32 key;
    int rc;

    if (!c || !frames || max_frames == 0)
        return -1;

    if (stack_id < 0)
        return 0;

    if (!c->skel)
        return -1;

    stacks_map = bpf_object__find_map_by_name(c->skel->obj, "stacks");
    if (!stacks_map)
        return 0;

    key = (__u32)stack_id;
    rc = bpf_map__lookup_elem(stacks_map, &key, sizeof(key), frames,
                              max_frames * sizeof(uint64_t), 0);
    if (rc != 0)
        return 0;

    {
        size_t n = 0;

        while (n < max_frames && frames[n] != 0)
            n++;
        return (int)n;
    }
}

void km_collector_stop(struct km_collector *c)
{
    if (!c || c->stopped)
        return;

    c->stopped = 1;

    if (c->skel) {
        mem_events_bpf__detach(c->skel);
        c->attached = 0;
    }
    /*
     * 与 manual 加载器保持一致：先排空再释放。
     * 内核诊断计数在提交时就已自增，而 total 要等记录被取出才累加；
     * 直接释放会丢掉尾部记录，使 total 小于 synthetic_injected。
     */
    if (c->rb) {
        int spin;

        for (spin = 0; spin < 64; spin++) {
            if (ring_buffer__poll(c->rb, 0) <= 0)
                break;
        }
        ring_buffer__free(c->rb);
        c->rb = NULL;
    }
}

void km_collector_destroy(struct km_collector *c)
{
    if (!c)
        return;

    km_collector_stop(c);

    if (c->skel) {
        mem_events_bpf__destroy(c->skel);
        c->skel = NULL;
    }
    free(c);
}

const char *km_collector_loader_name(const struct km_collector *c)
{
    (void)c;
    return "skeleton";
}

void km_collector_set_queue(struct km_collector *c, struct km_event_queue *q)
{
    if (c)
        c->queue = q;
}
