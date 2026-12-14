/*
 * collector_manual.c - 加载路径 B：手写 libbpf 加载流程
 *
 * 设计依据：设计文档 V1.1 §5.1（BPF Loader）、§17.3（错误处理要求保留
 *           libbpf 错误上下文）
 *
 * 流程（每一步都可失败，且必须给出可诊断信息）：
 *   1. bpf_object__open_file      打开 ELF
 *   2. 设置 Ring Buffer 大小
 *   3. bpf_object__load           加载（verifier 在此阶段工作）
 *   4. 查找 ringbuf / submit_fail map
 *   5. ring_buffer__new           创建消费者
 *   6. 对每个 SEC("tracepoint/...") 程序：
 *        6a. 读目标 format，做布局核对
 *        6b. bpf_program__attach_tracepoint 附加
 *
 * 相比 skeleton 的优点：每一步状态可解释、可打印，便于展示完整加载链路。
 * 缺点：代码量大，字段/程序名靠字符串匹配，改名会静默失效（故加了存在性检查）。
 */
#include "collector.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/perf_event.h>

#include "common.h"
#include "fsutil.h"
#include "layout_check.h"
#include "page_fail.h"
#include "tracefs.h"

/*
 * 传输通道选择：与 BPF 侧共用 gen.py 生成的 KM_HAVE_RINGBUF。
 * 普通构建（未定义）视为 Ring Buffer，与历史行为一致。
 */
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
#define KM_TRANSPORT_PERF 1
#else
#define KM_TRANSPORT_PERF 0
#endif

struct km_collector {
    struct bpf_object *obj;
    struct ring_buffer *rb;
    struct perf_buffer *pb; /* KM_TRANSPORT_PERF 时使用 */
    struct bpf_map *events_map;
    struct bpf_map *submit_fail_map;

    struct bpf_program *prog_alloc;
    struct bpf_program *prog_free;
    struct bpf_program *prog_cache_free;
    struct bpf_program *prog_bulk_free;
    struct bpf_link *link_alloc;
    struct bpf_link *link_free;
    struct bpf_link *link_cache_free;

    /*
     * 延迟释放补采（kfree_rcu/kvfree_rcu）。
     *
     * 两条路径互斥，两个都挂：
     *   __kfree_rcu_sheaf   —— 6.18+/7.0 的 SLUB sheaf 快路径。实际释放点
     *                          在 static 的 __kmem_cache_free_bulk 里
     *                          （不可挂、无 tracepoint），入队函数是唯一
     *                          稳定且能拿到对象指针的挂载点。
     *   kmem_cache_free_bulk —— 老内核的 kvfree_rcu 批量通道，也是 sheaf
     *                          返回 false（跨 NUMA、无 sheaves、取不到空捆）
     *                          或 PREEMPT_RT 跳过 sheaf 时的实际释放点。
     *
     * 一条对象正常只走其中一条，因此同时挂载不会漏采；
     * 唯一例外是 sheaf 返回 false 的极少数回落：入队探针已上报过一次，
     * 稍后批量探针会再报一次，第二次因账本已移除记录而落入未命中，
     * 不影响账本正确性（详见 docs/phase2-object-ledger.md）。
     * 两者都是 per-CPU kprobe，逐 CPU 挂载。
     */
    struct bpf_program *prog_kfree_rcu_sheaf;
    struct bpf_link *link_kfree_rcu_sheaf[KM_PAGE_FAIL_MAX_CPUS];
    int kfree_rcu_cpu_count;
    int bulk_free_mode; /* enum km_bulk_free_mode */

    /*
     * kmem_cache_free_bulk 补采：kprobe 走 perf_event，同样是 per-CPU 的。
     * 批量回收可在任意 CPU 上执行，必须逐 CPU 挂载（原因见下方
     * attach_kprobe_entry_all_cpus 的说明）。
     */
    struct bpf_link *link_bulk_free[KM_PAGE_FAIL_MAX_CPUS];
    int bulk_free_cpu_count;

    /*
     * 页面分配失败探针（§4.3 P2）。
     *
     * 每个程序需要【每个在线 CPU 一条 link】：
     * kprobe 走 perf_event 的 kprobe PMU，内核在
     * trace_kprobe.c 里用 `this_cpu_ptr(call->perf_events)` 取事件，
     * 即 perf event 是 per-CPU 分区存储的。libbpf 的
     * bpf_program__attach_kprobe_opts() 把 cpu 固定写 0，
     * 于是只能收到 CPU 0 上的调用。
     *
     * 实测证据：改用 kprobe_multi(fprobe) 后 entry_seen 直接变 0
     * （__alloc_pages_noprof 属热路径、无 ftrace 插桩，fprobe 探不到）；
     * 而 perf kprobe 能探到但只报 CPU 0 的 1 次。
     * 因此回到 perf kprobe，并逐 CPU 挂载——这也是 bpftrace 的做法。
     */
    struct bpf_program *prog_page_entry;
    struct bpf_program *prog_page_exit;
    struct bpf_link *link_page_entry[KM_PAGE_FAIL_MAX_CPUS];
    struct bpf_link *link_page_exit[KM_PAGE_FAIL_MAX_CPUS];
    int page_fail_cpu_count;

    struct collector_config cfg;
    struct collector_stats stats;
    char tracefs_root[256];
    int stopped;

    /* Ring Buffer 回调的目标队列；由 km_collector_set_queue 绑定 */
    struct km_event_queue *queue;
};

/* libbpf 日志回调：把 verifier 输出直接透到 stderr，便于定位加载失败 */
static int libbpf_print_cb(enum libbpf_print_level level, const char *format,
                           va_list args)
{
    /* 只输出 warning 及以上，避免 debug 级别噪声淹没用户输出 */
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

/* 在 tracefs 中定位事件 format 路径 */
static int resolve_format_path(const char *root, const char *event, char *buf,
                               size_t len)
{
    int n = snprintf(buf, len, "%s/events/%s/format", root, event);

    if (n < 0 || (size_t)n >= len)
        return -1;
    return 0;
}

static int check_layout(const char *root, const char *event,
                        const struct km_expected_field *expected, size_t count,
                        char *errbuf, size_t errlen)
{
    char path[512];
    struct km_layout_result res;

    if (resolve_format_path(root, event, path, sizeof(path)) != 0) {
        snprintf(errbuf, errlen, "构造 format 路径失败: %s", event);
        return -1;
    }

    if (km_layout_check(path, expected, count, &res) != 0) {
        snprintf(errbuf, errlen, "布局核对异常: %s", event);
        return -1;
    }

    if (!res.ok) {
        /*
         * 布局不匹配时绝不附加。宁可采集不到事件，也不能产生错位数据
         * （§7.3 第 6 步：不匹配时报告失败原因，不得静默加载）。
         */
        snprintf(errbuf, errlen, "%s 布局核对失败: %.400s", event, res.detail);
        return -1;
    }

    return 0;
}

/* 把一条传输层记录转成统一事件并入队（ringbuf / perf 共用） */
static int dispatch_record(struct km_collector *c, const void *data, size_t size)
{
    if (!c)
        return 0;

    /*
     * 同一 events Ring Buffer 现在承载两种记录：
     *   sizeof(km_mem_event)      = 48：alloc/free 生命周期事件
     *   sizeof(km_page_fail_event)= 40：页面分配失败记录
     *
     * 按长度分派而不是给 km_mem_event 加字段：
     * 加字段会改掉 48 字节布局，影响账本、Ring Buffer 记录与既有会话
     * 兼容性（§8.2 结构不随意扩展）。两种记录时间戳语义相同（§14.1）。
     *
     * 注意：失败记录也计入 ringbuf_consumed（它是"从 Ring Buffer 取出的
     * 记录数"这一层的事实），但不进入账本。因此事件守恒等式
     * （取出数 = 零地址 + 账本处理）在启用 --page-fail 时不再成立，
     * 差额恰好等于 page_fail 记录数。补采事件（--cache-free /
     * --bulk-free）中被预过滤掉的未命中项同理。cli_collect 的守恒提示
     * 必须把这两类项都算进去，否则会显示一个无法解释的差额。
     */
    if (size == sizeof(struct km_page_fail_event)) {
        if (!c->cfg.enable_page_fail) {
            /*
             * 未启用却收到失败记录：说明探针没有随开关一起撤掉。
             * 属于编程错误，计入 malformed（会被质量判定看到），不静默吞掉。
             */
            c->stats.malformed_event++;
            return 0;
        }

        page_fail_stats_on_event(&c->stats.page_fail,
                                 (const struct km_page_fail_event *)data);
        return 0;
    }

    if (size != sizeof(struct km_mem_event)) {
        /*
         * 记录长度不符说明内核/用户态结构定义漂移：
         * 单独计数，与"事件内容异常"区分开（§9.3 分层统计）。
         */
        c->stats.event_size_mismatch++;
        c->stats.malformed_event++;
        return 0;
    }

    if (!c->queue) {
        /* 未绑定队列属于编程错误，不应计入数据质量 */
        c->stats.malformed_event++;
        return 0;
    }

    km_collector_enqueue_event(c->queue, &c->stats,
                              (const struct km_mem_event *)data);
    return 0;
}

#if !KM_TRANSPORT_PERF
/* Ring Buffer 回调：记录数计入 ringbuf_consumed（传输层取出的事实） */
static int on_ringbuf_event(void *ctx, void *data, size_t size)
{
    struct km_collector *c = ctx;

    if (!c)
        return 0;

    c->stats.ringbuf_consumed++;
    return dispatch_record(c, data, size);
}
#endif

#if KM_TRANSPORT_PERF
/*
 * perf 记录的封装在不同 libbpf/内核组合下不完全一致：
 * 有的是裸 48/40 字节，有的前面带 4 字节 RAW 长度，还有的尾部多 4 字节。
 * 不按固定偏移猜，而是用事件自身的字段做校验：
 *   alloc/free: timestamp != 0 且 type ∈ {ALLOC, FREE}
 *   page_fail : timestamp != 0 且 order 合法
 * 校验通过才接受，否则交给调用方记为格式异常。
 */
static int perf_looks_like_mem(const unsigned char *p, size_t len)
{
    __u64 ts;
    __u32 type;

    if (len < sizeof(struct km_mem_event))
        return 0;
    memcpy(&ts, p, sizeof(ts));
    memcpy(&type, p + 40, sizeof(type));
    return ts != 0 &&
           (type == KM_MEM_EVENT_ALLOC || type == KM_MEM_EVENT_FREE);
}

static int perf_looks_like_page_fail(const unsigned char *p, size_t len)
{
    __u64 ts;
    __u32 order;

    if (len < sizeof(struct km_page_fail_event))
        return 0;
    memcpy(&ts, p, sizeof(ts));
    memcpy(&order, p + 16, sizeof(order));
    return ts != 0 &&
           (order <= 63 || order == KM_PAGE_FAIL_ORDER_UNKNOWN);
}

/*
 * perf buffer 回调（<5.8 内核）。
 * 语义与 ringbuf 回调一致；ringbuf_consumed 字段沿用旧名，
 * 表示“从传输通道取出并交给用户态的记录数”。
 */
static void on_perf_event(void *ctx, int cpu, void *data, __u32 size)
{
    struct km_collector *c = ctx;
    const unsigned char *p = data;
    size_t len = (size_t)size;

    (void)cpu;
    if (!c)
        return;

    c->stats.ringbuf_consumed++;

    if (len != sizeof(struct km_mem_event) &&
        len != sizeof(struct km_page_fail_event)) {
        __u32 declared = 0;

        if (len > 4)
            memcpy(&declared, p, sizeof(declared));

        if (len > 4 && declared == len - 4) {
            /* 带 4 字节 RAW 长度前缀 */
            p += 4;
            len -= 4;
        } else if (perf_looks_like_mem(p, len)) {
            /* 尾部多出若干字节：按事件自身结构截取 */
            len = sizeof(struct km_mem_event);
        } else if (perf_looks_like_page_fail(p, len)) {
            len = sizeof(struct km_page_fail_event);
        } else {
            static int once;

            if (!once) {
                size_t i;

                once = 1;
                fprintf(stderr,
                        "诊断(perf): 无法识别的记录 len=%zu（mem=%zu "
                        "page_fail=%zu） 前 16 字节:",
                        len, sizeof(struct km_mem_event),
                        sizeof(struct km_page_fail_event));
                for (i = 0; i < len && i < 16; i++)
                    fprintf(stderr, " %02x", p[i]);
                fprintf(stderr, "\n");
            }
        }
    }

    (void)dispatch_record(c, p, len);
}
#endif

/*
 * 通过 BTF 查找 .rodata 中某个全局变量的偏移。
 *
 * 为什么不能用"猜偏移"或"按顺序假设"：
 *   .rodata 段中可能还有其他全局变量（未来扩展时），
 *   按位置写入会静默改错变量，造成难以察觉的配置失效。
 *
 * 为什么需要这个：manual 加载路径下没有 skeleton 的类型化字段
 * （skel->rodata->xxx），只能通过 BTF 查询。
 *
 * 返回 0 成功并写 offset；-1 表示未找到。
 */
static int find_rodata_var_offset(struct bpf_object *obj, const char *name,
                                  size_t *offset)
{
    struct btf *btf;
    __u32 cnt;
    __u32 id;

    if (!obj || !name || !offset)
        return -1;

    btf = bpf_object__btf(obj);
    if (!btf)
        return -1;

    cnt = btf__type_cnt(btf);

    for (id = 1; id < cnt; id++) {
        const struct btf_type *t = btf__type_by_id(btf, id);
        const char *sec_name;
        __u32 vlen;
        const struct btf_var_secinfo *vs;
        __u32 i;

        if (!t || !btf_is_datasec(t))
            continue;

        sec_name = btf__name_by_offset(btf, t->name_off);
        if (!sec_name || strcmp(sec_name, ".rodata") != 0)
            continue;

        vlen = btf_vlen(t);
        vs = btf_var_secinfos(t);

        for (i = 0; i < vlen; i++) {
            const struct btf_type *vt =
                btf__type_by_id(btf, vs[i].type);
            const char *vname;

            if (!vt || !btf_is_var(vt))
                continue;

            vname = btf__name_by_offset(btf, vt->name_off);
            if (vname && strcmp(vname, name) == 0) {
                *offset = vs[i].offset;
                return 0;
            }
        }
    }

    return -1;
}

/*
 * 加载后回读 .rodata 中的 int 开关（定义见下方「页面失败探针自证」一节）。
 * 调用点在 bpf_object__load 之后、函数定义之前，故前置声明。
 */
static int rodata_read_int(struct km_collector *c, const char *name);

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
        c->cfg.ring_buffer_bytes = 8u << 20;
        c->cfg.queue_capacity = 65536;
    }

    /*
     * 失败事件统计必须用 page_fail_stats_init 初始化，不能只靠 calloc 清零：
     * 该初始化会把"探针自证"字段置为 -1（未核对），而 calloc 给的是 0。
     * 0 在报告里是确定结论（"开关关着"/"自检没触发"），
     * 未启用 --page-fail 的会话若渲染成 0，就等于把"没采集"说成"采集了且为零"。
     */
    page_fail_stats_init(&c->stats.page_fail);

    /* BPF 对象路径必须由调用方给出，不在库内部写死构建目录 */
    if (!c->cfg.bpf_obj_path || c->cfg.bpf_obj_path[0] == '\0') {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "未指定 BPF 对象路径（eBPF 程序需先用 clang 编译）");
        free(c);
        return -1;
    }

    /* tracefs 是布局核对的前提，必须在加载前就可用 */
    if (tracefs_locate(&loc) != KM_OK || !loc.found) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "tracefs 不可用，无法核对 Tracepoint 布局；"
                     "请以 root 运行或先挂载 tracefs");
        free(c);
        return -1;
    }
    km_strlcpy(c->tracefs_root, loc.root, sizeof(c->tracefs_root));

    c->obj = bpf_object__open_file(c->cfg.bpf_obj_path, NULL);
    rc = libbpf_get_error(c->obj);
    if (rc != 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "打开 %s 失败: %.300s",
                     c->cfg.bpf_obj_path, strerror(-rc));
        c->obj = NULL;
        free(c);
        return -1;
    }
#if KM_TRANSPORT_PERF
    c->events_map = bpf_object__find_map_by_name(c->obj, "events_perf");
    if (!c->events_map) {
        if (errbuf)
            snprintf(errbuf, errlen, "BPF 对象中缺少 events_perf map");
        goto fail;
    }

    {
        long cpus = sysconf(_SC_NPROCESSORS_CONF);

        if (cpus <= 0)
            cpus = 1;
        rc = bpf_map__set_max_entries(c->events_map, (unsigned)cpus);
        if (rc != 0) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "设置 perf 通道 CPU 数失败: %.300s",
                         strerror(-rc));
            goto fail;
        }
    }
#else
    c->events_map = bpf_object__find_map_by_name(c->obj, "events");
    if (!c->events_map) {
        if (errbuf)
            snprintf(errbuf, errlen, "BPF 对象中缺少 events map");
        goto fail;
    }

    if (c->cfg.ring_buffer_bytes > 0) {
        rc = bpf_map__set_max_entries(c->events_map,
                                      c->cfg.ring_buffer_bytes);
        if (rc != 0) {
            if (errbuf)
                snprintf(errbuf, errlen, "设置 Ring Buffer 大小失败: %.300s",
                         strerror(-rc));
            goto fail;
        }
    }
#endif

    /*
     * 在 load 之前设置 rodata 开关（libbpf 要求）。
     * collect_cache_free 与 collect_stacks 都是 BPF 侧的 const volatile int，
     * 通过 .rodata map 覆盖后，verifier 会视为常量并消去未启用分支。
     *
     * 为什么用 BTF 查偏移而不是写死：
     *   .rodata 中可能有多个全局变量，按位置写入会静默改错变量。
     *   必须按变量名精确定位。
     */
    if (c->cfg.enable_cache_free || c->cfg.enable_bulk_free ||
        c->cfg.enable_stacks || c->cfg.enable_page_fail) {
        struct bpf_map *rodata = bpf_object__find_map_by_name(c->obj, ".rodata");

        if (!rodata) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "BPF 对象中缺少 .rodata，无法启用 "
                         "--cache-free / --bulk-free / --stacks / --page-fail");
            goto fail;
        }
        {
            size_t sz = 0;
            void *data = bpf_map__initial_value(rodata, &sz);

            if (!data || sz < sizeof(int)) {
                if (errbuf)
                    snprintf(errbuf, errlen,
                             "无法访问 .rodata 初始值");
                goto fail;
            }

            /* collect_cache_free 开关 */
            {
                size_t off = 0;

                if (find_rodata_var_offset(c->obj, "collect_cache_free",
                                           &off) == 0) {
                    if (off + sizeof(int) > sz) {
                        if (errbuf)
                            snprintf(errbuf, errlen,
                                     "collect_cache_free 偏移越界");
                        goto fail;
                    }
                    *(int *)((char *)data + off) =
                        c->cfg.enable_cache_free ? 1 : 0;
                } else if (c->cfg.enable_cache_free) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "BTF 中找不到 collect_cache_free 变量，"
                                 "无法启用 --cache-free");
                    goto fail;
                }
            }

            /* collect_bulk_free 开关 */
            {
                size_t off = 0;

                if (find_rodata_var_offset(c->obj, "collect_bulk_free",
                                           &off) == 0) {
                    if (off + sizeof(int) > sz) {
                        if (errbuf)
                            snprintf(errbuf, errlen,
                                     "collect_bulk_free 偏移越界");
                        goto fail;
                    }
                    *(int *)((char *)data + off) =
                        c->cfg.enable_bulk_free ? 1 : 0;
                } else if (c->cfg.enable_bulk_free) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "BTF 中找不到 collect_bulk_free 变量，"
                                 "无法启用 --bulk-free");
                    goto fail;
                }
            }

            /* collect_stacks 开关 */
            {
                size_t off = 0;

                if (find_rodata_var_offset(c->obj, "collect_stacks", &off) ==
                    0) {
                    if (off + sizeof(int) > sz) {
                        if (errbuf)
                            snprintf(errbuf, errlen,
                                     "collect_stacks 偏移越界");
                        goto fail;
                    }
                    *(int *)((char *)data + off) =
                        c->cfg.enable_stacks ? 1 : 0;
                } else if (c->cfg.enable_stacks) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "BTF 中找不到 collect_stacks 变量，"
                                 "无法启用 --stacks");
                    goto fail;
                }
            }

            /*
             * collect_page_fail 开关。
             *
             * 具体入口符号（__alloc_frozen_pages_noprof /
             * __alloc_pages_noprof / __alloc_pages）在 attach 阶段才确定，
             * 此时只打开总开关。
             */
            {
                size_t off = 0;

                if (find_rodata_var_offset(c->obj, "collect_page_fail",
                                           &off) == 0) {
                    if (off + sizeof(int) > sz) {
                        if (errbuf)
                            snprintf(errbuf, errlen,
                                     "collect_page_fail 偏移越界");
                        goto fail;
                    }
                    *(int *)((char *)data + off) =
                        c->cfg.enable_page_fail ? 1 : 0;
                } else if (c->cfg.enable_page_fail) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "BTF 中找不到 collect_page_fail 变量，"
                                 "无法启用 --page-fail");
                    goto fail;
                }
            }

            /*
             * inject_synthetic 开关（合成失败注入，仪器验证专用）。
             *
             * 只在编译期宏启用时该变量才存在；宏关闭时整块不参与编译，
             * 与 BPF 侧保持一致，避免"写了一个不存在的变量"。
             */
#if KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER > 0
            {
                size_t off = 0;

                if (find_rodata_var_offset(c->obj, "inject_synthetic",
                                           &off) == 0) {
                    if (off + sizeof(int) > sz) {
                        if (errbuf)
                            snprintf(errbuf, errlen,
                                     "inject_synthetic 偏移越界");
                        goto fail;
                    }
                    *(int *)((char *)data + off) =
                        c->cfg.enable_synthetic_fail ? 1 : 0;
                } else if (c->cfg.enable_synthetic_fail) {
                    if (errbuf)
                        snprintf(errbuf, errlen,
                                 "BTF 中找不到 inject_synthetic 变量，"
                                 "无法启用 --inject-synthetic");
                    goto fail;
                }
            }
#endif
        }
    }

    rc = bpf_object__load(c->obj);
    if (rc != 0) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "加载 BPF 对象失败: %.300s（verifier 输出见 stderr）",
                     strerror(-rc));
        goto fail;
    }

    /*
     * 加载后立刻回读 collect_page_fail。
     *
     * rodata 写偏移一旦错位，两个探针会被裁成空函数：附加成功、
     * 计数恒为 0，而报告照常声称"已采集失败事件"。
     * 这是唯一能在用户态发现该问题的检查点（verifier 不会报错）。
     */
    c->stats.page_fail.rodata_enabled = rodata_read_int(c, "collect_page_fail");
    if (c->cfg.enable_page_fail &&
        c->stats.page_fail.rodata_enabled == 0) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "collect_page_fail 加载后仍为 0：rodata 开关未生效，"
                     "探针会被裁成空函数（拒绝以\"0 次失败\"误导结论）");
        goto fail;
    }

    /*
     * 同样回读 collect_bulk_free。
     *
     * 偏移写错时补采程序会被裁成空函数：kprobe 附加成功、seen 恒为 0，
     * 报告却声称"已启用批量释放补采"。这里必须拒绝，
     * 否则实验会得到"补采了但没有任何批量释放"的假结论。
     */
    if (c->cfg.enable_bulk_free &&
        rodata_read_int(c, "collect_bulk_free") != 1) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "collect_bulk_free 加载后不是 1：rodata 开关未生效，"
                     "批量释放补采会被裁成空函数");
        goto fail;
    }

    /*
     * 回读 inject_synthetic。
     *
     * 只在启用注入时才要求必须为 1：模式开着而开关没写进去，
     * 会产出"看起来跑了合成验证、实际一条都没注入"的空结果，
     * 比直接失败更危险。
     */
    c->stats.page_fail.synthetic_mode =
        rodata_read_int(c, "inject_synthetic") == 1 ? 1 : 0;
    if (c->cfg.enable_synthetic_fail &&
        c->stats.page_fail.synthetic_mode != 1) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "inject_synthetic 加载后仍为 0：rodata 开关未生效，"
                     "合成注入不会发生（拒绝产出空验证结果）");
        goto fail;
    }

    c->submit_fail_map = bpf_object__find_map_by_name(c->obj, "submit_fail");
    if (!c->submit_fail_map) {
        if (errbuf)
            snprintf(errbuf, errlen, "BPF 对象中缺少 submit_fail map");
        goto fail;
    }

    c->prog_alloc = bpf_object__find_program_by_name(c->obj, "handle_kmalloc");
    if (!c->prog_alloc && c->cfg.enable_alloc) {
        if (errbuf)
            snprintf(errbuf, errlen, "未找到程序 handle_kmalloc");
        goto fail;
    }

    c->prog_free = bpf_object__find_program_by_name(c->obj, "handle_kfree");
    if (!c->prog_free && c->cfg.enable_free) {
        if (errbuf)
            snprintf(errbuf, errlen, "未找到程序 handle_kfree");
        goto fail;
    }

    /*
     * kmem_cache_free 补采程序只在显式启用时才要求存在。
     * 未启用时即使对象里没有该程序也不影响。
     */
    if (c->cfg.enable_cache_free) {
        c->prog_cache_free =
            bpf_object__find_program_by_name(c->obj, "handle_cache_free");
        if (!c->prog_cache_free) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "未找到程序 handle_cache_free（无法补采 cache_free）");
            goto fail;
        }
    }

    /*
     * 延迟释放补采程序：两个都只在显式启用时才要求存在。
     *
     * handle_kfree_rcu_sheaf 对应 6.18+/7.0 的 sheaf 快路径，
     * handle_bulk_free 对应老内核的批量通道与 sheaf 回落。
     * 两个程序都会尝试挂载（路径互斥），至少成功一个即可。
     */
    if (c->cfg.enable_bulk_free) {
        c->prog_bulk_free =
            bpf_object__find_program_by_name(c->obj, "handle_bulk_free");
        c->prog_kfree_rcu_sheaf =
            bpf_object__find_program_by_name(c->obj,
                                             "handle_kfree_rcu_sheaf");
        if (!c->prog_bulk_free && !c->prog_kfree_rcu_sheaf) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "未找到 handle_bulk_free / handle_kfree_rcu_sheaf"
                         "（无法补采延迟释放）");
            goto fail;
        }
    }

    /*
     * 页面分配失败探针只在显式启用时才要求存在。
     * 两个程序必须同时存在——只挂入口或只挂返回都无法判定失败，
     * 半套探针会静默给出"0 次失败"的错误结论。
     */
    if (c->cfg.enable_page_fail) {
        c->prog_page_entry =
            bpf_object__find_program_by_name(c->obj,
                                             "handle_page_alloc_entry");
        c->prog_page_exit =
            bpf_object__find_program_by_name(c->obj,
                                             "handle_page_alloc_exit");
        if (!c->prog_page_entry || !c->prog_page_exit) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "未找到 handle_page_alloc_entry / "
                         "handle_page_alloc_exit（无法采集页面分配失败）");
            goto fail;
        }
    }

    *out = c;
    return 0;

fail:
    bpf_object__close(c->obj);
    free(c);
    return -1;
}

/* 读取 /sys/bus/event_source/devices/<name>/type；失败返回 -1 */
static int perf_type_id_of(const char *name);

/*
 * 读取 <name>/format/retprobe，取出 "config:<bit>" 里的位号。
 * 位号随内核版本变化，不能写死。
 */
static int perf_retprobe_bit_of(const char *name);

/*
 * 在指定 CPU 上附加一条 kprobe / kretprobe。
 *
 * 实现与 libbpf 的 perf_event_open_probe() 同构，唯一区别是
 * cpu 由调用方指定而不是写死 0：
 *   type     = /sys/bus/event_source/devices/kprobe/type
 *   config1  = 函数名
 *   retprobe 时置 kprobe/format/retprobe 给出的那一位
 * perf_event_open(pid=-1, cpu=cpu) 即"在该 CPU 上观测所有进程"。
 *
 * 返回 link；失败返回 NULL，并把失败阶段的 errno 写入 err_out。
 *
 * 为什么要带出 errno：
 * perf_event_open 失败（符号不存在 / 无权限 / CPU 离线）与
 * bpf_program__attach_perf_event 失败（link 创建被拒）在返回值上都是 NULL，
 * 只报"附加失败"无法定位是哪一步。这两种原因的修复方向完全不同。
 */
static struct bpf_link *attach_kprobe_on_cpu(struct bpf_program *prog,
                                            const char *symbol, int cpu,
                                            int retprobe, int *err_out)
{
    struct perf_event_attr attr;
    struct bpf_link *link;
    long err;
    int type;
    int pfd;

    if (err_out)
        *err_out = 0;

    type = perf_type_id_of("kprobe");
    if (type < 0) {
        /* 读不到 kprobe PMU 的 type：内核未启用 kprobe 事件源 */
        if (err_out)
            *err_out = ENOENT;
        return NULL;
    }

    memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.type = (uint32_t)type;
    /*
     * config1 需要内核指针（用户态地址转为无符号整数）。
     *
     * 不能直接用 libbpf 的内部辅助函数 ptr_to_u64：
     * 它定义在 libbpf_internal.h，不对库外导出，
     * 调用会导致链接期 undefined reference。
     * 这里做等价转换（与 libbpf 内部实现一致）。
     */
    attr.config1 = (uint64_t)(uintptr_t)(const void *)symbol;

    if (retprobe) {
        int bit = perf_retprobe_bit_of("kprobe");

        if (bit < 0) {
            if (err_out)
                *err_out = ENOENT;
            return NULL;
        }
        attr.config |= 1ULL << bit;
    }

    pfd = syscall(__NR_perf_event_open, &attr, -1, cpu, -1,
                  PERF_FLAG_FD_CLOEXEC);
    if (pfd < 0) {
        if (err_out)
            *err_out = errno;
        return NULL;
    }

    link = bpf_program__attach_perf_event(prog, pfd);
    err = libbpf_get_error(link);
    if (err != 0) {
        /* attach 失败时 fd 仍归我们管理（成功则 link 接管） */
        if (err_out)
            *err_out = (int)-err;
        close(pfd);
        return NULL;
    }

    return link;
}

/* 读取 /sys/bus/event_source/devices/<name>/type */
static int perf_type_id_of(const char *name)
{
    char path[128];
    char buf[32];
    size_t n = 0;
    int truncated = 0;
    long v;

    snprintf(path, sizeof(path), "/sys/bus/event_source/devices/%s/type",
             name);
    if (km_read_small_file(path, buf, sizeof(buf), &n, &truncated) != 0)
        return -1;

    v = strtol(buf, NULL, 10);
    if (v <= 0)
        return -1;
    return (int)v;
}

/*
 * 读取 <name>/format/retprobe，取出 "config:<bit>" 中的位号。
 * 不同内核的位号不同，不能写死。
 */
static int perf_retprobe_bit_of(const char *name)
{
    char path[128];
    char buf[64];
    size_t n = 0;
    int truncated = 0;
    char *p;
    long v;

    snprintf(path, sizeof(path),
             "/sys/bus/event_source/devices/%s/format/retprobe", name);
    if (km_read_small_file(path, buf, sizeof(buf), &n, &truncated) != 0)
        return -1;

    p = strchr(buf, ':');
    if (!p)
        return -1;

    v = strtol(p + 1, NULL, 10);
    if (v < 0 || v > 63)
        return -1;
    return (int)v;
}

/*
 * 为每一个可用 CPU 附加入口 + 返回【成对】的 kprobe link。
 *
 * 为什么按编号扫描并跳过失败，而不是按"在线 CPU 数量"遍历 0..N-1：
 * CPU 编号不一定连续（如 CPU 1 离线、CPU 5 在线），
 * 按数量遍历会撞到离线 CPU。这里以 CONF 为编号上界逐个尝试，
 * 单个 CPU 失败只跳过它，不会因一个离线核而废掉整个探针。
 *
 * 但"跳过"不能静默：返回值 = 实际成功的 CPU 数，
 * 调用方必须与期望的在线数比较并在不足时告警，
 * 否则"部分 CPU 覆盖"会被误当全量覆盖，导致失败次数被低估。
 *
 * 入口与返回必须成对：同一 CPU 上只成功一个时，
 * 该 CPU 的暂存表会永久残留，失败记录也会错配，故整对回滚。
 */
static int attach_kprobe_all_cpus(struct bpf_program *prog_entry,
                                  struct bpf_program *prog_exit,
                                  const char *symbol,
                                  struct bpf_link **links_entry,
                                  struct bpf_link **links_exit, int max_links,
                                  int *first_err)
{
    int conf = (int)sysconf(_SC_NPROCESSORS_CONF);
    int attached = 0;
    int cpu;

    if (first_err)
        *first_err = 0;

    if (conf <= 0)
        conf = 1;
    if (conf > max_links)
        conf = max_links;

    for (cpu = 0; cpu < conf; cpu++) {
        struct bpf_link *le;
        struct bpf_link *lx;
        int err = 0;

        le = attach_kprobe_on_cpu(prog_entry, symbol, cpu, 0, &err);
        if (!le) {
            /*
             * 该 CPU 离线或不可用，跳过。
             * 但要留住第一个非"CPU 离线"的错误码：全部 CPU 都失败时，
             * 它才是真正的失败原因（离线是正常现象，不该掩盖 EACCES 等）。
             */
            if (err && err != ENODEV && err != ENXIO && first_err &&
                *first_err == 0)
                *first_err = err;
            continue;
        }

        lx = attach_kprobe_on_cpu(prog_exit, symbol, cpu, 1, &err);
        if (!lx) {
            /* 返回探针失败：撤掉这一个 CPU 的入口，避免半套探针 */
            if (err && first_err && *first_err == 0)
                *first_err = err;
            bpf_link__destroy(le);
            continue;
        }

        links_entry[cpu] = le;
        links_exit[cpu] = lx;
        attached++;
    }

    return attached;
}

/*
 * 只挂入口的 per-CPU kprobe（批量释放不需要返回探针）。
 * 返回实际成功的 CPU 数；first_err 保留首个非"CPU 离线"错误。
 */
static int attach_kprobe_entry_all_cpus(struct bpf_program *prog,
                                        const char *symbol,
                                        struct bpf_link **links, int max_links,
                                        int *first_err)
{
    int conf = (int)sysconf(_SC_NPROCESSORS_CONF);
    int attached = 0;
    int cpu;

    if (first_err)
        *first_err = 0;

    if (conf <= 0)
        conf = 1;
    if (conf > max_links)
        conf = max_links;

    for (cpu = 0; cpu < conf; cpu++) {
        struct bpf_link *l;
        int err = 0;

        l = attach_kprobe_on_cpu(prog, symbol, cpu, 0, &err);
        if (!l) {
            if (err && err != ENODEV && err != ENXIO && first_err &&
                *first_err == 0)
                *first_err = err;
            continue;
        }

        links[cpu] = l;
        attached++;
    }

    return attached;
}

/* 释放延迟释放补采已挂的全部 per-CPU link；可重复调用 */
static void bulk_free_detach_all(struct km_collector *c)
{
    int cpu;

    if (!c)
        return;

    for (cpu = 0; cpu < KM_PAGE_FAIL_MAX_CPUS; cpu++) {
        if (c->link_kfree_rcu_sheaf[cpu]) {
            bpf_link__destroy(c->link_kfree_rcu_sheaf[cpu]);
            c->link_kfree_rcu_sheaf[cpu] = NULL;
        }
        if (c->link_bulk_free[cpu]) {
            bpf_link__destroy(c->link_bulk_free[cpu]);
            c->link_bulk_free[cpu] = NULL;
        }
    }
    c->kfree_rcu_cpu_count = 0;
    c->bulk_free_cpu_count = 0;
    /*
     * 刻意不清空 bulk_free_mode：detach 发生在采集结束之后、
     * 统计读取之前，清空会让报告失去"实际用了哪种探针"这一关键信息。
     */
}

/* 释放页面失败探针已挂的全部 per-CPU link；可重复调用 */
static void page_fail_detach_all(struct km_collector *c)
{
    int cpu;

    if (!c)
        return;

    for (cpu = 0; cpu < KM_PAGE_FAIL_MAX_CPUS; cpu++) {
        if (c->link_page_entry[cpu]) {
            bpf_link__destroy(c->link_page_entry[cpu]);
            c->link_page_entry[cpu] = NULL;
        }
        if (c->link_page_exit[cpu]) {
            bpf_link__destroy(c->link_page_exit[cpu]);
            c->link_page_exit[cpu] = NULL;
        }
    }
    c->page_fail_cpu_count = 0;
}

/*
 * 读取 page_fail_stat 的一个槽位。
 *
 * 收敛成一个函数，是为了让索引常量只出现在用户态的一处：
 * 索引必须与 BPF 侧严格一致，散落成多份会静默错位，
 * 而那类错位表现为"某一项永远是 0"，极难发现。
 */
static int page_fail_stat_read(struct km_collector *c, __u32 idx, __u64 *out)
{
    struct bpf_map *m;
    __u32 key = idx;

    if (!c || !c->obj || !out)
        return -1;

    m = bpf_object__find_map_by_name(c->obj, "page_fail_stat");
    if (!m)
        return -1;

    return bpf_map__lookup_elem(m, &key, sizeof(key), out, sizeof(*out), 0) == 0
               ? 0
               : -1;
}

/*
 * 回读 .rodata 中某个 int 开关的加载值。
 *
 * 为什么必须回读：两个探针的第一句都是 if (!collect_page_fail) return 0，
 * 该变量在加载时会被 verifier 常量折叠。一旦写偏移错位（写到别的全局变量
 * 上），两个程序会被裁成空函数——附加全部成功、计数永远为 0、报告却显示
 * "已采集"。这种失败在用户态完全无感，只能靠回读识别。
 *
 * 参数化 name 而不是写死 collect_page_fail：注入开关同样需要回读，
 * 两处逻辑完全一致，复制一份必然漂移。
 *
 * 返回 0/1；无法核对时返回 -1（"没核对"不能当成 0）。
 */
static int rodata_read_int(struct km_collector *c, const char *name)
{
    struct bpf_map *rodata;
    size_t sz = 0;
    size_t off = 0;
    char *buf;
    __u32 key = 0;
    int value = -1;

    if (!c || !c->obj || !name)
        return -1;

    rodata = bpf_object__find_map_by_name(c->obj, ".rodata");
    if (!rodata)
        return -1;
    if (!bpf_map__initial_value(rodata, &sz) || sz < sizeof(int))
        return -1;
    if (find_rodata_var_offset(c->obj, name, &off) != 0)
        return -1;
    if (off + sizeof(int) > sz)
        return -1;

    buf = calloc(1, sz);
    if (!buf)
        return -1;

    if (bpf_map__lookup_elem(rodata, &key, sizeof(key), buf, sz, 0) == 0)
        value = *(int *)(buf + off);

    free(buf);
    return value;
}

/* 扫描一个 kprobes/list 文件，统计包含该符号的行数；打不开返回 -1 */
static int scan_kprobes_list(const char *path, const char *symbol)
{
    char line[512];
    FILE *f = fopen(path, "r");
    int count;

    if (!f)
        return -1;

    count = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, symbol))
            count++;
    }
    fclose(f);
    return count;
}

/*
 * 统计内核 kprobes/list 中匹配该符号的条目数。
 *
 * 为什么需要：attach 的返回值只说明 link 创建成功，不等于探针真的注册进了
 * 内核探针表。kprobes/list 是内核自己的事实来源，能把"附加成功但没注册"
 * 这类情况直接抓出来，而不是靠计数为 0 去反推。
 *
 * 优先用已探测到的 tracefs 根：debugfs 未挂载时 kprobes 表只存在于
 * tracefs 上，写死 /sys/kernel/debug 会读不到而误报"未核对"。
 *
 * 返回条目数；文件全部不可读（未挂 debugfs/tracefs、权限不足）时返回 -1。
 */
static int page_fail_count_registered(const char *tracefs_root,
                                      const char *symbol)
{
    char path[512];
    int count;

    if (!symbol || !symbol[0])
        return -1;

    if (tracefs_root && tracefs_root[0]) {
        snprintf(path, sizeof(path), "%.255s/kprobes/list", tracefs_root);
        count = scan_kprobes_list(path, symbol);
        if (count >= 0)
            return count;
    }

    count = scan_kprobes_list("/sys/kernel/debug/kprobes/list", symbol);
    if (count >= 0)
        return count;

    return scan_kprobes_list("/sys/kernel/debug/tracing/kprobes/list",
                             symbol);
}

/*
 * 启动自检：主动制造几批页分配，验证探针确实会被触发。
 *
 * 为什么必须有：只看到"计数为 0"时，无法区分
 *   (a) 观察期内真的没有分配失败（正常），
 *   (b) 探针附加了但没注册进内核（缺陷），
 *   (c) 探针在册，但该符号在内核里没被调用（选错符号）。
 * 自己制造一次必然发生的分配链，就能把 (c) 与 (a) 分开：
 * 连自检都触发不了，后面那个"0 次失败"就不可信。
 *
 * 自检产生的是真实且成功的分配，只会增加入口/返回计数，
 * 不会制造失败事件，因此不污染失败统计。
 */
/*
 * 自检路径一：管道页框。
 *
 * 为什么优先用管道而不是匿名映射：
 * 6.16+ 内核里这两类分配都汇入 __alloc_frozen_pages_noprof，
 * 实测旧探测点 __alloc_pages_noprof 对它们完全收不到
 * （管道 + 匿名映射合计 1.7 万次分配，入口计数为 0）。
 * 管道缓冲区页由 fs/pipe.c 里 alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT)
 * 逐页单独分配，直连 buddy 的 order-0 路径，不经过 slab，
 * 也不受 THP 策略影响，是更确定的触发点。
 *
 * 写满容量后立即读空，页框随之释放；下一轮重新分配，
 * 因此每轮都是一批新的真实分配，内存占用始终不超过管道容量。
 */
static void page_fail_selftest_pipe(void)
{
    char buf[32768];
    int round;

    memset(buf, 0x5a, sizeof(buf));

    for (round = 0; round < 32; round++) {
        int fds[2];
        int pass;

        if (pipe(fds) != 0)
            return;

        for (pass = 0; pass < 2; pass++) {
            ssize_t n = write(fds[1], buf, sizeof(buf));
            size_t drained = 0;

            if (n <= 0)
                break;

            /*
             * 必须读干净：只有读空，管道才会释放这一批页框，
             * 下一轮写入才是新分配而不是复用已挂着的页。
             */
            while (drained < (size_t)n) {
                ssize_t r = read(fds[0], buf, sizeof(buf));

                if (r <= 0)
                    break;
                drained += (size_t)r;
            }
        }

        close(fds[0]);
        close(fds[1]);
    }
}

/*
 * 自检路径二：大映射逐页触碰。
 *
 * 与管道互补：管道覆盖 alloc_page 直连路径，这里覆盖缺页与页表页分配。
 * 映射 32 MiB 并按 2 MiB 对齐，保证既可能落到 THP 的大页分配，
 * 也会为每个 2 MiB 区间分配页表页（pagetable_alloc -> alloc_pages）；
 * 解除映射后页表页一并释放，重复两轮即产生两批新分配。
 * 峰值内存 32 MiB，毫秒级完成，不进入账本统计。
 */
static void page_fail_selftest_mmap(void)
{
    const size_t span = 32UL * 1024UL * 1024UL;
    const size_t align = 2UL * 1024UL * 1024UL;
    int round;

    for (round = 0; round < 2; round++) {
        void *raw = mmap(NULL, span + align, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

        if (raw == MAP_FAILED)
            return;

        {
            uintptr_t base =
                ((uintptr_t)raw + (align - 1)) & ~(uintptr_t)(align - 1);
            volatile char *q = (volatile char *)base;
            size_t off;

            for (off = 0; off < span; off += 4096)
                q[off] = 1;
        }

        munmap(raw, span + align);
    }
}

static void page_fail_selftest(struct km_collector *c)
{
    __u64 before_entry = 0;
    __u64 before_exit = 0;
    __u64 after_pipe_entry = 0;
    __u64 after_entry = 0;
    __u64 after_exit = 0;
    int pipe_readable = 1;

    if (!c)
        return;

    if (page_fail_stat_read(c, 0, &before_entry) != 0)
        return;
    if (page_fail_stat_read(c, 1, &before_exit) != 0)
        return;

    page_fail_selftest_pipe();
    if (page_fail_stat_read(c, 0, &after_pipe_entry) != 0)
        pipe_readable = 0;

    page_fail_selftest_mmap();

    if (page_fail_stat_read(c, 0, &after_entry) == 0 &&
        page_fail_stat_read(c, 1, &after_exit) == 0) {
        c->stats.page_fail.selftest_entry = (int)(after_entry - before_entry);
        c->stats.page_fail.selftest_exit = (int)(after_exit - before_exit);

        /*
         * 两条路径都没触发时必须分别报数：这决定了下一步是换触发方式，
         * 还是探测点本身漏了内核真正走的那条分配入口。
         * 只报一个合计数，会把"两条路径都不行"和"其中一条不行"混为一谈。
         */
        if (c->stats.page_fail.selftest_entry == 0 && pipe_readable)
            fprintf(stderr,
                    "  自检: 管道页框 +%llu，匿名映射 +%llu（入口触发次数）\n",
                    (unsigned long long)(after_pipe_entry - before_entry),
                    (unsigned long long)(after_entry - after_pipe_entry));
    }
}

int km_collector_attach(struct km_collector *c, char *errbuf, size_t errlen)
{
    int attached = 0;

    if (!c)
        return -1;

    if (c->cfg.enable_alloc && c->prog_alloc) {
        if (check_layout(c->tracefs_root, "kmem/kmalloc", k_kmalloc_expected,
                         k_kmalloc_expected_count, errbuf, errlen) != 0)
            goto fail;

        c->link_alloc = bpf_program__attach_tracepoint(c->prog_alloc, "kmem",
                                                       "kmalloc");
        /*
         * 新版 libbpf 的 attach 返回 bpf_link*，失败时返回 NULL 并使用
         * libbpf_get_error() 取错误码；不能用返回值直接与 0 比较。
         */
        if (libbpf_get_error(c->link_alloc) != 0) {
            if (errbuf)
                snprintf(errbuf, errlen, "附加 kmem/kmalloc 失败: %.300s",
                         strerror((int)-libbpf_get_error(c->link_alloc)));
            c->link_alloc = NULL;
            goto fail;
        }
        attached++;
    }

    if (c->cfg.enable_free && c->prog_free) {
        if (check_layout(c->tracefs_root, "kmem/kfree", k_kfree_expected,
                         k_kfree_expected_count, errbuf, errlen) != 0)
            goto fail;

        c->link_free = bpf_program__attach_tracepoint(c->prog_free, "kmem",
                                                       "kfree");
        if (libbpf_get_error(c->link_free) != 0) {
            if (errbuf)
                snprintf(errbuf, errlen, "附加 kmem/kfree 失败: %.300s",
                         strerror((int)-libbpf_get_error(c->link_free)));
            c->link_free = NULL;
            goto fail;
        }
        attached++;
    }

    /*
     * 补采 kmem_cache_free（仅 kmalloc 家族）。
     * 必须先做布局核对——尤其是 name 字段是 __data_loc 而非指针，
     * 若内核布局与此处的期望不同，绝不能附加。
     */
    if (c->cfg.enable_cache_free && c->prog_cache_free) {
        if (check_layout(c->tracefs_root, "kmem/kmem_cache_free",
                         k_cache_free_expected, k_cache_free_expected_count,
                         errbuf, errlen) != 0)
            goto fail;

        c->link_cache_free = bpf_program__attach_tracepoint(
            c->prog_cache_free, "kmem", "kmem_cache_free");
        if (libbpf_get_error(c->link_cache_free) != 0) {
            if (errbuf)
                snprintf(errbuf, errlen,
                         "附加 kmem/kmem_cache_free 失败: %.300s",
                         strerror((int)-libbpf_get_error(c->link_cache_free)));
            c->link_cache_free = NULL;
            goto fail;
        }
        attached++;
    }

    /*
     * 延迟释放补采（--bulk-free）。
     *
     * 两个探针覆盖【互斥】的路径：
     *   __kfree_rcu_sheaf 返回 true  -> 对象直接进 per-CPU sheaf，
     *                                  不再进入批量通道（6.18+/7.0 主流路径）；
     *   返回 false                    -> 才落到 kfree_bulk() →
     *                                  kmem_cache_free_bulk()。
     * 因此同时挂载能覆盖全部情形：PREEMPT_RT（编译期跳过 sheaf）、
     * sheaf 失败回落、老内核无 sheaf 符号。
     * 注意 sheaf 探针记录在入队时刻，返回 false 时已经报过一次，
     * 批量探针稍后还会再报一次；第二次必然未命中账本，只增加未命中计数。
     *
     * 两者都是 per-CPU perf kprobe，必须逐 CPU 挂载。
     */
    if (c->cfg.enable_bulk_free) {
        int onln;
        int sheaf_cpus = 0;
        int bulk_cpus = 0;
        int sheaf_err = 0;
        int bulk_err = 0;

        if (c->prog_kfree_rcu_sheaf) {
            sheaf_cpus = attach_kprobe_entry_all_cpus(
                c->prog_kfree_rcu_sheaf, "__kfree_rcu_sheaf",
                c->link_kfree_rcu_sheaf, KM_PAGE_FAIL_MAX_CPUS, &sheaf_err);
            if (sheaf_cpus > 0)
                c->kfree_rcu_cpu_count = sheaf_cpus;
        }

        if (c->prog_bulk_free) {
            bulk_cpus = attach_kprobe_entry_all_cpus(
                c->prog_bulk_free, "kmem_cache_free_bulk",
                c->link_bulk_free, KM_PAGE_FAIL_MAX_CPUS, &bulk_err);
            if (bulk_cpus > 0)
                c->bulk_free_cpu_count = bulk_cpus;
        }

        if (sheaf_cpus <= 0 && bulk_cpus <= 0) {
            int err = sheaf_err ? sheaf_err : bulk_err;

            /*
             * 设计 M4：符号不存在时必须“关闭补采并降级”，
             * 而不是让整个采集启动失败。目标是老内核/厂商内核上
             * 仍能拿到基础的 Heap + Buddy 数据。
             */
            fprintf(stderr,
                    "警告: 延迟释放补采不可用（%s）。\n"
                    "      本次会话已关闭 --bulk-free 补采，"
                    "duplicate_alloc 可能偏高；\n"
                    "      如只需基础账本，可忽略此提示。\n",
                    err ? strerror(err) : "符号不存在或附加失败");
            c->bulk_free_mode = KM_BULK_FREE_MODE_NONE;
            /* 如实回写，报告不再显示“补采已启用” */
            c->cfg.enable_bulk_free = 0;
        } else {
            /*
             * 覆盖范围必须显式说明：只挂上 bulk 时覆盖的是兜底路径，
             * 不能当成"已覆盖全部延迟释放"，否则会错误否定假说。
             */
            if (c->prog_kfree_rcu_sheaf && sheaf_cpus <= 0)
                fprintf(stderr,
                        "提示: __kfree_rcu_sheaf 不可用（%s），"
                        "本次只覆盖 kmem_cache_free_bulk（老内核/回落路径）。\n",
                        sheaf_err ? strerror(sheaf_err) : "未知原因");
            if (c->prog_bulk_free && bulk_cpus <= 0)
                fprintf(stderr,
                        "提示: kmem_cache_free_bulk 挂载失败（%s），"
                        "sheaf 失败回落的对象将无法补采。\n",
                        bulk_err ? strerror(bulk_err) : "未知原因");

            if (sheaf_cpus > 0 && bulk_cpus > 0)
                c->bulk_free_mode = KM_BULK_FREE_MODE_BOTH;
            else if (sheaf_cpus > 0)
                c->bulk_free_mode = KM_BULK_FREE_MODE_SHEAF;
            else
                c->bulk_free_mode = KM_BULK_FREE_MODE_BULK;

            attached++;
        }

        onln = (int)sysconf(_SC_NPROCESSORS_ONLN);
        if (onln > 0 &&
            ((sheaf_cpus > 0 && sheaf_cpus < onln) ||
             (bulk_cpus > 0 && bulk_cpus < onln)))
            fprintf(stderr,
                    "警告: 延迟释放补采 CPU 覆盖 sheaf=%d / bulk=%d，"
                    "在线 CPU %d，补采可能不完整。\n",
                    sheaf_cpus, bulk_cpus, onln);
    }

    /*
     * 页面分配失败探针（§4.3 P2）。
     *
     * 符号选择必须在 attach 时确定，而不是在 open 时：
     * 入口与返回必须附加到【同一个】符号，否则暂存表与返回查询会错配。
     *
     * 按"最深且唯一"的顺序挑一个入口（详见 page_fail.h 的符号差异说明）：
     *   __alloc_frozen_pages_noprof → __alloc_pages_noprof → __alloc_pages
     * 只挂一个：新符号是旧符号的下层，同时挂会对同一次分配重复计数。
     * 全部不可用时标 UNAVAILABLE 并说明原因，绝不静默当成"没有失败"。
     *
     * 为什么不用 bpf_program__attach_kprobe_opts()：
     * 它内部走 perf_event_open_probe()，把 cpu 参数固定写 0
     * （libbpf: `pid == -1 ? 0 : -1`），因此只能看见 CPU 0 上的分配。
     * 实测 3 秒采集仅 entry_seen=1、5 秒集成测试为 0，而同期
     * kmalloc/kfree（tracepoint，全局生效）采集正常——正是这个原因。
     * kprobe 的 perf event 是 per-CPU 的，必须为每个在线 CPU 各挂一条。
     *
     * 这里用裸名 SEC("kprobe") 而不是 SEC("kprobe/func")：
     * 后者会被 skeleton 的自动附加直接挂上固定符号，
     * 无法在符号缺失时回退到旧内核的另一个名字。
     */
    if (c->cfg.enable_page_fail && c->prog_page_entry && c->prog_page_exit) {
        static const struct {
            const char *symbol;
            int kind;
        } candidates[] = {
            /*
             * 顺序即优先级，不能随意调换：新内核把热路径下沉到更深的
             * 入口，先命中上层包装函数会得到"能挂上但几乎收不到事件"的
             * 假成功（实测 7.0.0 上 __alloc_pages_noprof 5 秒仅 18 次，
             * 而同期管道页框 + 匿名缺页数万次全部漏采）。
             */
            {"__alloc_frozen_pages_noprof", KM_PAGE_FAIL_SYMBOL_FROZEN},
            {"__alloc_pages_noprof", KM_PAGE_FAIL_SYMBOL_NOPROF},
            {"__alloc_pages", KM_PAGE_FAIL_SYMBOL_ALLOC_PAGES},
        };
        size_t ci;
        int ok = 0;

        for (ci = 0; ci < sizeof(candidates) / sizeof(candidates[0]); ci++) {
            int cpus;
            int onln;
            int first_err = 0;

            cpus = attach_kprobe_all_cpus(c->prog_page_entry,
                                          c->prog_page_exit,
                                          candidates[ci].symbol,
                                          c->link_page_entry,
                                          c->link_page_exit,
                                          KM_PAGE_FAIL_MAX_CPUS, &first_err);
            if (cpus <= 0) {
                /*
                 * 记下首个候选的错误原因：全部候选都失败时，
                 * 它是定位方向的唯一线索（符号不存在 vs 无权限 vs
                 * kprobe 事件源不可用）。
                 */
                if (first_err) {
                    snprintf(c->stats.page_fail.error,
                             sizeof(c->stats.page_fail.error),
                             "%s 附加失败: %s", candidates[ci].symbol,
                             strerror(first_err));
                }
                continue;
            }

            c->page_fail_cpu_count = cpus;
            c->stats.page_fail.symbol_kind = candidates[ci].kind;
            ok = 1;
            attached++;

            /*
             * 覆盖率必须显式核对：跳过离线 CPU 是允许的，
             * 但"只覆盖了一部分在线 CPU"会让失败次数被低估，
             * 必须在启动时就告诉使用者，而不是等到看报告才发现。
             */
            onln = (int)sysconf(_SC_NPROCESSORS_ONLN);
            if (onln > 0 && cpus < onln) {
                fprintf(stderr,
                        "警告: 页面分配失败探针仅覆盖 %d/%d 个在线 CPU，"
                        "失败次数可能被低估。\n",
                        cpus, onln);
            }
            break;
        }

        if (!ok) {
            /*
             * 不可用不等于失败：本次会话其余数据源仍然有效。
             * 但必须在 stats 里如实标记，报告据此渲染"未采集/不可用"。
             */
            c->stats.page_fail.measured = 0;
            c->stats.page_fail.attach_ok = 0;
            snprintf(c->stats.page_fail.error,
                     sizeof(c->stats.page_fail.error),
                     "无法附加 kprobe（符号不存在或缺少 kprobe 权限）");
            /*
             * 必须当场告知，不能等到报告阶段：
             * 用户可能只看 stdout 就离开，事后才在文件里发现字段为空。
             */
            fprintf(stderr,
                    "警告: --page-fail 已启用，但无法附加到 "
                    "__alloc_frozen_pages_noprof / __alloc_pages_noprof / "
                    "__alloc_pages。\n"
                    "      可能原因：目标内核未导出分配器入口符号，"
                    "或当前环境不允许 kprobe。\n"
                    "      本次无法采集页面分配失败事件。\n");
        } else {
            const char *sym =
                page_fail_symbol_name(c->stats.page_fail.symbol_kind);

            c->stats.page_fail.measured = 1;
            c->stats.page_fail.attach_ok = 1;
            /* 前一个候选的失败原因不属于本次成功附加的符号 */
            c->stats.page_fail.error[0] = '\0';

            /*
             * 三重自证。
             *
             * attach 的返回值只说明 link 创建成功：既不等于探针注册进了
             * 内核，也不等于 BPF 程序会被执行。实测出现过三项全绿、计数
             * 恒为 0 的情况，所以这三项必须逐项核对并留证，
             * 否则报告里的"0 次失败"无法验收。
             */
            c->stats.page_fail.kprobe_expected = c->page_fail_cpu_count * 2;
            c->stats.page_fail.kprobe_listed =
                page_fail_count_registered(c->tracefs_root, sym);
            page_fail_selftest(c);

            /*
             * 必须报出覆盖了多少 CPU：
             * "已启用"与"覆盖全部核"是两件事，后者才支撑
             * "失败次数"的完整性主张。
             */
            fprintf(stderr,
                    "已启用页面分配失败采集：符号 %s，已覆盖 %d 个 CPU\n",
                    sym, c->page_fail_cpu_count);

            if (c->stats.page_fail.selftest_entry < 0)
                fprintf(stderr,
                        "  自检: 启动自检未能核对（读取诊断计数失败），"
                        "本次「0 次失败」不可信。\n");
            else if (c->stats.page_fail.kprobe_listed >= 0)
                fprintf(stderr,
                        "  自检: 内核探针表 %d 条；启动自检入口/返回 %d/%d 次\n",
                        c->stats.page_fail.kprobe_listed,
                        c->stats.page_fail.selftest_entry,
                        c->stats.page_fail.selftest_exit);
            else
                fprintf(stderr,
                        "  自检: 内核探针表不可读；启动自检入口/返回 %d/%d 次\n",
                        c->stats.page_fail.selftest_entry,
                        c->stats.page_fail.selftest_exit);
            /*
             * 自检失败必须当场说出结论，不能留到报告：
             * 用户可能只看启动日志，事后才发现计数全为 0。
             */
            if (c->stats.page_fail.kprobe_listed == 0)
                fprintf(stderr,
                        "警告: 内核探针表中没有 %s——附加返回成功但探针未注册，\n"
                        "      本次失败计数不可信。\n",
                        sym);
            if (c->stats.page_fail.selftest_entry == 0)
                fprintf(stderr,
                        "警告: 启动自检未能触发入口探针（已主动制造缺页）。\n"
                        "      本次「0 次失败」不可信：该符号可能不在主分配路径上。\n");
        }
    }

    if (attached == 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "没有任何 tracepoint 被附加（配置均为关闭）");
        /*
         * 走统一的 fail 路径释放可能已附加的 link，
         * 不在这里直接 return——否则任何新增的数据源都会带来泄漏点。
         */
        goto fail;
    }

    c->stats.cache_free_enabled = c->cfg.enable_cache_free ? 1 : 0;
    c->stats.bulk_free_enabled = c->cfg.enable_bulk_free ? 1 : 0;
    return 0;

fail:
    /* 部分附加成功时不能让已附加的 link 泄漏 */
    if (c->link_alloc) {
        bpf_link__destroy(c->link_alloc);
        c->link_alloc = NULL;
    }
    if (c->link_free) {
        bpf_link__destroy(c->link_free);
        c->link_free = NULL;
    }
    if (c->link_cache_free) {
        bpf_link__destroy(c->link_cache_free);
        c->link_cache_free = NULL;
    }
    bulk_free_detach_all(c);
    /* per-CPU 探针必须整体释放，避免漏掉某个 CPU 的 link */
    page_fail_detach_all(c);
    return -1;
}

int km_collector_open_transport(struct km_collector *c, struct km_event_queue *q)
{
    if (!c || !q)
        return -1;

    c->queue = q;

#if KM_TRANSPORT_PERF
    if (c->pb)
        return 0;
    {
        int fd = bpf_map__fd(c->events_map);

        if (fd < 0)
            return -1;

        /*
         * perf_buffer__new 会为每个 CPU 打开 perf event 并写入
         * events_perf map；page_cnt=8 表示每 CPU 8 页环形缓冲。
         */
        c->pb = perf_buffer__new(fd, 8, on_perf_event, NULL, c, NULL);
        if (!c->pb || libbpf_get_error(c->pb)) {
            c->pb = NULL;
            return -1;
        }
    }
#else
    if (c->rb)
        return 0;
    {
        int fd = bpf_map__fd(c->events_map);

        if (fd < 0)
            return -1;

        c->rb = ring_buffer__new(fd, on_ringbuf_event, c, NULL);
        if (!c->rb || libbpf_get_error(c->rb)) {
            c->rb = NULL;
            return -1;
        }
    }
#endif
    return 0;
}

int km_collector_poll(struct km_collector *c, struct km_event_queue *q,
                      int timeout_ms)
{
    if (!c || !q)
        return -1;

    if (km_collector_open_transport(c, q) != 0)
        return -1;

#if KM_TRANSPORT_PERF
    {
        int rc = perf_buffer__poll(c->pb, timeout_ms);

        if (rc < 0 && rc != -EINTR)
            return -1;
        return 0;
    }
#else
    {
        int rc = ring_buffer__poll(c->rb, timeout_ms);

        if (rc < 0 && rc != -EINTR)
            return -1;
        return 0;
    }
#endif
}

void km_collector_refresh_stats(struct km_collector *c,
                                struct collector_stats *stats)
{
    __u32 key = 0;
    __u64 value = 0;

    if (!c || !stats || !c->submit_fail_map)
        return;

    if (bpf_map__lookup_elem(c->submit_fail_map, &key, sizeof(key), &value,
                             sizeof(value), 0) == 0) {
        stats->kernel_submit_fail = value;
        stats->kernel_submit_fail_readable = 1;
    } else {
        stats->kernel_submit_fail_readable = 0;
    }

    /*
     * 页面失败探针的诊断计数（§4.3 P2）。
     *
     * 必须单独刷新：它衡量的是"探针是否真的在工作"，
     * 而不是"失败了多少次"。只有 entry_seen > 0 才能说明入口探针
     * 确实挂上了；否则 total=0 不能解释成"没有失败"。
     */
    if (c->cfg.enable_page_fail && c->obj) {
        /*
         * 读不到必须显式标记，不能让计数静默停在 0：
         * "map 不存在 / lookup 失败" 与 "探针确实没触发"
         * 在数值上完全相同，但结论截然相反。
         */
        __u64 v = 0;
        int ok = 1;

        stats->page_fail.stat_readable = 0;

        if (page_fail_stat_read(c, 0, &v) == 0) /* entry_seen */
            stats->page_fail.entry_seen = v;
        else
            ok = 0;
        if (page_fail_stat_read(c, 1, &v) == 0) /* exit_seen */
            stats->page_fail.exit_seen = v;
        else
            ok = 0;
        if (page_fail_stat_read(c, 2, &v) == 0) /* entry_missed */
            stats->page_fail.entry_missed = v;
        else
            ok = 0;
        if (page_fail_stat_read(c, 3, &v) == 0) /* submit_fail */
            stats->page_fail.submit_fail = v;
        else
            ok = 0;
        if (page_fail_stat_read(c, 4, &v) == 0) /* entry_update_fail */
            stats->page_fail.entry_update_fail = v;
        else
            ok = 0;
        /* [5] 为保留槽位（当前实现恒为 0），不读取 */
        if (page_fail_stat_read(c, 6, &v) == 0) /* stack_overflow */
            stats->page_fail.stack_overflow = v;
        else
            ok = 0;
        if (page_fail_stat_read(c, 7, &v) == 0) /* synthetic_injected */
            stats->page_fail.synthetic_injected = v;
        else
            ok = 0;

        stats->page_fail.stat_readable = ok;
    }
}

void km_collector_get_stats(const struct km_collector *c,
                            struct collector_stats *out)
{
    if (!c || !out)
        return;

    /*
     * 一次性复制全部内部计数。
     * 这些计数在 Ring Buffer 回调中被累加，是唯一权威来源；
     * 调用方不应再自行维护副本（否则会出现报告与实况不符）。
     */
    *out = c->stats;
}

void km_collector_get_cache_free_diag(const struct km_collector *c,
                                      struct collector_cache_free_diag *out){
    struct bpf_map *stat_map;
    __u32 key;
    __u64 val;

    if (!out)
        return;

    memset(out, 0, sizeof(*out));
    if (!c || !c->obj)
        return;

    stat_map = bpf_object__find_map_by_name(c->obj, "cache_free_stat");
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
    if (!c)
        return;

    out->mode = c->bulk_free_mode;
    if (!c->obj)
        return;

    stat_map = bpf_object__find_map_by_name(c->obj, "bulk_free_stat");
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

void km_collector_stop(struct km_collector *c)
{
    if (!c || c->stopped)
        return;

    c->stopped = 1;

    if (c->link_alloc) {
        bpf_link__destroy(c->link_alloc);
        c->link_alloc = NULL;
    }
    if (c->link_free) {
        bpf_link__destroy(c->link_free);
        c->link_free = NULL;
    }
    if (c->link_cache_free) {
        bpf_link__destroy(c->link_cache_free);
        c->link_cache_free = NULL;
    }
    bulk_free_detach_all(c);
    page_fail_detach_all(c);

    /*
     * 排空 Ring Buffer 尾部，再释放。
     *
     * 内核每提交一条记录，诊断计数（如 [7] synthetic_injected）就已自增；
     * 而用户态 total 只在记录被 poll 出来后累加。链接此刻已全部销毁，
     * 不会再有新记录进入；若直接释放，缓冲区里已提交但未取出的记录
     * 会永久丢失，total 就会小于内核计数。
     *
     * 合成注入实测出现过 synthetic_injected=65247 而 total=64290
     * （差 957），正是这 957 条尾部记录被丢弃；差额若被解释成
     * "同期真实失败"就是错误结论。
     */
#if KM_TRANSPORT_PERF
    if (c->pb) {
        int spin;

        for (spin = 0; spin < 64; spin++) {
            if (perf_buffer__poll(c->pb, 0) <= 0)
                break;
        }
        perf_buffer__free(c->pb);
        c->pb = NULL;
    }
#else
    if (c->rb) {
        int spin;

        for (spin = 0; spin < 64; spin++) {
            if (ring_buffer__poll(c->rb, 0) <= 0)
                break;
        }
        ring_buffer__free(c->rb);
        c->rb = NULL;
    }
#endif
}

void km_collector_destroy(struct km_collector *c)
{
    if (!c)
        return;

    km_collector_stop(c);

    if (c->obj) {
        bpf_object__close(c->obj);
        c->obj = NULL;
    }
    free(c);
}

const char *km_collector_loader_name(const struct km_collector *c)
{
    (void)c;
    return "manual";
}

int km_collector_get_stack(const struct km_collector *c, int32_t stack_id,
                           uint64_t *frames, size_t max_frames)
{
    struct bpf_map *stacks_map;
    __u32 key;
    int rc;

    if (!c || !frames || max_frames == 0)
        return -1;

    /* stack_id < 0 表示未采集到栈（如 bpf_get_stackid 失败） */
    if (stack_id < 0)
        return 0;

    if (!c->obj)
        return -1;

    stacks_map = bpf_object__find_map_by_name(c->obj, "stacks");
    if (!stacks_map)
        return 0; /* 对象里没有 stacks map：本次未启用栈采集 */

    /*
     * STACK_TRACE map 的 value 是固定长度的地址数组（由 map 的
     * value_size 决定，本项目为 32 帧）。数组未用满时以 0 结尾。
     */
    key = (__u32)stack_id;
    rc = bpf_map__lookup_elem(stacks_map, &key, sizeof(key), frames,
                              max_frames * sizeof(uint64_t), 0);
    if (rc != 0)
        return 0;

    /* 统计实际帧数（遇到 0 结束） */
    {
        size_t n = 0;

        while (n < max_frames && frames[n] != 0)
            n++;
        return (int)n;
    }
}

void km_collector_set_queue(struct km_collector *c, struct km_event_queue *q)
{
    if (c)
        c->queue = q;
}
