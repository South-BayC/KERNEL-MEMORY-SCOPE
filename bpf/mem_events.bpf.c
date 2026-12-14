/*
 * mem_events.bpf.c - Heap alloc/free 事件采集（阶段 1 最小实现）
 *
 * 设计依据：设计文档 V1.1 §8（Heap 事件采集）、§9（Ring Buffer 与事件传输）
 *
 * 内核侧职责边界（§8.3 / §19.1）：
 *   - 只做必要字段提取与事件提交；
 *   - 不做字符串处理、不做复杂计算；
 *   - Ring Buffer 提交失败必须计数（submit_fail map）；
 *   - 调用栈获取失败时仍保留基础事件（用 flags 标记）。
 *
 * 挂载方式说明：
 *   使用经典 tracepoint（SEC("tracepoint/kmem/kmalloc")），上下文结构体由本项目
 *   按目标内核 format 文件的实际布局定义，而不是引用内核内部结构。
 *   这样做的代价是布局强耦合，收益是：字段偏移可被用户态在加载前用 format
 *   文件逐一核对，不匹配则拒绝附加（见 src/collector/layout_check.c）。
 *
 * 时钟来源：bpf_ktime_get_ns() 返回 CLOCK_MONOTONIC 纳秒，
 *           与用户态 clock_gettime(CLOCK_MONOTONIC) 同源，可对齐（§14.1）。
 */
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "event.h"
#include "page_fail.h"

char LICENSE[] SEC("license") = "GPL";

/*
 * 事件通道：按目标内核能力二选一（由 gen.py 的 KM_HAVE_RINGBUF 决定）。
 *
 *   KM_HAVE_RINGBUF 未定义 / 1 : BPF Ring Buffer（内核 >= 5.8）
 *   KM_HAVE_RINGBUF == 0      : perf_event_array（更老内核）
 *
 * 不能两个 map 都定义：老内核创建 BPF_MAP_TYPE_RINGBUF map 会直接失败，
 * 导致整个对象加载不了。
 */
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    /* 实际条目数在加载前由用户态按 CPU 数设置 */
    __uint(max_entries, 256);
} events_perf SEC(".maps");
#else
/* 事件通道。大小可在加载后通过 bpf_map__set_max_entries 调整（此处给默认值）。 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); /* 16 MiB */
} events SEC(".maps");
#endif

/*
 * 内核侧提交失败计数（§9.3 kernel_submit_fail_count）。
 * 单元素 ARRAY map，用户态按 key=0 读取。
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} submit_fail SEC(".maps");

/*
 * 调用栈存储（§11 Allocation Fingerprint 的前置）。
 *
 * 用 STACK_TRACE map 而非把栈帧塞进事件：
 *   - 单个事件带 127 帧会让每条记录膨胀到 1KB 以上，
 *     Ring Buffer 吞吐会下降一个数量级
 *   - 相同调用路径的 stack_id 相同，天然实现"同一指纹共享一份栈"
 *
 * max_entries 取 16384：实测常见内核分配路径的种类在数百量级，
 * 16384 足以覆盖长尾。满后 bpf_get_stackid 返回负值，
 * 事件仍会提交（stack_id=-1 + STACK_MISSING 标志），不丢事件。
 */
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 16384);
    __uint(key_size, sizeof(__u32));
    /*
     * value_size 决定采集深度：这里取 32 帧。
     *
     * 为什么不是 127（内核上限）：内核分配路径通常不超过 20 层，
     * 更深的帧对定位分配来源没有帮助，只会让每次栈采集多做 4 倍工作。
     */
    __uint(value_size, 32 * sizeof(__u64));
} stacks SEC(".maps");

/*
 * 是否采集调用栈。由用户态在 load 前通过 .rodata 覆盖。
 *
 * 默认关闭：栈采集有明显开销（每次 alloc/free 都要 unwind 用户或内核栈，
 * 并可能触发符号化），高事件速率下会使 Ring Buffer 压力显著上升。
 * 由使用者显式启用（--stacks）。
 */
const volatile int collect_stacks = 0;

/*
 * 栈采集的深度由 stacks map 的 value_size 决定（见上方 map 定义）。
 * 该宏保留用于文档说明，不参与编译。
 */

/*
 * kmem/kmalloc 的 tracepoint 上下文。
 * 字段顺序与偏移必须与目标内核 format 一致：
 *   common_type 0 / common_flags 2 / common_preempt_count 3 / common_pid 4
 *   call_site 8 / ptr 16 / bytes_req 24 / bytes_alloc 32 / gfp_flags 40
 * 注意：不声明 node 等后续字段，避免在缺少该字段的内核上触发 verifier 越界读取。
 * 修改这三个 ctx 结构体的字段时，必须同步 cli_target.c 里 emit_event_macros
 * 的 declared 列表，否则布局核对不会覆盖新增字段。
 */
struct kmalloc_trace_ctx {
    __u16 common_type;
    __u8 common_flags;
    __u8 common_preempt_count;
    __s32 common_pid;
    __u64 call_site;
    __u64 ptr;
    __u64 bytes_req;
    __u64 bytes_alloc;
    __u64 gfp_flags;
};

/*
 * kmem/kfree 的 tracepoint 上下文。
 *   call_site 8 / ptr 16
 */
struct kfree_trace_ctx {
    __u16 common_type;
    __u8 common_flags;
    __u8 common_preempt_count;
    __s32 common_pid;
    __u64 call_site;
    __u64 ptr;
};

static __always_inline void note_submit_failure(void)
{
    __u32 key = 0;
    __u64 *val = bpf_map_lookup_elem(&submit_fail, &key);

    if (val)
        __sync_fetch_and_add(val, 1);
}

/*
 * 统一事件提交。
 * 返回 0：无论成功与否，tracepoint 处理都视为完成（不向内核返回错误）。
 *
 * ctx 参数说明：bpf_get_stackid 的第一个参数必须是程序上下文的指针
 * （tracepoint ctx），不能用 __builtin_frame_address(0)。
 * LLVM 的 BPF 后端不实现"取帧地址"这条指令，会在指令选择阶段
 * 直接崩溃（实测报 "unimplemented opcode: 21"）。
 * 因此这里显式传入 ctx，由各 tracepoint 处理函数提供。
 */
static __always_inline int emit_event(void *ctx, __u32 type, __u64 address,
                                      __u64 size, __u32 flags)
{
    struct km_mem_event ev = {};
    __u64 pid_tgid;
    __s32 stack_id = -1;

    /*
     * 采集调用栈（§11 的前置能力）。
     *
     * 关键设计：栈采集失败【不能阻止事件提交】。
     * 理由：对象生命周期（地址配对）比调用路径更重要——
     * 有了地址至少能算活跃对象数；没有栈只是无法按路径聚合。
     * 因此 stack_id 置 -1 并打 STACK_MISSING 标志，事件照常发出。
     *
     * bpf_get_stackid(ctx, map, flags) 只有三个参数，
     * 深度由 map 的 value_size 决定。
     *
     * BPF_F_FAST_STACK_CMP 用指针比较代替逐帧比较，
     * 在高事件速率下能显著降低 bpf_get_stackid 的成本。
     */
    if (collect_stacks) {
        stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_FAST_STACK_CMP);
        if (stack_id < 0)
            flags |= KM_MEM_EVENT_F_STACK_MISSING;
    } else {
        flags |= KM_MEM_EVENT_F_STACK_MISSING;
    }

    pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.address = address;
    ev.size = size;
    ev.stack_id = stack_id;
    ev.pid = pid_tgid >> 32;
    ev.tid = (__u32)pid_tgid;
    ev.type = type;
    ev.flags = flags;

#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
    /*
     * 老内核（<5.8）没有 Ring Buffer：改走 perf_event_array。
     * 事件先在栈上构造，再交给 bpf_perf_event_output；
     * 失败同样计入 submit_fail，口径与 ringbuf reserve 失败一致。
     */
    if (bpf_perf_event_output(ctx, &events_perf, BPF_F_CURRENT_CPU,
                              &ev, sizeof(ev)) != 0)
        note_submit_failure();
    return 0;
#else
    {
        struct km_mem_event *out;

        out = bpf_ringbuf_reserve(&events, sizeof(*out), 0);
        if (!out) {
            /* 提交失败必须计数，不能静默丢弃（§8.3 / §9.3） */
            note_submit_failure();
            return 0;
        }

        __builtin_memcpy(out, &ev, sizeof(*out));
        bpf_ringbuf_submit(out, 0);
    }
    return 0;
#endif
}

/*
 * 按目标 format 的偏移读取 tracepoint 上下文。
 *
 * 为什么需要它：x86_64 与 32 位 ARM 的指针宽度、字段偏移不同，
 * 手写结构体只能覆盖一种布局。gen.py 把目标 format 的 offset/size
 * 生成为 KM_*_PTR_OFF/SIZE 宏，这里据此读取；没有宏时回退到固定结构体
 * （等价于 M1 的行为）。
 *
 * bpf_probe_read_kernel 的 size 是编译期常量（宏展开后），verifier 可接受。
 */
#if defined(KM_FMT_KMALLOC) || defined(KM_FMT_KFREE) || \
    defined(KM_FMT_CACHE_FREE)
static __always_inline __u64 read_ctx_u64(const void *ctx, __u32 off,
                                          __u32 size)
{
    __u64 v = 0;

    if (size > sizeof(v))
        size = sizeof(v);
    if (size == 0)
        return 0;
    bpf_probe_read_kernel(&v, size, (const char *)ctx + off);
    return v;
}
#endif

SEC("tracepoint/kmem/kmalloc")
int handle_kmalloc(void *vctx)
{
    __u32 flags = 0;
    __u64 ptr;
    __u64 size;

#ifdef KM_FMT_KMALLOC
    ptr = read_ctx_u64(vctx, KM_KMALLOC_PTR_OFF, KM_KMALLOC_PTR_SIZE);
    size = read_ctx_u64(vctx, KM_KMALLOC_SIZE_OFF, KM_KMALLOC_SIZE_SIZE);
#else
    {
        struct kmalloc_trace_ctx *ctx = vctx;
        ptr = ctx->ptr;
        size = ctx->bytes_req;
    }
#endif

    if (!ptr)
        flags |= KM_MEM_EVENT_F_ADDR_NULL;

    /* size 语义：使用请求大小 bytes_req，而非实际分配大小 bytes_alloc */
    return emit_event(vctx, KM_MEM_EVENT_ALLOC, ptr, size, flags);
}

/*
 * kmem/kmem_cache_free 的 tracepoint 上下文。
 *   call_site 8 / ptr 16 / name(__data_loc char[]) 24
 *
 * __data_loc 编码：低 16 位是相对 ctx 起点的字节偏移，高 16 位是长度。
 * 不能当普通指针使用。
 */
struct kmem_cache_free_trace_ctx {
    __u16 common_type;
    __u8 common_flags;
    __u8 common_preempt_count;
    __s32 common_pid;
    __u64 call_site;
    __u64 ptr;
    __u32 name_loc;
};

/*
 * 是否启用 kmem_cache_free 采集。
 * 由用户态在 load 前通过 .rodata 覆盖；默认 0 表示关闭。
 * 关闭时该程序第一行就返回，不产生任何事件与开销。
 */
const volatile int collect_cache_free = 0;

/*
 * kmem_cache_free 补采的诊断计数（2 个 u64）：
 *   [0] seen  : 程序被触发的总次数
 *   [1] 保留   : 原为"通过命名过滤"的次数，改为地址匹配后不再使用
 *
 * 保留该 map 结构是为了不破坏用户态的读取逻辑；
 * 地址匹配的统计在用户态账本侧完成。
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} cache_free_stat SEC(".maps");

static __always_inline void cache_free_count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&cache_free_stat, &idx);

    if (v)
        __sync_fetch_and_add(v, 1);
}

SEC("tracepoint/kmem/kmem_cache_free")
int handle_cache_free(void *vctx)
{
    __u32 flags = KM_MEM_EVENT_F_SIZE_UNKNOWN;
    __u64 ptr;

    if (!collect_cache_free)
        return 0;

    cache_free_count(0); /* seen */

#ifdef KM_FMT_CACHE_FREE
    ptr = read_ctx_u64(vctx, KM_CACHE_FREE_PTR_OFF, KM_CACHE_FREE_PTR_SIZE);
#else
    ptr = ((struct kmem_cache_free_trace_ctx *)vctx)->ptr;
#endif

    if (!ptr)
        flags |= KM_MEM_EVENT_F_ADDR_NULL;

    /*
     * 不做 cache 名过滤，原因见下。
     *
     * 原方案：读 __data_loc 的 name 字段，只采 "kmalloc-*" 家族。
     * 实测失败：触发 136562 次，0 次通过，且采到的名字是乱码。
     * 根因未确证（可能涉及 __data_loc 在 tracepoint perf 上下文中的
     * 偏移语义或缓冲区可达性），因此不使用依赖命名的方案。
     *
     * 新方案：全部转交用户态，由账本按地址匹配过滤。
     *   命中活动记录  => 这是一次 kmalloc 对象的 cache_free 释放
     *   未命中        => 无关 cache（dentry/inode/skb 等），单独计数
     * 地址匹配是账本本来就有的能力，不需要任何命名约定，
     * 也就不存在跨内核版本失效的风险。
     */
    flags |= KM_MEM_EVENT_F_FROM_CACHE_FREE;

    return emit_event(vctx, KM_MEM_EVENT_FREE, ptr, 0, flags);
}

/*
 * 是否启用 kmem_cache_free_bulk 补采。
 * 由用户态在 load 前通过 .rodata 覆盖；默认 0 表示关闭。
 */
const volatile int collect_bulk_free = 0;

/*
 * 单次批量释放最多补采多少个对象。
 *
 * 批量回收（kvfree_rcu 排空）一次可能携带数十到上百个指针。
 * 全部展开会让事件量成倍放大，且 Ring Buffer 压力不可控（§19.1），
 * 因此只取前 KM_BULK_FREE_MAX 个，剩余数量计入 skipped 如实上报。
 */
#define KM_BULK_FREE_MAX 8

/*
 * 延迟释放补采诊断计数（3 个 u64）。
 *
 * 两个探针（sheaf 入队 / 批量释放）共用同一张 map：两条路径互斥，
 * 同一对象只会被其中一个看到；同时挂载时计数为两者之和。
 *   [0] seen    : 程序被触发的总次数
 *   [1] emitted : 实际提交的 free 事件数
 *   [2] skipped : 未能采集的指针数（超出 KM_BULK_FREE_MAX 或读取失败；
 *                 sheaf 模式按单对象采集，恒为 0）
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} bulk_free_stat SEC(".maps");

static __always_inline void bulk_free_count(__u32 idx, __u64 delta)
{
    __u64 *v = bpf_map_lookup_elem(&bulk_free_stat, &idx);

    if (v)
        __sync_fetch_and_add(v, delta);
}

/*
 * kmem_cache_free_bulk(struct kmem_cache *s, size_t size, void **p)
 *   PT_REGS_PARM1 = s   （不关心：地址匹配在用户态完成）
 *   PT_REGS_PARM2 = size
 *   PT_REGS_PARM3 = p
 *
 * 为什么需要补采：
 *   kfree_bulk() 是 kmem_cache_free_bulk(NULL, size, p) 的内联包装，
 *   而 kmem_cache_free_bulk() 的整个实现没有任何 tracepoint；
 *   kvfree_rcu 的批量回收（CONFIG_KVFREE_RCU_BATCHED=y）正是走这条路。
 *   因此经 kfree_rcu/kvfree_rcu 释放的 kmalloc 对象不会产生 kmem/kfree
 *   事件，后续同址 alloc 会被账本误判为 duplicate_alloc。
 *
 * 为什么按 CPU 挂载：
 *   kprobe 的 perf event 是 per-CPU 的，批量回收可在任意 CPU 上执行。
 *   用户态会为每个在线 CPU 各挂一条 link（见 collector_manual.c）。
 *
 * 为什么只取前 N 个：
 *   Ring Buffer 内存必须有界（§19.1）。超出部分计入 skipped，
 *   让使用者能判断"漏采量"而不是把部分覆盖当成全量。
 */
SEC("kprobe")
int handle_bulk_free(struct pt_regs *ctx)
{
    __u64 size = PT_REGS_PARM2(ctx);
    void **p = (void **)PT_REGS_PARM3(ctx);
    __u32 emitted = 0;
    __u32 i;

    if (!collect_bulk_free)
        return 0;

    bulk_free_count(0, 1); /* seen */

    if (!p || size == 0)
        return 0;

    if (size > KM_BULK_FREE_MAX) {
        bulk_free_count(2, size - KM_BULK_FREE_MAX); /* skipped */
        size = KM_BULK_FREE_MAX;
    }

#pragma unroll
    for (i = 0; i < KM_BULK_FREE_MAX; i++) {
        __u64 addr = 0;
        __u32 flags = KM_MEM_EVENT_F_SIZE_UNKNOWN;

        if (i >= size)
            continue;

        if (bpf_probe_read_kernel(&addr, sizeof(addr), &p[i]) != 0) {
            bulk_free_count(2, 1); /* skipped: 读取失败 */
            continue;
        }

        if (!addr)
            flags |= KM_MEM_EVENT_F_ADDR_NULL;

        flags |= KM_MEM_EVENT_F_FROM_BULK_FREE;
        emitted++;
        emit_event(ctx, KM_MEM_EVENT_FREE, addr, 0, flags);
    }

    bulk_free_count(1, emitted);
    return 0;
}

/*
 * 延迟释放补采：内核 6.18+（含 7.0）的 SLUB sheaf 快路径。
 *
 * kfree_rcu()/kvfree_rcu() 的第一步就尝试 kfree_rcu_sheaf()：
 * 把对象塞进 per-CPU rcu_free 捆；捆满后由 rcu_free_sheaf() 回调调用
 * __kmem_cache_free_bulk()（static、无 tracepoint）真正释放。
 * 这条路径既不触发 kmem/kfree，也不会调用导出的 kmem_cache_free_bulk，
 * 只挂后者会漏掉几乎全部延迟释放；用户态因此同时挂载两个探针。
 * 注意本探针在【入队】时就上报：sheaf 返回 false 的极少回落会稍后
 * 又被批量探针报一次，第二次因账本已移除记录而计入未命中，不影响账本。
 *
 * __kfree_rcu_sheaf(struct kmem_cache *s, void *obj)
 *   PT_REGS_PARM1 = s
 *   PT_REGS_PARM2 = obj
 *
 * 语义说明：这里在【入队】时刻提交 free 事件。对象真正回收要等一个
 * 宽限期，但在此之前内存不可能被重新分配，所以用于地址配对不会制造
 * 假阴性；代价是"活动对象"会略偏低（详见 README 已知边界）。
 *
 * 返回 false 的回落路径（跨 NUMA 节点、cache 无 sheaves、取不到空捆）
 * 仍会走 kfree_bulk() 或 channel 3 的 kvfree()，由同时挂载的
 * kmem_cache_free_bulk 探针或 kmem/kfree tracepoint 覆盖。
 */
SEC("kprobe")
int handle_kfree_rcu_sheaf(struct pt_regs *ctx)
{
    __u64 obj = PT_REGS_PARM2(ctx);
    __u32 flags = KM_MEM_EVENT_F_SIZE_UNKNOWN |
                  KM_MEM_EVENT_F_FROM_KFREE_RCU;

    if (!collect_bulk_free)
        return 0;

    bulk_free_count(0, 1); /* seen */

    if (!obj)
        flags |= KM_MEM_EVENT_F_ADDR_NULL;

    bulk_free_count(1, 1); /* emitted */
    emit_event(ctx, KM_MEM_EVENT_FREE, obj, 0, flags);
    return 0;
}

SEC("tracepoint/kmem/kfree")
int handle_kfree(void *vctx)
{
    /* kfree 事件不提供大小，必须置 SIZE_UNKNOWN，用户态不得假定为 0 字节对象 */
    __u32 flags = KM_MEM_EVENT_F_SIZE_UNKNOWN;
    __u64 ptr;

#ifdef KM_FMT_KFREE
    ptr = read_ctx_u64(vctx, KM_KFREE_PTR_OFF, KM_KFREE_PTR_SIZE);
#else
    ptr = ((struct kfree_trace_ctx *)vctx)->ptr;
#endif

    if (!ptr)
        flags |= KM_MEM_EVENT_F_ADDR_NULL;

    return emit_event(vctx, KM_MEM_EVENT_FREE, ptr, 0, flags);
}

/* ------------------------------------------------------------------ */
/* 页面分配失败事件（§4.3 P2）                                          */
/* ------------------------------------------------------------------ */

/*
 * 为什么不用 kmem/mm_page_alloc tracepoint
 * ======================================
 * 该 tracepoint 只在分配【成功之后】触发，失败根本不会走到它。
 * 因此失败只能通过分配器入口 + 返回探测：
 *   入口  kprobe   : 暂存 order / gfp_flags / preferred_nid
 *   返回  kretprobe: 返回值为 NULL 即失败
 *
 * 符号差异（由用户态探测后按名字附加）
 * =====================================
 * 6.16+ 内核把 buddy 分配器的核心入口改名为 __alloc_frozen_pages_noprof，
 * 公共入口 alloc_pages、vma_alloc_folio 全部汇入它；
 * __alloc_pages_noprof 只剩少数旧调用方，5.x 则只有 __alloc_pages。
 * 三者前三个参数一致：
 *   struct page *f(gfp_t gfp, unsigned int order, int preferred_nid, ...)
 * 因此参数偏移可用同一套 PT_REGS_PARM1/2/3 读取，用户态按
 * "__alloc_frozen_pages_noprof → __alloc_pages_noprof → __alloc_pages"
 * 的顺序挑一个附加（只挂一个，避免重复计数）。
 * 三者都不存在时用户态不会附加本程序（能力矩阵标 UNAVAILABLE）。
 */
const volatile int collect_page_fail = 0;

/*
 * 合成失败注入的运行时开关（仪器验证专用）。
 *
 * 必须与编译期的 KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER 同时生效：
 * 宏未启用时下面的条件恒为假，该变量即使被写成 1 也不产生任何影响。
 *
 * 为什么还要这个运行时开关，而不是只靠编译期宏：
 * 一个启用宏的二进制如果每次都自动注入，任何一次普通采集都会把
 * 正常分配误报成失败。必须由使用者显式传 --inject-synthetic 才生效，
 * 形式上等价于"双钥匙"，避免误用。
 *
 * 为什么保持定义、不做 #ifdef 包裹：
 * 用户态需要在加载前写入、加载后回读；变量始终存在才能让回读
 * 明确区分"写入成功但宏未启用"与"变量根本不存在"。
 */
#if KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER > 0
const volatile int inject_synthetic = 0;
#endif

/*
 * 入口暂存：key = tid，value 为该线程的 LIFO 栈。
 *
 * 为什么按 tid 而不是单一全局槽位：
 * 分配可在任意 CPU、任意线程并发发生，全局槽位会互相覆盖，
 * 导致 order/gfp 与返回结果配对错误。
 *
 * 为什么每个 tid 存"栈"而不是单值：
 * 同一线程内可能嵌套分配（分配触发回收，回收再分配）。
 * 单值暂存会被内层覆盖；内层返回删除条目后，外层返回查不到记录。
 * 实测 entry_missed 达 83%（54 入口 / 45 失配），失败次数因此不可信。
 *
 * 为什么不无限深：map 内存必须有界（§19.1）。
 * 栈深由 page_fail.h 的 KM_PAGE_FAIL_DEPTH 统一定义——BPF 侧用它算
 * map value 大小，用户态用它解释失配上界，两处不能各写一份。
 * 更深嵌套计入 stack_overflow 并如实报告，而不是静默丢数据。
 */

/* 单次分配的请求侧参数 */
struct page_fail_req {
    __u64 gfp_flags;
    __u32 order;
    __s32 preferred_nid;
    __s32 stack_id; /* 入口抓取的调用栈；低阶/失败为 -1 */
};

/* 每个 tid 的暂存槽：depth 为已用层数，req[] 为栈（下标 0 为最外层） */
struct page_fail_arg {
    __u32 depth;
    __u32 pad;
    struct page_fail_req req[KM_PAGE_FAIL_DEPTH];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct page_fail_arg);
} page_fail_arg SEC(".maps");

/*
 * 诊断计数（8 个 u64）：
 *   [0] entry_seen         : 入口探针触发次数（全部分配，含成功）
 *   [1] exit_seen          : 返回探针触发次数
 *   [2] entry_missed       : 返回时栈为空（入口未暂存成功）
 *   [3] submit_fail        : 失败事件 Ring Buffer reserve 失败
 *   [4] entry_update_fail  : 暂存条目创建失败（map 满/写入被拒）
 *   [5] exit_delete_fail   : 保留槽位，当前实现不删除条目，恒为 0
 *   [6] stack_overflow     : 嵌套深度超过 KM_PAGE_FAIL_DEPTH
 *   [7] synthetic_injected : 合成注入把成功返回伪装成失败的次数
 *
 * [7] 必须与 total 对照：[7] 为 0 而 total 非 0，说明本次全都是真实失败；
 * 两者相等则说明观测期内只有合成事件。这个差额是判断
 * "合成验证是否混入了真实数据"的唯一依据。
 *
 * 为什么必须有 entry/exit 两个计数：
 * 若只给"失败次数 0"，无法区分"确实没有失败"与"探针只挂上了一半"。
 *
 * 为什么还要单独记 update 失败与栈溢出：
 * 实测出现过 entry_seen=54、exit_seen=54、entry_missed=45 的组合。
 * 一次嵌套只消耗 1 次失配（内层命中、外层失配），
 * 45 次失配需要 90 次入口，而入口只有 54 次——该组合与"纯嵌套"矛盾，
 * 更可能是 map 写入静默失败。两者分开计数才能判定真实原因，
 * 否则任何修复都无法验证（这是实测教训，不是假设）。
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} page_fail_stat SEC(".maps");

static __always_inline void page_fail_count(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&page_fail_stat, &idx);

    if (v)
        __sync_fetch_and_add(v, 1);
}

/*
 * 入口探针。
 *   PT_REGS_PARM1 = gfp_t gfp
 *   PT_REGS_PARM2 = unsigned int order
 *   PT_REGS_PARM3 = int preferred_nid
 * 参见 include/page_fail.h 的签名说明。
 *
 * 暂存方式：把本次请求压入该 tid 的 LIFO 栈。
 * 不能用"单个值覆盖"，否则嵌套分配时外层请求会被内层冲掉，
 * 外层返回时无法判定成败（实测 83% 失配）。
 */
SEC("kprobe")
int handle_page_alloc_entry(struct pt_regs *ctx)
{
    struct page_fail_arg *slot;
    __u32 tid;
    __u32 depth;

    if (!collect_page_fail)
        return 0;

    page_fail_count(0); /* entry_seen */

    tid = (__u32)bpf_get_current_pid_tgid();

    slot = bpf_map_lookup_elem(&page_fail_arg, &tid);
    if (!slot) {
        /*
         * 该 tid 首次进入：创建空槽（depth=0）后重新取指针。
         *
         * 为什么不用 BPF_NOEXIST 判断"是否已存在"：
         * lookup 已明确回答该问题；用 BPF_ANY 覆盖是幂等的，
         * 而 NOEXIST 在并发场景下会把"别人刚建好"误判成失败。
         */
        struct page_fail_arg fresh;

        /*
         * 必须把整个结构体清零再传给 update：
         * verifier 要求传给 helper 的栈内存全部已初始化，
         * 只赋值 depth/pad 会让 req[] 处于未初始化状态而被拒绝
         * （"invalid indirect read from stack"）。
         */
        __builtin_memset(&fresh, 0, sizeof(fresh));
        if (bpf_map_update_elem(&page_fail_arg, &tid, &fresh, BPF_ANY) != 0) {
            /* map 满或写入被拒：入口已计数，但无暂存可用 */
            page_fail_count(4); /* entry_update_fail */
            return 0;
        }

        slot = bpf_map_lookup_elem(&page_fail_arg, &tid);
        if (!slot) {
            page_fail_count(4);
            return 0;
        }
    }

    /*
     * depth = slot->depth 后必须先判上界再写 req[depth]：
     * depth 来自 map（verifier 只知道是 u32），
     * 显式判 ">= KM_PAGE_FAIL_DEPTH" 后它被收窄到 [0, DEPTH-1]，
     * req[depth] 的偏移才可被 verifier 证明在 map value 之内。
     * 否则会以 "unbounded memory access" 拒绝加载。
     */
    depth = slot->depth;
    if (depth >= KM_PAGE_FAIL_DEPTH) {
        /*
         * 栈已满。两种可能：
         *   1) 真实嵌套超过 KM_PAGE_FAIL_DEPTH 层；
         *   2) 某次返回探针丢失（kretprobe 实例耗尽等），depth 永久偏高。
         *
         * 若继续拒绝暂存，该 tid 会一直停在满栈状态、再也无法配对，
         * 一次偶发丢失就会让整条线程永久失效。因此这里计数后把栈清空，
         * 再暂存本次请求：代价是丢掉已污染的几帧，但恢复配对能力。
         *
         * 被丢弃的帧（最多 KM_PAGE_FAIL_DEPTH 个）返回时会发现栈已空，
         * 逐个计入 entry_missed；因此 entry_missed 的上界是
         * "entry_update_fail + DEPTH × stack_overflow"。
         */
        page_fail_count(6); /* stack_overflow */
        depth = 0;
    }

    /*
     * 显式逐字段赋值：避免依赖空初始化在 -target bpf 下的支持。
     *
     * gfp_t 是 32 位无符号类型。x86-64 / arm64 的调用约定通常会把 32 位参数
     * 零扩展到 64 位寄存器，但这一点不应被假定——高 32 位残留会让 gfp_flags
     * 出现不可能的标志位。显式截断到 32 位。
     */
    slot->req[depth].gfp_flags = (__u64)((__u32)PT_REGS_PARM1(ctx));
    slot->req[depth].order = (__u32)PT_REGS_PARM2(ctx);
    slot->req[depth].preferred_nid = (__s32)PT_REGS_PARM3(ctx);
    slot->req[depth].stack_id = -1;
    /*
     * 只对高阶请求抓栈：入口对每次分配都执行，低阶分配频率太高。
     * 栈采集失败不阻止暂存：失败时 stack_id=-1，报告显示"未采集"。
     */
    if (slot->req[depth].order >= KM_PAGE_FAIL_STACK_MIN_ORDER) {
        __s32 sid = bpf_get_stackid(ctx, &stacks, BPF_F_FAST_STACK_CMP);

        if (sid >= 0)
            slot->req[depth].stack_id = sid;
    }
    slot->depth = depth + 1;
    return 0;
}

/*
 * 返回探针。
 * 返回值为 struct page *，NULL 表示分配失败。
 *
 * 从该 tid 的栈顶弹出一条请求：
 *   - 弹不到（栈空 / 损坏）：入口未成功暂存，计入 entry_missed，
 *     但【失败仍然要计数】——参数用哨兵 order 标记为不可知
 *   - 弹到但为成功返回：直接结束，不产生失败记录
 *   - 弹到且返回 NULL：提交一条带完整请求参数的失败记录
 *
 * 为什么不存在"删除 map 条目"这一步：
 * 条目按 tid 复用，depth 归零即视为空槽。
 * 频繁 delete+insert 会让 map 分配器在热路径上反复加锁，
 * 而保留条目可以完全避免这条开销。
 */
SEC("kretprobe")
int handle_page_alloc_exit(struct pt_regs *ctx)
{
    struct page_fail_arg *slot;
    struct page_fail_req local;
    __u64 ret;
    __u64 pid_tgid;
    __u32 tid;
    __u32 depth;
    int paired;

    if (!collect_page_fail)
        return 0;

    page_fail_count(1); /* exit_seen */

    tid = (__u32)bpf_get_current_pid_tgid();

    /*
     * 成败必须最先判定，且与暂存配对彻底解耦。
     *
     * 早期实现在"栈为空"时直接 return，于是入口探针被跳过、或被栈溢出
     * 丢弃的那些失败【根本没有被记录】。真机重负载实测 65% 的入口帧被
     * 丢弃，失败总数会系统性偏小。失败次数是本功能的核心结论：
     * 宁可丢请求参数，也绝不能丢"发生过失败"这件事。
     */
    ret = (__u64)PT_REGS_RC(ctx);

    /*
     * 先清零：verifier 要求读取前所有栈槽都已初始化。
     * 这三个字段只在 paired 分支读取，但 verifier 不做跨变量的
     * 相关性证明，未初始化会被拒绝加载。
     */
    local.gfp_flags = 0;
    local.order = 0;
    local.preferred_nid = 0;
    local.stack_id = -1;

    paired = 0;
    slot = bpf_map_lookup_elem(&page_fail_arg, &tid);
    if (slot) {
        depth = slot->depth;
        if (depth == 0) {
            /*
             * 栈为空：入口未暂存成功。
             * 常见原因是内核的 BPF 递归保护跳过了入口探针
             * （同 CPU 上已有 BPF 程序在跑），或该帧已被栈溢出丢弃。
             */
            page_fail_count(2); /* entry_missed */
        } else if (depth > KM_PAGE_FAIL_DEPTH) {
            /* 损坏值：只可能来自数据损坏，计为失配而不是编造记录 */
            page_fail_count(2); /* entry_missed */
        } else {
            /*
             * 上界必须是【大于】而不是【大于等于】：
             * depth == KM_PAGE_FAIL_DEPTH 表示栈正好满，是合法状态。
             * 早期写成 >= 会把合法的满栈误判为损坏，返回时不再弹栈，
             * 该 tid 就此永久卡在满栈（实测 entry_missed=510/510、
             * stack_overflow=454 即由此产生）。
             *
             * 这里的范围判断同时服务于 verifier：先排除 depth==0，
             * 再排除 depth>DEPTH，正常分支里 depth ∈ [1, DEPTH]，
             * 因此 req[depth-1] 的下标恒在 [0, DEPTH-1]，不会越界。
             */
            depth = depth - 1;
            local.gfp_flags = slot->req[depth].gfp_flags;
            local.order = slot->req[depth].order;
            local.preferred_nid = slot->req[depth].preferred_nid;
            local.stack_id = slot->req[depth].stack_id;
            slot->depth = depth;
            paired = 1;
        }
    } else {
        /* 该 tid 从未建立暂存槽（首次 update 失败等） */
        page_fail_count(2); /* entry_missed */
    }

#if KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER > 0
    /*
     * 合成失败注入（仪器验证专用，默认关闭）。
     *
     * 只改【观测侧判定】，不动内核的真实返回值：被伪装的这次分配在内核里
     * 仍然成功，调用者拿到的是有效 page 指针。因此合成模式下请求侧失败数
     * 与探针失败数故意不一致，不能互相交叉验证。
     *
     * 三个条件缺一不可：
     *   编译期宏 > 0    : 本段是否被编译进来（默认 -1 时整段不存在）
     *   inject_synthetic : 运行时 --inject-synthetic
     *   paired           : 有可信的 order 才谈阈值
     */
    if (inject_synthetic && ret && paired &&
        local.order >= (__u32)KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER) {
        ret = 0;
        page_fail_count(7); /* synthetic_injected */
    }
#endif

    if (ret)
        return 0; /* 分配成功，不采集 */

    {
        struct km_page_fail_event rec_local = {};

        pid_tgid = bpf_get_current_pid_tgid();

        rec_local.timestamp_ns = bpf_ktime_get_ns();
        if (paired) {
            rec_local.gfp_flags = local.gfp_flags;
            rec_local.order = local.order;
            rec_local.preferred_nid = local.preferred_nid;
            rec_local.stack_id = local.stack_id;
        } else {
            /*
             * 未配对：请求参数不可知。用哨兵显式标记，绝不能用 0——
             * order=0 是合法请求，会被读成"真的请求了 Order 0"。
             * 用户态据此只计入总数与时间轴，不进直方图与样本。
             */
            rec_local.gfp_flags = 0;
            rec_local.order = KM_PAGE_FAIL_ORDER_UNKNOWN;
            rec_local.preferred_nid = -1;
            rec_local.stack_id = -1;
        }
        rec_local.pid = pid_tgid >> 32;
        rec_local.tid = (__u32)pid_tgid;

#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
        /* 老内核：失败记录同样走 perf_event_array */
        if (bpf_perf_event_output(ctx, &events_perf, BPF_F_CURRENT_CPU,
                                  &rec_local, sizeof(rec_local)) != 0)
            page_fail_count(3); /* submit_fail */
        return 0;
#else
        struct km_page_fail_event *rec;

        rec = bpf_ringbuf_reserve(&events, sizeof(*rec), 0);
        if (!rec) {
            page_fail_count(3); /* submit_fail */
            return 0;
        }
        __builtin_memcpy(rec, &rec_local, sizeof(*rec));
        bpf_ringbuf_submit(rec, 0);
        return 0;
#endif
    }
}
