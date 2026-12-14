/*
 * event.h - 内核/用户态共享的统一内存事件结构
 *
 * 设计依据：设计文档 V1.1 §8.2（统一事件结构建议）、§17.1（数据模型原则）
 *
 * 本头文件同时被两类编译单元包含：
 *   1) eBPF 程序（bpf/mem_events.bpf.c）—— 此时 __u64/__u32/__s32 来自 vmlinux.h
 *   2) 用户态代码 —— 此时类型来自 <linux/types.h>（由 libbpf-dev 提供）
 *
 * 字段语义（严格按 §8.2，不得自行扩展含义）：
 *   timestamp_ns : 单调时钟纳秒。BPF 侧用 bpf_ktime_get_ns()（CLOCK_MONOTONIC），
 *                  用户态用 clock_gettime(CLOCK_MONOTONIC)，两者同源、可直接比较。
 *   address      : 本次会话内用于生命周期配对的对象地址，不是永久身份。
 *   size         : 分配大小；free 事件数据源不提供时为 0，并置 SIZE_UNKNOWN 标志。
 *   stack_id     : 调用栈标识（bpf_get_stackid 的哈希）。未启用 --stacks
 *                  或取栈失败时为 -1，并置 STACK_MISSING；事件仍照常提交。
 *   pid/tid      : 事件发生时的上下文进程/线程 ID。
 *   type         : alloc 或 free。
 *   flags        : 字段缺失、栈获取失败、空地址等状态位。
 *
 * 该结构是内部统一格式，不是任何 Tracepoint 的原始字段布局。
 * 实际字段映射由 collector/layout_check 在加载前基于 format 文件核对。
 */
#ifndef KMSCOPE_EVENT_H
#define KMSCOPE_EVENT_H

#ifdef __VMLINUX_H__
/* BPF 侧：类型由 vmlinux.h（或 bpf_helpers.h 引入的 UAPI 定义）提供 */
#else
#include <linux/types.h>
#endif

/* 事件类型（§8.2） */
enum km_mem_event_type {
    KM_MEM_EVENT_ALLOC = 1,
    KM_MEM_EVENT_FREE = 2,
};

/* 事件状态标志位 */
enum km_mem_event_flags {
    KM_MEM_EVENT_F_STACK_MISSING = 1u << 0, /* 未获取调用栈 */
    KM_MEM_EVENT_F_SIZE_UNKNOWN = 1u << 1,  /* 数据源不提供大小 */
    KM_MEM_EVENT_F_ADDR_NULL = 1u << 2,     /* 观测到空地址，可疑 */
    /* 该 free 事件来自 kmem_cache_free 补充路径，而非 kfree */
    KM_MEM_EVENT_F_FROM_CACHE_FREE = 1u << 3,
    /*
     * 该 free 事件来自 kmem_cache_free_bulk 补充路径。
     *
     * kfree_bulk() 不经过 kfree()，也没有任何 tracepoint，
     * 老内核的 kvfree_rcu 批量回收正是走这条路。必须与 cache_free 分开标记，
     * 否则无法判断补采是否真的覆盖了批量回收。
     */
    KM_MEM_EVENT_F_FROM_BULK_FREE = 1u << 4,
    /*
     * 该 free 事件来自 kfree_rcu()/kvfree_rcu() 延迟释放补采（SLUB sheaf）。
     *
     * 内核 6.18 起（7.0 同样），slab 对象的 kfree_rcu() 先走 kfree_rcu_sheaf()：
     * 对象进入 per-CPU rcu_free 捆，捆满后由 rcu_free_sheaf() 回调调用
     * __kmem_cache_free_bulk()（static、无 tracepoint）完成释放。
     * 这条路径既不触发 kmem/kfree，也不调用导出的 kmem_cache_free_bulk，
     * 只挂后者会漏掉几乎全部延迟释放，因此两个探针都要挂。
     * 本事件记录在入队时刻：若 sheaf 返回 false 转向批量通道，同一对象
     * 会再被批量探针报一次，第二次因记录已移除而只计入未命中。
     *
     * 注意语义：该事件记录的是【入队时刻】，对象此后还要经过一个宽限期
     * 才真正可复用。用于地址配对是安全的（宽限期内不可能被重新分配），
     * 但不代表内存已经回收，报告里不得把它当成"已释放完成"。
     */
    KM_MEM_EVENT_F_FROM_KFREE_RCU = 1u << 5,
};

/*
 * 48 字节，8 字节对齐，无隐式填充。
 * Ring Buffer 记录必须保持 8 字节对齐，字段顺序不可随意调整。
 *
 * 字段布局严格对齐设计文档 §8.2：四个 __u64 后接四个 __u32。
 * 若把 stack_id 改为 __s32，会在尾部引入 4 字节填充，
 * 导致内核/用户态两侧 sizeof 不一致、Ring Buffer 记录错位。
 */
struct km_mem_event {
    __u64 timestamp_ns;
    __u64 address;
    __u64 size;
    __s64 stack_id;
    __u32 pid;
    __u32 tid;
    __u32 type;
    __u32 flags;
};

#endif /* KMSCOPE_EVENT_H */
