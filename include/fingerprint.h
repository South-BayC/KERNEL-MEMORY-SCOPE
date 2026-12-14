/*
 * fingerprint.h - 按调用路径聚合的活动对象统计
 *
 * 设计依据：设计文档 V1.1 §11（Allocation Fingerprint）
 *
 * 这是调用栈采集的最终目的
 * ======================
 * 只有调用栈不够——需要回答"哪条分配路径占用最多内存/对象"。
 * 本模块按 stack_id 聚合，输出排序后的热点列表。
 *
 * 关键约束（§11.3 规范化原则）
 * ==========================
 * 1. 指纹就是 stack_id：相同调用路径的内核栈哈希相同，
 *    天然共享一份栈记录，不需要额外的规范化算法。
 * 2. 符号解析失败的栈【单独计数】，不得与其他未知栈合并。
 *    实现上用 stack_id = -1 表示"未获取栈"，它是一个独立类别，
 *    不与任何真实指纹混同。
 * 3. 指纹算法版本写入会话元数据（这里是 stack_id 的来源：
 *    bpf_get_stackid + BPF_F_FAST_STACK_CMP），
 *    跨内核比较时必须提示符号环境可能不同。
 *
 * 统计字段（§11.4）
 * ================
 * alloc_count / free_count / active_object_count / active_bytes /
 * total_allocated_bytes / total_freed_bytes / first_seen / last_seen
 */
#ifndef KMSCOPE_FINGERPRINT_H
#define KMSCOPE_FINGERPRINT_H

#include <stddef.h>
#include <stdint.h>

#include "event.h"

/*
 * 最多追踪的不同指纹（调用路径）数。
 *
 * 历史教训：早期实现把 4096 直接当作哈希槽位上限，并在查找之前
 * 检查装载因子——槽位用满后连【已存在】的路径也不再累加，
 * 指纹统计会在某一刻静默“冻结”，长会话的热点列表系统性少报。
 * 现在 KM_FP_MAX 只表示路径条数上限，槽位随装载因子动态扩容。
 *
 * 槽位上限取 8192（4096 / 0.75 向上取 2 的幂），
 * 单个 fingerprint_stat 约 80 字节，满配约 640 KB。
 */
#define KM_FP_MAX 4096

/* 哈希表槽位上限；保证 4096 条路径时装载因子不超过 0.5 */
#define KM_FP_MAX_SLOTS 8192

/* 未获取栈的 stack_id 标记 */
#define KM_FP_NO_STACK (-1)

/* 单个指纹的统计 */
struct fingerprint_stat {
    int32_t stack_id;
    int valid; /* 1 = 该槽位已启用 */

    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t active_object_count;
    uint64_t active_bytes;
    uint64_t total_allocated_bytes;
    uint64_t total_freed_bytes;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    /* 该指纹下出现过的最大单对象大小，用于识别大块分配 */
    uint64_t max_object_size;

    /*
     * 窗口增长（§11.4 window_growth）所需的两个快照。
     *
     * 为什么不在报告阶段算：
     *   "窗口内增长"必须有时间序列。指纹集合本身只保存活动量，
     *   事后无法还原它在中途的变化。因此在每个窗口边界由消费线程
     *   调用 fingerprint_window_tick() 记录首末快照。
     *
     * 语义（报告里必须写明）：
     *   first_window_index : 该指纹首次被计入窗口时的窗口序号
     *   first_window_bytes : 那个窗口结束时的 active_bytes
     *   last_window_bytes  : 最后一个窗口结束时的 active_bytes
     *   window_growth      = last_window_bytes - first_window_bytes
     *
     * 只在跨至少 2 个窗口时有意义；单窗口内增长的指纹无法用
     * 这个口径表达，报告会把 has_window_growth 置 0 而不是编造数字。
     */
    int has_window_snapshot;
    uint64_t first_window_index;
    uint64_t first_window_bytes;
    uint64_t last_window_index;
    uint64_t last_window_bytes;
};

/* 指纹集合（开放寻址哈希，按 stack_id 索引） */
struct fingerprint_set {
    struct fingerprint_stat *slots;
    size_t capacity; /* 2 的幂 */
    size_t used;
    uint64_t overflow; /* 因路径数达上限（或扩容失败）未记录的新路径事件数 */
};

/* 初始化/销毁 */
int fingerprint_init(struct fingerprint_set **out, size_t initial_capacity);
void fingerprint_destroy(struct fingerprint_set *fs);

/*
 * 记录一次分配。
 *
 * 调用方必须保证：这条 alloc 确实进入了账本（未被 duplicate 拒绝）。
 * 否则 active_object_count 会偏大。
 */
void fingerprint_on_alloc(struct fingerprint_set *fs,
                          const struct km_mem_event *ev, uint64_t size);

/*
 * 记录一次释放。
 *
 * size 必须来自 alloc 记录（free 事件本身不带大小）。
 * 若该 stack_id 没有对应记录（如 free 匹配了会话外对象），
 * 只累计 free_count，不减 active。
 */
void fingerprint_on_free(struct fingerprint_set *fs, int32_t stack_id,
                         uint64_t size, uint64_t timestamp_ns);

/*
 * 按活动字节降序取出前 N 个指纹。
 * 返回实际写入的数量。
 */
size_t fingerprint_top_by_bytes(const struct fingerprint_set *fs,
                                struct fingerprint_stat *out, size_t n);

/* 总活动对象数与字节数（含无栈类别） */
void fingerprint_totals(const struct fingerprint_set *fs, uint64_t *objects,
                        uint64_t *bytes);

/* 用于报告：指纹集合的内存占用 */
size_t fingerprint_memory_bytes(const struct fingerprint_set *fs);

/*
 * 窗口边界快照（§11.4 window_growth）。
 *
 * window_index : 当前窗口的序号（从 0 开始，单调递增）
 *
 * 调用时机：消费线程在每个窗口结束时调用一次，与窗口聚合同步。
 * 开销：遍历一次哈希表（最多 8192 槽位），O(容量)，
 *       相对事件处理可忽略；每窗口仅一次。
 *
 * 语义细节：
 *   - 某指纹第一次被看到时记录 first_window_index / first_window_bytes；
 *   - 每次调用都更新 last_window_bytes 为当前活动字节；
 *   - 只有 first_window_index < window_index 才认为"跨窗口"，
 *     此时 window_growth 才有定义。
 */
void fingerprint_window_tick(struct fingerprint_set *fs,
                             uint64_t window_index);

/*
 * 取某指纹的窗口增长。
 *
 * 返回 0 成功并填充 *growth 与 *has；跨窗口时 *has = 1。
 * 指纹不存在时返回 -1。
 */
int fingerprint_window_growth(const struct fingerprint_set *fs,
                              int32_t stack_id, int64_t *growth, int *has);

#endif /* KMSCOPE_FINGERPRINT_H */
