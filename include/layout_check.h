/*
 * layout_check.h - Tracepoint 字段布局与 eBPF 程序预期的一致性核对
 *
 * 设计依据：设计文档 V1.1 §7.3 第 4 步「将实际布局与 eBPF 程序预期核对」、
 *           §8.2「实际映射必须基于目标系统 format 文件和源码」
 *
 * 为什么需要单独一层：
 *   eBPF 程序里的 tracepoint 上下文结构体是按某个内核版本的布局硬编码的。
 *   如果目标内核字段顺序/大小发生变化，程序会读到错误偏移，
 *   产生"看似成功、实则错乱"的事件——这比加载失败更危险。
 *   因此必须在 attach 之前逐字段核对，不匹配就拒绝附加。
 */
#ifndef KMSCOPE_LAYOUT_CHECK_H
#define KMSCOPE_LAYOUT_CHECK_H

#include <stddef.h>
#include <stdint.h>

/* 单个期望字段 */
struct km_expected_field {
    const char *name;
    uint32_t offset;
    uint32_t size;
};

/* 校验结果 */
struct km_layout_result {
    int ok;
    char detail[512]; /* 成功时描述已核对字段数，失败时指出第一个不匹配项 */
};

/*
 * 校验 format 文件与期望布局是否一致。
 *
 * format_path : 如 /sys/kernel/tracing/events/kmem/kmalloc/format
 * expected    : 期望字段数组（按 eBPF 程序中的结构体定义书写）
 * count       : 字段个数
 * out         : 结果
 *
 * 返回 0 表示核对完成（是否通过看 out->ok）；负值表示读取/解析失败。
 */
int km_layout_check(const char *format_path,
                    const struct km_expected_field *expected, size_t count,
                    struct km_layout_result *out);

/* 本项目 eBPF 程序使用的两套期望布局，供 collector 引用 */
extern const struct km_expected_field k_kmalloc_expected[];
extern const size_t k_kmalloc_expected_count;
extern const struct km_expected_field k_kfree_expected[];
extern const size_t k_kfree_expected_count;

/*
 * kmem/kmem_cache_free 期望布局。
 * 与 bpf/mem_events.bpf.c 中的 struct kmem_cache_free_trace_ctx 严格一致。
 *
 * 注意 name 是 __data_loc char[]：size 为 4 而非指针大小，
 * 它编码的是"相对 ctx 的偏移 + 长度"，不是地址。
 */
extern const struct km_expected_field k_cache_free_expected[];
extern const size_t k_cache_free_expected_count;

#endif /* KMSCOPE_LAYOUT_CHECK_H */
