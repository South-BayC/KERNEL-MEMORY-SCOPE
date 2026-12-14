/*
 * layout_check.c - Tracepoint 布局核对实现
 */
#include "layout_check.h"

#include <stdio.h>
#include <string.h>

#include "common.h"
#include "tracefs.h"

/*
 * kmem/kmalloc 期望布局。
 * 与 bpf/mem_events.bpf.c 中的布局必须严格一致。
 *
 * 目标板构建时（scripts/target/gen.py）会用目标 format 生成
 * KM_KMALLOC_EXPECTED，此时期望表直接来自目标内核——32 位与字段重排
 * 都能正确核对；普通构建沿用下面的固定表（x86_64 基线）。
 */
#ifdef KM_KMALLOC_EXPECTED
const struct km_expected_field k_kmalloc_expected[] = { KM_KMALLOC_EXPECTED };
#else
const struct km_expected_field k_kmalloc_expected[] = {
    {"common_type", 0, 2},
    {"common_flags", 2, 1},
    {"common_preempt_count", 3, 1},
    {"common_pid", 4, 4},
    {"call_site", 8, 8},
    {"ptr", 16, 8},
    {"bytes_req", 24, 8},
    {"bytes_alloc", 32, 8},
    {"gfp_flags", 40, 8},
};
#endif
const size_t k_kmalloc_expected_count =
    sizeof(k_kmalloc_expected) / sizeof(k_kmalloc_expected[0]);

/* kmem/kfree 期望布局（与 struct kfree_trace_ctx 一致） */
#ifdef KM_KFREE_EXPECTED
const struct km_expected_field k_kfree_expected[] = { KM_KFREE_EXPECTED };
#else
const struct km_expected_field k_kfree_expected[] = {
    {"common_type", 0, 2},
    {"common_flags", 2, 1},
    {"common_preempt_count", 3, 1},
    {"common_pid", 4, 4},
    {"call_site", 8, 8},
    {"ptr", 16, 8},
};
#endif
const size_t k_kfree_expected_count =
    sizeof(k_kfree_expected) / sizeof(k_kfree_expected[0]);

/* kmem/kmem_cache_free 期望布局（与 struct kmem_cache_free_trace_ctx 一致） */
#ifdef KM_CACHE_FREE_EXPECTED
const struct km_expected_field k_cache_free_expected[] = {
    KM_CACHE_FREE_EXPECTED
};
#else
const struct km_expected_field k_cache_free_expected[] = {
    {"common_type", 0, 2},
    {"common_flags", 2, 1},
    {"common_preempt_count", 3, 1},
    {"common_pid", 4, 4},
    {"call_site", 8, 8},
    {"ptr", 16, 8},
    /*
     * name 是 __data_loc char[]，在 format 中 size=4。
     * 这不是指针：低 16 位为偏移、高 16 位为长度。
     * 若此处误判为 8 字节指针，布局核对会失败——这正是期望的防护。
     */
    {"name", 24, 4},
};
#endif
const size_t k_cache_free_expected_count =
    sizeof(k_cache_free_expected) / sizeof(k_cache_free_expected[0]);

int km_layout_check(const char *format_path,
                    const struct km_expected_field *expected, size_t count,
                    struct km_layout_result *out)
{
    struct tracepoint_format fmt;
    char errbuf[256];
    size_t i;

    if (!format_path || !expected || !out)
        return -1;

    memset(out, 0, sizeof(*out));

    if (count == 0)
        return -1;

    if (tracefs_parse_format(format_path, NULL, &fmt, errbuf,
                             sizeof(errbuf)) != KM_OK) {
        snprintf(out->detail, sizeof(out->detail), "format 解析失败: %.400s",
                 errbuf);
        return 0;
    }

    for (i = 0; i < count; i++) {
        int idx = tracepoint_find_field(&fmt, expected[i].name);

        if (idx < 0) {
            snprintf(out->detail, sizeof(out->detail),
                     "缺少字段 '%s'（eBPF 程序假定存在）", expected[i].name);
            return 0;
        }

        if (fmt.fields[idx].offset != expected[i].offset) {
            snprintf(out->detail, sizeof(out->detail),
                     "字段 '%s' 偏移不匹配：内核=%u，程序假定=%u",
                     expected[i].name, fmt.fields[idx].offset,
                     expected[i].offset);
            return 0;
        }

        if (fmt.fields[idx].size != expected[i].size) {
            snprintf(out->detail, sizeof(out->detail),
                     "字段 '%s' 大小不匹配：内核=%u，程序假定=%u",
                     expected[i].name, fmt.fields[idx].size,
                     expected[i].size);
            return 0;
        }
    }

    if (fmt.unparsed_field_count > 0) {
        snprintf(out->detail, sizeof(out->detail),
                 "已核对 %zu 个字段，但有 %zu 个字段无法解析，布局核对不完整",
                 count, fmt.unparsed_field_count);
        return 0;
    }

    out->ok = 1;
    snprintf(out->detail, sizeof(out->detail),
             "已核对 %zu 个字段，偏移与大小全部匹配", count);
    return 0;
}
