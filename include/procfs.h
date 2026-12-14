/*
 * procfs.h - /proc 数据源解析（buddyinfo / meminfo / pagetypeinfo）
 *
 * 设计依据：设计文档 §12.1（数据源）、§12.2（快照结构）、§20.3（解析测试）
 */
#ifndef KMSCOPE_PROCFS_H
#define KMSCOPE_PROCFS_H

#include <stddef.h>
#include <stdint.h>

#define KM_BUDDYINFO_PATH "/proc/buddyinfo"
#define KM_PAGETYPEINFO_PATH "/proc/pagetypeinfo"
#define KM_MEMINFO_PATH "/proc/meminfo"

struct buddy_order_stat {
    uint32_t order;
    uint64_t free_blocks;
};

struct buddy_zone_snapshot {
    char node_name[32];
    char zone_name[32];
    uint64_t timestamp_ns;
    size_t order_count;
    struct buddy_order_stat *orders;
};

/* 一次解析得到的全部 Zone 快照 */
struct buddy_snapshot {
    uint64_t timestamp_ns;
    size_t zone_count;
    size_t zone_capacity;          /* 内部容量，不参与报告输出 */
    struct buddy_zone_snapshot *zones;
    /* 解析诊断 */
    size_t line_count;
    size_t bad_line_count;
    size_t order_mismatch_count;
};

/*
 * 解析 buddyinfo 文本到快照。返回值：
 *   KM_OK              解析成功（至少一个 Zone）
 *   负错误码           读取或解析失败
 * 调用方负责 buddy_snapshot_free()。
 */
int buddy_snapshot_parse_file(const char *path, struct buddy_snapshot *out,
                             char *errbuf, size_t errlen);
void buddy_snapshot_free(struct buddy_snapshot *snap);

/* 计算某个 Zone 在 Order>=min_order 范围内的空闲块总数 */
uint64_t buddy_snapshot_blocks_from_order(const struct buddy_zone_snapshot *zone,
                                          uint32_t min_order);
/* 估算 Zone 的 Buddy 空闲字节数，需传入基础页大小（设计文档 §12.3） */
uint64_t buddy_snapshot_free_bytes(const struct buddy_zone_snapshot *zone,
                                   uint64_t page_size);

/* /proc/meminfo 中若干字段的读取结果 */
struct meminfo_probe {
    int has_cma_total;
    int has_cma_free;
    uint64_t cma_total_kb;
    uint64_t cma_free_kb;
    int has_mem_total;
    int has_mem_free;
    uint64_t mem_total_kb;
    uint64_t mem_free_kb;
    int parse_ok;
};

/* CMA 统计数据的可用性判定（探测与报告渲染必须用同一判据） */
enum cma_data_state {
    CMA_DATA_ABSENT = 0,      /* 无 CmaTotal 字段 */
    CMA_DATA_ZERO_TOTAL = 1,  /* CmaTotal=0，未预留区域 */
    CMA_DATA_INCONSISTENT = 2,/* CmaFree > CmaTotal，数据自相矛盾 */
    CMA_DATA_PARTIAL = 3,     /* 只有总量，无空闲量 */
    CMA_DATA_USABLE = 4       /* 总量与空闲量均可读且自洽 */
};

enum cma_data_state meminfo_cma_state(const struct meminfo_probe *mi);

int meminfo_probe_read(const char *path, struct meminfo_probe *out);

/* 从 meminfo 文本中提取形如 "<key>:  <number> kB" 的数值（单位 kB） */
int meminfo_lookup_kb(const char *text, const char *key, uint64_t *out_kb);

#endif /* KMSCOPE_PROCFS_H */
