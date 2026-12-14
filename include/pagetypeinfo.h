/*
 * pagetypeinfo.h - /proc/pagetypeinfo 解析（§12.1 可选数据源）
 *
 * 设计依据：设计文档 V1.1 §12.1（数据源）、§12.5（风险解释的限制）
 *
 * 为什么这个数据源是"可选"
 * ======================
 * §12.1 原文：`/proc/pagetypeinfo`（存在且解析实现经过验证时）。
 * 它是条件式的：buddyinfo 已能回答"每个 Order 有多少空闲块"，
 * pagetypeinfo 额外回答"这些空闲块属于哪种迁移类型"。
 *
 * 这个区别在碎片化分析里是关键的：
 *   下游分配的成败不只取决于 Order 大小，还取决于**迁移类型是否匹配**。
 *   Movable 的大块再多，也满足不了 Unmovable 的请求。
 *   没有这一层，§12.4 的 C_m 只能算"理论上限"，无法解释为什么分配仍会失败。
 *
 * 但反过来，仅凭 pagetypeinfo 也不能断言"分配一定失败"——
 * 它还受 Zone、分配标志、运行时约束影响（§12.5）。
 * 因此本模块只提供数据，不做因果结论。
 *
 * 格式（实测，内核 7.0）
 * ====================
 *   Page block order: 9
 *   Pages per block:  512
 *   <空行>
 *   Free pages count per migrate type at order   0  1  2 ... 10
 *   Node    0, zone      DMA, type    Unmovable      0  0  0 ...
 *   Node    0, zone      DMA, type      Movable      0  0  0 ...
 *
 * 两条重要设计决定
 * ==============
 * 1. **Order 列表从表头解析，不假设 0..N 连续**。
 *    "Free pages count ... at order" 那行的数字就是列顺序。
 *    内核若只输出部分 Order，按列映射才不会错位。
 * 2. **迁移类型按名称匹配，不按出现顺序**。
 *    内核版本间可能新增类型（HIGATOMIC 就是后加的），
 *    按顺序取会在旧/新内核上给出错误归属。
 *
 * 上界（§19.1 内存有界）
 * ====================
 * 全定长：zone 数上限 16、order 上限 16、每 zone 迁移类型上限 8。
 *
 * 单个快照结构体约 38 KB（约 39272 字节）：
 *   pti_order_count     16 ×  16 B =   256 B（每类型）
 *   pti_migrate_type    32 + 8 + 256 =  296 B
 *   pti_zone            32 + 32 + 8 + 8×296 + 4 ≈ 2448 B
 *   zones[16]                              ≈ 39168 B
 *   其余（头部与诊断计数）                 ≈  104 B
 * 超出上限计入 dropped，不静默截断。
 */
#ifndef KMSCOPE_PAGETYPEINFO_H
#define KMSCOPE_PAGETYPEINFO_H

#include <stddef.h>
#include <stdint.h>

/* 与 buddy_analyzer 的容量保持一致，避免两处上限漂移 */
#define KM_PTI_MAX_ZONES 16
#define KM_PTI_MAX_ORDERS 16
#define KM_PTI_MAX_TYPES 8
#define KM_PTI_NAME_LEN 32

/* 单一迁移类型在某一 Order 上的空闲块数 */
struct pti_order_count {
    uint32_t order;
    uint64_t free_blocks;
};

/* 某个 Zone 下某一迁移类型的分布 */
struct pti_migrate_type {
    char type_name[KM_PTI_NAME_LEN];
    size_t order_count;
    struct pti_order_count orders[KM_PTI_MAX_ORDERS];
};

/* 单个 Zone 的全部迁移类型分布 */
struct pti_zone {
    char node_name[KM_PTI_NAME_LEN];
    char zone_name[KM_PTI_NAME_LEN];
    size_t type_count;
    struct pti_migrate_type types[KM_PTI_MAX_TYPES];
    /* 该 Zone 的数据行全部为 0（内核可能输出空行，不代表解析失败） */
    int all_zero;
};

/* 一次解析的结果 */
struct pagetypeinfo_snapshot {
    uint32_t page_block_order; /* 表头 "Page block order: N"，0 表示未读到 */
    uint64_t pages_per_block;  /* 表头 "Pages per block: M"，0 表示未读到 */

    size_t zone_count;
    struct pti_zone zones[KM_PTI_MAX_ZONES];

    /* 解析诊断：全部必须向外报告，不得静默丢弃 */
    size_t line_count;
    size_t data_line_count;
    size_t bad_line_count;      /* 无法识别格式的行 */
    size_t order_mismatch_count;/* 数值个数与表头 Order 数不符的行 */
    size_t dropped_zone_count;  /* 因上限未记录的 Zone */
    size_t dropped_type_count;  /* 因上限未记录的迁移类型 */
    size_t dropped_order_count; /* 因上限未记录的 Order */
    /*
     * 第二张表 "Number of blocks type ..." 的情况。
     *
     * 内核在同一文件里除"空闲页分布"外，还输出"已分配块数"统计。
     * 那是合法内容，不是格式错误；本模块不把它作为数据源（§12.1 只要求
     * 空闲页按迁移类型分布），但必须识别它，否则会被计入 bad_line_count，
     * 把第一张表的"完整"误判为"不完整"。
     */
    size_t block_count_line_count; /* 第二张表的数据行数 */
    int have_block_count_section;  /* 是否遇到第二张表 */
    int have_header;            /* 是否成功解析出 Order 表头 */
    /*
     * 无 bad/mismatch/dropped 时为 1。
     * 只反映第一张表（空闲页分布）的完整性——第二张表的存在不影响该值。
     */
    int complete;
};

/*
 * 采集趋势时使用的默认 Order 门槛。
 * 与校验页风险分析（buddy_analyze_high_order_risk 的 target_order）保持一致，
 * 避免两处口径漂移。
 */
#define KM_PTI_TREND_MIN_ORDER 4

/*
 * Order >= min_order 的迁移类型汇总（供 `start` 做首末对比）。
 *
 * 为什么不在每帧保存完整分布：
 *   完整快照约 38 KB，512 帧就是约 19 MB，超出工具自身的内存预算。
 *   趋势只需要"首帧 vs 末帧"，保留两份汇总即可；逐帧细节仍可从
 *   /proc/pagetypeinfo 重新采集，不必常驻内存。
 *
 * 结构体约 7.3 KB（16 Zone × 8 类型 × 48 字节 + 头部），
 * 两份合计约 15 KB，静态有界（§19.1）。
 */
struct pti_ge4_type {
    char type_name[KM_PTI_NAME_LEN];
    uint64_t free_blocks; /* Order >= min_order 的空闲块数之和 */
    uint64_t free_pages;  /* 等效基础页：Σ N_k × 2^k */
};

struct pti_ge4_zone {
    char node_name[KM_PTI_NAME_LEN];
    char zone_name[KM_PTI_NAME_LEN];
    size_t type_count;
    struct pti_ge4_type types[KM_PTI_MAX_TYPES];
};

struct pti_ge4_summary {
    int valid;          /* 是否已成功汇总过至少一次 */
    uint64_t timestamp_ns; /* 由调用方填写（本模块不读时钟） */
    uint32_t min_order; /* 汇总口径 */
    int complete;       /* 源快照第一张表是否完整 */
    size_t zone_count;
    struct pti_ge4_zone zones[KM_PTI_MAX_ZONES];
};

/*
 * 从完整快照生成 Order >= min_order 的迁移类型汇总。
 *
 * 逐 Zone、逐类型调用 blocks_of_type/pages_of_type，与快照渲染使用同一口径。
 * 返回 KM_OK；参数为空返回 -KM_ERR_INVALID_ARG。
 *
 * 说明：时间戳不在这里填写——本模块是纯计算，保持可单测。
 */
int pagetypeinfo_summarize(const struct pagetypeinfo_snapshot *snap,
                           uint32_t min_order, struct pti_ge4_summary *out);

/*
 * 从文本解析（供单元测试直接注入样本，避免依赖真实 /proc）。
 * 返回 KM_OK 表示至少解析出一个可用 Zone；负值表示彻底失败。
 *
 * 彻底失败的情形：没有任何数据行，或表头缺失导致无法定位列。
 * 单行异常不算失败——计入 bad_line_count 并继续。
 */
int pagetypeinfo_parse_text(const char *text, struct pagetypeinfo_snapshot *out,
                            char *errbuf, size_t errlen);

/* 从文件解析（内部读取整个文件后交给 parse_text） */
int pagetypeinfo_parse_file(const char *path,
                            struct pagetypeinfo_snapshot *out,
                            char *errbuf, size_t errlen);

/*
 * 汇总：某 Zone 下某迁移类型在 Order >= min_order 的空闲块数。
 * 找不到该类型时返回 0 并把 *found 置 0（区分"没有"与"是 0"）。
 */
uint64_t pagetypeinfo_blocks_of_type(const struct pti_zone *zone,
                                     const char *type_name,
                                     uint32_t min_order, int *found);

/*
 * 汇总：某 Zone 在 Order >= min_order 上、指定迁移类型的等效页数。
 *
 * 换算口径：
 *   Order k 的每个空闲块含 2^k 个基础页。
 *   表头的 "Pages per block" 是 Order=page_block_order 的块大小，
 *   与 2^k 的关系由内核保证，这里直接用 2^k，不用 Pages per block——
 *   后者只是同一事实的另一种表述，用它会多一次乘法误差。
 */
uint64_t pagetypeinfo_pages_of_type(const struct pti_zone *zone,
                                    const char *type_name,
                                    uint32_t min_order, int *found);

#endif /* KMSCOPE_PAGETYPEINFO_H */
