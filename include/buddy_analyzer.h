/*
 * buddy_analyzer.h - Buddy 页面状态趋势与高阶页风险分析
 *
 * 设计依据：设计文档 V1.1 §12（Buddy 页面状态与碎片化分析）、
 *           §23 阶段 3（验收标准）、§19.1（内存有界）
 *
 * 定位
 * ====
 * 本模块只做"已取得的快照序列 → 趋势指标"的纯计算，
 * 不负责读取 /proc/buddyinfo（那由 procfs.c 完成）。
 * 这样趋势算法可以完全离线验证，不依赖任何内核能力。
 *
 * 核心设计约束
 * ============
 * 1. 全静态存储，无 malloc：没有分配就没有泄漏（§19.1）
 * 2. 环形缓冲：长时间运行不会无限增长，旧帧被覆盖
 * 3. 公式严格按文档，不引入未定义的"综合评分"
 * 4. 判定必须能给出反证条件，不能只输出"有风险"
 *
 * 关键公式（§12.3 / §12.4）
 * ========================
 * Order k 的每个空闲块含 2^k 个基础页，页大小 P：
 *   B_k = N_k × 2^k × P                    （该 Order 估算空闲字节）
 *   B_zone = Σ_{k=0}^{K} N_k × 2^k × P     （Zone 估算空闲字节）
 *
 * 目标 Order m 及以上的理论可拆分块数：
 *   C_m = Σ_{k=m}^{K} N_k × 2^(k-m)
 *
 * 相邻快照变化：
 *   ΔR_m = N_m(t2) - N_m(t1)
 *
 * 重要边界（§12.4 / §12.5）：
 *   C_m 只是 Buddy 统计下的【理论】可拆分数量，
 *   不保证实际分配成功——还受 Zone、迁移类型、分配标志、运行时约束影响。
 *   没有分配请求/失败证据时，只能输出"高阶页资源风险信号"，
 *   不能声称"已确认碎片化导致分配失败"。
 */
#ifndef KMSCOPE_BUDDY_ANALYZER_H
#define KMSCOPE_BUDDY_ANALYZER_H

#include <stddef.h>
#include <stdint.h>

/* 容量上限。取值依据见文件头说明，静态分配约 1.4 MB。 */
#define KM_BUDDY_MAX_SNAPSHOTS 512
#define KM_BUDDY_MAX_ZONES 16
#define KM_BUDDY_MAX_ORDERS 16

/* 名称缓冲（与 procfs.h 的 buddy_zone_snapshot 保持一致） */
#define KM_BUDDY_NODE_LEN 32
#define KM_BUDDY_ZONE_LEN 32

/* 单个 Zone 在某一帧的 Order 分布 */
struct buddy_zone_sample {
    char node_name[KM_BUDDY_NODE_LEN];
    char zone_name[KM_BUDDY_ZONE_LEN];
    uint32_t order_count;
    /*
     * 按 Order 索引的空闲块数。blocks[k] = Order k 的块数。
     * 用下标而非连续数组，便于直接取指定 Order 的值，
     * 也避免"Order 数变化"导致的错位（§20.3 要求测试该场景）。
     */
    uint64_t blocks[KM_BUDDY_MAX_ORDERS];
    /* 该帧中确实出现过的最大 Order（用于区分"值为 0"与"不存在"） */
    uint32_t max_order;
    /* 该帧解析是否完整；不完整时本帧不参与趋势判定 */
    int complete;
};

/* 单帧快照 */
struct buddy_frame {
    uint64_t timestamp_ns;
    uint64_t page_size; /* 采集时的基础页大小，用于字节估算 */
    size_t zone_count;
    struct buddy_zone_sample zones[KM_BUDDY_MAX_ZONES];
    /* 该帧有多少个 Zone 因容量不足未记录 */
    size_t zones_dropped;
    /*
     * 该帧解析是否完整。
     *
     * 与 zone->complete 的区别：
     *   frame->complete == 0 : 整帧不可用（如读取失败、行解析异常过多），
     *                          完全不参与趋势判断
     *   zone->complete  == 0 : 仅该 Zone 的数据有问题，
     *                          其他 Zone 仍可参与判断
     * 这个区分很重要：单个 Zone 解析异常不应作废整帧的其他数据。
     */
    int complete;
};

/* 快照序列（环形缓冲） */
struct buddy_series {
    struct buddy_frame frames[KM_BUDDY_MAX_SNAPSHOTS];
    size_t count;  /* 当前有效帧数，最大 KM_BUDDY_MAX_SNAPSHOTS */
    size_t head;   /* 下一次写入位置 */
    /* 因环形覆盖而丢弃的旧帧数（长时间运行的证据） */
    uint64_t overwritten;
};

/* ------------------------------------------------------------------ */
/* 生命周期与采集                                                      */
/* ------------------------------------------------------------------ */

void buddy_series_init(struct buddy_series *s);

/*
 * 追加一帧。
 * 返回 0 成功；负值表示参数错误。
 *
 * 注意：追加永不失败——缓冲区满时覆盖最旧的帧，并递增 overwritten。
 * 这样采集循环不需要处理"存不下"这个分支，避免因存储问题中断采集。
 */
int buddy_series_append(struct buddy_series *s, const struct buddy_frame *f);

/* 获取第 i 帧（0 = 最旧）。越界返回 NULL */
const struct buddy_frame *buddy_series_at(const struct buddy_series *s,
                                          size_t i);

/* 最新一帧，无帧时返回 NULL */
const struct buddy_frame *buddy_series_latest(const struct buddy_series *s);

/* ------------------------------------------------------------------ */
/* 指标计算（纯函数，全部可单测）                                      */
/* ------------------------------------------------------------------ */

/*
 * 估算某个 Order 的空闲字节数（§12.3）：
 *   B_k = N_k × 2^k × P
 *
 * 防御：order >= 63 时移位未定义，直接返回 0。
 */
uint64_t buddy_order_free_bytes(uint64_t blocks, uint32_t order,
                                uint64_t page_size);

/*
 * 估算某个 Zone 的 Buddy 空闲能力（§12.3）：
 *   Σ N_k × 2^k
 *
 * 注意返回值是【等效基础页数】，不是字节数。
 * 需要字节数时乘以 page_size，或直接用 buddy_zone_free_bytes_of()。
 *
 * 之所以拆成两个函数：页数是 Zone 的固有属性，
 * 而 page_size 属于帧层级（不同平台可能不同），
 * 分开后同一份数据可在不同页大小的平台上复用。
 */
uint64_t buddy_zone_free_pages(const struct buddy_zone_sample *z);

/* 带页大小的字节数版本：buddy_zone_free_pages(z) × page_size */
uint64_t buddy_zone_free_bytes_of(const struct buddy_zone_sample *z,
                                  uint64_t page_size);

/*
 * 目标 Order 及以上的理论可拆分块数（§12.4）：
 *   C_m = Σ_{k=m}^{K} N_k × 2^(k-m)
 *
 * 强调：这是"理论可拆分数量"，不保证实际分配成功。
 */
uint64_t buddy_split_capacity(const struct buddy_zone_sample *z,
                              uint32_t target_order);

/* 在帧中查找指定 Node/Zone，返回索引或 -1 */
int buddy_frame_find_zone(const struct buddy_frame *f, const char *node,
                          const char *zone);

/* ------------------------------------------------------------------ */
/* 趋势分析                                                            */
/* ------------------------------------------------------------------ */

/* 单个 Zone 单个 Order 的趋势 */
struct buddy_order_trend {
    char node_name[KM_BUDDY_NODE_LEN];
    char zone_name[KM_BUDDY_ZONE_LEN];
    uint32_t order;

    uint64_t start_blocks; /* 窗口起始的块数 */
    uint64_t end_blocks;   /* 窗口结束的块数 */
    int64_t delta;         /* ΔR = end - start，可为负 */
    /* 变化比例，起始为 0 时无定义，用 has_ratio 标记 */
    int has_ratio;
    double delta_ratio;

    /* 该窗口内出现的峰值与谷值，用于判断是否单调下降 */
    uint64_t min_blocks;
    uint64_t max_blocks;

    /* 连续下降的相邻帧对数；用于"持续下降"判定 */
    uint32_t consecutive_declines;
    /* 参与比较的相邻帧对数（可能因 Zone 缺失而少于帧数-1） */
    uint32_t comparable_steps;
};

/*
 * 计算指定 Zone/Order 在整个序列上的趋势。
 *
 * 返回 0 成功并填充 out；负值失败。
 * 失败情形：
 *   - 序列为空或仅 1 帧（无法比较）
 *   - 该 Zone/Order 在所有帧中都不存在
 * 部分帧缺失该 Zone 时不视为失败，但会减少 comparable_steps。
 */
int buddy_compute_order_trend(const struct buddy_series *s, const char *node,
                              const char *zone, uint32_t order,
                              struct buddy_order_trend *out);

/* ------------------------------------------------------------------ */
/* 高阶页风险判定（§12.5）                                             */
/* ------------------------------------------------------------------ */

/*
 * 风险判定的依据强度。设计文档要求区分"风险信号"与"已确认原因"，
 * 因此必须用枚举显式表达证据强度，不能只给一个布尔值。
 */
enum buddy_risk_level {
    BUDDY_RISK_NONE = 0,      /* 未发现风险 */
    BUDDY_RISK_SIGNAL = 1,    /* 风险信号：仅统计趋势，无分配失败证据 */
    BUDDY_RISK_INSUFFICIENT = 2 /* 数据不足，无法判定 */
};

struct buddy_risk_report {
    enum buddy_risk_level level;

    /* 触发的具体 Zone/Order（level != NONE 时有效） */
    char node_name[KM_BUDDY_NODE_LEN];
    char zone_name[KM_BUDDY_ZONE_LEN];
    uint32_t from_order; /* 判定覆盖的起始 Order */

    uint64_t start_blocks; /* 起始时 Order>=from_order 的块数 */
    uint64_t end_blocks;   /* 结束时同口径块数 */
    int64_t delta;
    int has_ratio;
    double delta_ratio;

    /* 理论可拆分能力的变化（§12.4 的 C_m） */
    uint64_t start_split_capacity;
    uint64_t end_split_capacity;

    /*
     * 总空闲页数的变化（关键区分依据）。
     *
     * 为什么必须有：碎片化的定义特征是"总空闲量不变或增加，
     * 但高阶块持续减少"（大块被拆成小块）。
     * 若总空闲页数明显减少，说明是内存被消耗，不是碎片化。
     * 没有这个数字，使用者无法区分两种完全不同的情形（§12.5）。
     */
    uint64_t start_total_pages;
    uint64_t end_total_pages;
    int64_t total_pages_delta;

    /*
     * 总空闲页的变化趋势分类。
     *
     * 必须按相对变化量判定，不能用 delta 的正负号：
     * 实测 836876 页变化 -1101 页（0.13%）只是采样噪声，
     * 若判为"减少"，会把"总空闲基本不变 + 高阶减少"这一
     * 真正的碎片化特征误判为"内存被消耗"，造成漏报。
     */
    enum buddy_total_trend {
        BUDDY_TOTAL_STABLE = 0,   /* |Δ| 在容差内：基本不变 */
        BUDDY_TOTAL_DECREASING,   /* 明显减少：内存被消耗 */
        BUDDY_TOTAL_INCREASING    /* 明显增加：内存被释放 */
    } total_trend;
    /* 相对变化量（%），用于报告展示 */
    int has_total_ratio;
    double total_ratio_pct;

    /* 参与判定的帧数 */
    size_t frames_compared;
    /* 相邻帧比较次数（= frames_compared - 1，但可能因缺帧而更少） */
    uint32_t steps;
    /* 连续下降的相邻帧对数 */
    uint32_t consecutive_declines;

    /*
     * 下降步数（不要求连续）与总步数。
     *
     * 为什么需要：真实环境中 Buddy 块数抖动很大，
     * 几乎不可能出现连续多帧单调下降。实测数据中 Order>=4 整体下降
     * 10.1%，但连续下降帧数很可能为 0 或 1，导致漏检。
     * 因此需要"多数步下降"这一统计判据。
     */
    uint32_t decline_steps;
    uint32_t total_steps;

    /* 低阶块（Order < from_order）的块数与等效页数，用于判断"低阶是否充裕" */
    uint64_t low_order_blocks;
    uint64_t low_order_pages;

    /*
     * 判读依据。无论哪种 level 都必须输出，
     * 原则：结论必须能被使用者用同一份数据复核。
     */
    char rationale[512];
    char limitation[512]; /* 必须随结论一起输出的限制说明 */
};

/*
 * 分析高阶页风险。
 *
 *   target_order : 关注的起始 Order（如 4 表示 Order>=4）
 *   min_frames   : 至少需要多少帧才能判定（建议 >= 3）
 *   min_declines : 至少连续下降多少步才触发路径 A（建议 >= 2）
 *
 * 该函数不做因果推断，只输出统计趋势 + 明确的限制说明。
 * 即使返回 SIGNAL，也必须让调用方知道"这是风险信号，不是已确认原因"。
 *
 * 双路径触发（为什么需要两条）
 * ==========================
 * 路径 A（连续下降）：declines >= min_declines
 *   适用于平滑单调下降的场景。合成数据显示良好。
 *
 * 路径 B（净下降 + 多数步下降）：
 *   delta_ratio <= -min_net_decline_ratio 且 decline_steps >= total_steps/2
 *   用于真实噪声数据。实测表明 Buddy 块数抖动大，几乎不会出现
 *   连续多帧单调下降：某次 30 秒实测中 Order>=4 整体下降 10.1%
 *   （670→602），但连续下降帧数不足导致漏检。
 *   路径 B 用统计意义上的"多数步下降"替代相邻帧单调性。
 *
 * 两条路径都要求 total_trend != BUDDY_TOTAL_DECREASING，
 * 即总空闲页没有明显减少——否则更可能是内存被消耗而非碎片化。
 * 该约束通过 min_net_decline_ratio 之外的独立检查实现。
 */
int buddy_analyze_high_order_risk(const struct buddy_series *s,
                                  uint32_t target_order, size_t min_frames,
                                  uint32_t min_declines,
                                  struct buddy_risk_report *out);

/*
 * 带完整参数的分析接口。
 *
 *   min_net_decline_ratio : 路径 B 的净下降比例阈值（如 0.10 表示 10%）
 *   require_stable_total  : 非 0 时，若 total_trend == DECREASING 则不触发
 *
 * 提供该接口是为了让阈值可配置（§15.3），
 * 而上面的简化接口使用默认值（10%，要求总空闲稳定）。
 */
int buddy_analyze_high_order_risk_opts(const struct buddy_series *s,
                                       uint32_t target_order,
                                       size_t min_frames,
                                       uint32_t min_declines,
                                       double min_net_decline_ratio,
                                       int require_stable_total,
                                       struct buddy_risk_report *out);

#endif /* KMSCOPE_BUDDY_ANALYZER_H */
