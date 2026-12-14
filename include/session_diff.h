/*
 * session_diff.h - 两次会话的差异对比
 *
 * 设计依据：设计文档 V1.1 §18.3（会话内容）、§18.4（报告结构）、
 *           §17.1（数据模型原则）
 *
 * 为什么需要对比
 * ============
 * 现场最常做的动作不是"看一次快照"，而是"改动前后各跑一次，看差多少"：
 *   - 换了内核参数 / 业务版本后，活动对象是涨了还是落了
 *   - 加了 --stacks 后，指纹是否还跟账本对得上
 *   - 上次采集有 duplicate_alloc，这次还有没有
 *
 * 没有对比功能时，只能人工打开两个 JSON 逐个字段比，既慢又容易看错行。
 *
 * 设计纪律
 * ========
 * 1. 只做**数值对比**，不做因果判断：增长不等于泄漏，减少也不等于问题解决；
 * 2. 两侧数据质量不同时，必须提示"优先看质量更高的一侧"，而不是简单相减；
 * 3. 缺失与 0 必须可区分：某侧没有该数据时显示"不可用"，不显示 0；
 * 4. 只比较**可比的量**：会话 ID、时间、内核版本等元信息只展示，不参与差值；
 * 5. 指纹只比合计（活动对象/字节/溢出），不比较 stack_id——
 *    跨内核、跨符号环境时 stack_id 不可比（见 docs/phase6-stacks.md）。
 */
#ifndef KMSCOPE_SESSION_DIFF_H
#define KMSCOPE_SESSION_DIFF_H

#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

/* 账本侧指标。available=0 时其余字段无意义 */
struct diff_ledger {
    int available;
    uint64_t alloc_events;
    uint64_t free_events;
    uint64_t active_objects;
    uint64_t active_bytes;
    uint64_t peak_active_objects;
    uint64_t duplicate_alloc;
    uint64_t unmatched_free;
    uint64_t address_reuse;
    uint64_t capacity_exceeded;
    uint64_t actual_bytes;
    uint64_t expected_bytes;
    /* 1 = 不变式成立，0 = 不成立，-1 = 字段缺失无法判断 */
    int invariant_ok;
};

/* 指纹侧指标。available=0 表示该会话未启用栈采集 */
struct diff_stacks {
    int available;
    uint64_t active_objects_total;
    uint64_t active_bytes_total;
    uint64_t overflow_alloc_events;
    uint64_t alloc_with_stack;
    uint64_t alloc_without_stack;
    uint64_t fingerprint_total;
};

/* 单侧会话 */
struct session_diff_side {
    char session_id[64];
    char created_at_utc[32];
    double duration_seconds;
    char quality_state[32]; /* 缺失时为 "UNKNOWN" */

    /*
     * 可比性前提（§11.3）：内核版本与指纹算法。
     *
     * 为什么要带进对比结果：diff 只比合计值，但"合计变了"
     * 可能源于内核版本不同（同类分配的对象数本身不同）
     * 或指纹算法不同（stack_id 含义变了）。
     * 不显示这两项，使用者会把环境差异读成"改动效果"。
     */
    char kernel_release[128];
    char fingerprint_algorithm[64];
    int fingerprint_algorithm_version;

    struct diff_ledger ledger;
    struct diff_stacks stacks;
};

/* 对比结果 */
struct session_diff {
    struct session_diff_side a;
    struct session_diff_side b;
};

/*
 * 从会话目录加载对比所需字段。
 *
 * 只读 meta.json / ledger.json / quality.json / stacks.json；
 * 缺失的段标记为不可用，不算加载失败（报告里会明确说明）。
 *
 * 返回 0 成功；-1 失败并在 errbuf 中说明原因（目录不存在、meta 损坏等）。
 */
int session_diff_load(const char *session_dir, struct session_diff_side *out,
                      char *errbuf, size_t errlen);

/*
 * 渲染为文本对照表或 JSON 差异对象。
 *
 * 返回 0 成功；-KM_ERR_INVALID_ARG 参数无效；-KM_ERR_NOMEM 内存不足。
 * out 会被 strbuf_reset()。
 */
int session_diff_render_text(const struct session_diff *d, struct strbuf *out);
int session_diff_render_json(const struct session_diff *d, struct strbuf *out);

#endif /* KMSCOPE_SESSION_DIFF_H */
