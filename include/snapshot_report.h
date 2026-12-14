/*
 * snapshot_report.h - Buddy 一次性快照的文本/JSON 渲染
 *
 * 设计依据：设计文档 V1.1 §12.2（快照结构）、§12.3（空闲页估算）、
 *           §18.1（kmscope snapshot --once）
 *
 * 为什么与 procfs 分离
 * ====================
 * procfs 负责“读并解析 /proc/buddyinfo”，本模块只负责“把已解析的数据
 * 渲染成人可读/机器可读的形式”。两者分开后，渲染逻辑可以用合成快照
 * 做单元测试，不需要真实 /proc 环境。
 */
#ifndef KMSCOPE_SNAPSHOT_REPORT_H
#define KMSCOPE_SNAPSHOT_REPORT_H

#include <stdint.h>

#include "pagetypeinfo.h"
#include "procfs.h"
#include "strbuf.h"

/*
 * 渲染上下文。
 *
 * 为什么不直接把页大小塞进 buddy_snapshot：
 *   buddy_snapshot 是数据源的原样映射，页大小属于“解释数据”的输入，
 *   放在渲染上下文里能明确区分“采到了什么”和“怎么解读”。
 */
struct snapshot_report {
    const struct buddy_snapshot *snap;
    const char *source;   /* 数据源路径，如 "/proc/buddyinfo" */
    uint64_t page_size;   /* 基础页大小（字节） */

    /*
     * 可选的迁移类型分布（§12.1）。
     *
     * 为 NULL 时完全不输出该段——这样没有 pagetypeinfo 的环境
     * （或旧调用方）行为不变，不需要改任何现有代码路径。
     */
    const struct pagetypeinfo_snapshot *pti;
    /* 读取 pagetypeinfo 失败时的原因；NULL 或空串表示无错误 */
    const char *pti_error;
};

/*
 * 渲染为文本或 JSON。
 *
 * 返回值：
 *   0          成功（out 已重置并写入）
 *   -KM_ERR_*  参数无效或内存不足
 *
 * 注意：out 会被 strbuf_reset()，调用方无需预先清空。
 */
int snapshot_report_render_text(const struct snapshot_report *report,
                                struct strbuf *out);
int snapshot_report_render_json(const struct snapshot_report *report,
                                struct strbuf *out);

#endif /* KMSCOPE_SNAPSHOT_REPORT_H */
