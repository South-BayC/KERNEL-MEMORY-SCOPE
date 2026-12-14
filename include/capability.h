/*
 * capability.h - 能力探测结果数据模型
 *
 * 设计依据：设计文档 §7.1（探测内容）、§7.2（能力状态与保存字段）、
 *           §7.5（能力矩阵示例）、§23 阶段 0 验收
 */
#ifndef KMSCOPE_CAPABILITY_H
#define KMSCOPE_CAPABILITY_H

#include <stddef.h>
#include <stdint.h>

#include "common.h"
#include "procfs.h"
#include "strbuf.h"
#include "tracefs.h"

#define KM_CAP_MAX_ITEMS 32
#define KM_CAP_NAME_LEN 64
#define KM_CAP_SOURCE_LEN 128
#define KM_CAP_REASON_LEN 512
#define KM_CAP_LIMIT_LEN 512
#define KM_CAP_CANDIDATES 8

/* 单条能力记录（§7.2 要求保存的字段） */
struct capability_item {
    char name[KM_CAP_NAME_LEN];
    enum km_status status;
    char source[KM_CAP_SOURCE_LEN];
    char reason[KM_CAP_REASON_LEN];
    char limitation[KM_CAP_LIMIT_LEN];
    int failure_errno;   /* 失败时的 errno，0 表示无 */
};

/* 目标系统信息 */
struct target_info {
    char kernel_release[128];
    char arch[64];
    char hostname[128];
    int uid;
    int euid;
    int is_root;
    char probe_time[32];   /* UTC ISO8601 */
    uint64_t cpu_count;
    uint64_t page_size;
    char page_size_source[64];
};

/* 候选 Tracepoint 的事件语义分类（设计文档 §8.4 / §28.3 第 1 条）：
 * Heap 对象事件与页级事件不可混用，页级事件不能作为 Object Ledger 事件源。 */
enum km_event_kind {
    KM_EVENT_KIND_UNKNOWN = 0,
    KM_EVENT_HEAP_ALLOC = 1,
    KM_EVENT_HEAP_FREE = 2,
    KM_EVENT_PAGE_ALLOC = 3,
    KM_EVENT_PAGE_FREE = 4
};

/* 候选 Tracepoint 的逐项验证结果 */
struct tracepoint_candidate {
    char event[128];          /* "kmem/kmalloc" */
    enum km_event_kind kind;
    int exists;
    int format_readable;
    enum km_status status;
    char reason[KM_CAP_REASON_LEN];
    struct tracepoint_format format;
    int has_format;
};

/*
 * 完整能力报告。
 * buddy 快照仅在 buddy 数据源可读时填充，用于向用户展示"确实读到了什么"。
 */
struct capability_report {
    struct target_info target;

    /* tracefs */
    struct tracefs_location tracefs;
    struct tracefs_event_index event_index;
    int event_index_valid;

    /* Tracepoint 候选 */
    size_t candidate_count;
    struct tracepoint_candidate candidates[KM_CAP_CANDIDATES];

    /* 作为 alloc / free 事件源的选定结果（索引，-1 表示未选定） */
    int selected_alloc_index;
    int selected_free_index;

    /* Buddy */
    int buddy_info_readable;
    int buddy_parse_ok;
    char buddy_error[KM_CAP_REASON_LEN];
    struct buddy_snapshot buddy_sample;

    /* CMA */
    struct meminfo_probe meminfo;

    /* 汇总：是否具备进入路线 A（Heap 采集）的前置条件 */
    int route_a_precondition;
    char route_a_reason[KM_CAP_REASON_LEN];

    /* 能力条目 */
    size_t item_count;
    struct capability_item items[KM_CAP_MAX_ITEMS];
};

/* 添加一条能力记录；name 重复时覆盖。返回索引，失败返回 -1 */
int capability_add(struct capability_report *report, const char *name,
                   enum km_status status, const char *source,
                   const char *reason, const char *limitation);

/* 按名称查找能力记录，未找到返回 NULL */
struct capability_item *capability_find(struct capability_report *report,
                                        const char *name);

/* 执行全部探测（阶段 0 主入口） */
int capability_probe_all(struct capability_report *report);

void capability_report_free(struct capability_report *report);

/* 渲染：文本报告与 JSON 报告 */
int capability_report_render_text(const struct capability_report *report,
                                  struct strbuf *out);
int capability_report_render_json(const struct capability_report *report,
                                  struct strbuf *out);

/*
 * 从会话里的 capability.json 文本渲染能力矩阵（供 report 复用）。
 *
 * 为什么从 JSON 再渲染，而不是把结构体带进 report：
 *   report 只读会话文件，不重新探测内核。会话里的 capability.json
 *   就是"当时的能力快照"，从它渲染才能保证报告与采集时刻一致。
 *
 * 返回 KM_OK 成功；KM_ERR_PARSE 表示 JSON 无法解析，
 * KM_ERR_INVALID_ARG 表示参数为空。
 */
int capability_render_matrix_from_json(const char *json, struct strbuf *out);

/* 判断候选 Tracepoint 是否满足给定必需字段集合 */
int tracepoint_check_required_fields(const struct tracepoint_format *fmt,
                                     const char *const *required,
                                     size_t required_count,
                                     char *reason, size_t reason_len);

/* 事件语义分类的文本表示 */
const char *km_event_kind_name(enum km_event_kind kind);

#endif /* KMSCOPE_CAPABILITY_H */
