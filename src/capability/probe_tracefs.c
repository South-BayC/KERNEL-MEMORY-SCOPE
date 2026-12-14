/*
 * probe_tracefs.c - tracefs / Tracepoint 探测与字段验证
 *
 * 设计依据：设计文档 §7.3。
 * 对每个候选事件：检查目录 -> 读取 format -> 验证所需字段 ->
 * 核对实际布局 -> 通过才允许后续附加；不匹配时报告原因，不静默加载。
 *
 * 关键语义约束（设计文档 §8.4、§10.1、§28.3 第 1 条）：
 * Heap 对象事件（kmalloc/kfree 等）与页级事件（mm_page_alloc/mm_page_free）
 * 不可混为一谈。页级事件不能作为 Object Ledger 的事件源，
 * 因此只有 HEAP_* 类型的事件才允许被选为 alloc/free 源。
 */
#include "probe.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fsutil.h"

/*
 * 候选事件集合。
 * 注意（设计文档 §8.2 / §7.3）：事件名必须以目标内核实际目录和源码为准，
 * 此处列表仅作为"待验证候选"，验证不通过即标记不可用，不做任何假定。
 * 事件语义分类见 capability.h 的 enum km_event_kind。
 */
struct candidate_spec {
    const char *event;
    enum km_event_kind kind;
    const char *const *required;
    size_t required_count;
    const char *const *recommended;
    size_t recommended_count;
};

/* kmalloc 家族：ptr 是生命周期配对核心；call_site/bytes_* 用于归属与统计 */
static const char *const k_obj_required[] = {"ptr"};
static const char *const k_kmalloc_recommended[] = {"call_site", "bytes_req",
                                                   "bytes_alloc"};
static const char *const k_kfree_recommended[] = {"call_site"};
/* 页级事件：实时内核中字段名为 pfn，而非 ptr */
static const char *const k_page_required[] = {"pfn"};

static const struct candidate_spec k_candidates[] = {
    {"kmem/kmalloc", KM_EVENT_HEAP_ALLOC, k_obj_required, 1,
     k_kmalloc_recommended, 3},
    {"kmem/kfree", KM_EVENT_HEAP_FREE, k_obj_required, 1, k_kfree_recommended, 1},
    {"kmem/kmem_cache_alloc", KM_EVENT_HEAP_ALLOC, k_obj_required, 1, NULL, 0},
    {"kmem/kmem_cache_free", KM_EVENT_HEAP_FREE, k_obj_required, 1, NULL, 0},
    {"kmem/mm_page_alloc", KM_EVENT_PAGE_ALLOC, k_page_required, 1, NULL, 0},
    {"kmem/mm_page_free", KM_EVENT_PAGE_FREE, k_page_required, 1, NULL, 0},
};

#define KM_CANDIDATE_SPEC_COUNT \
    (sizeof(k_candidates) / sizeof(k_candidates[0]))

int tracepoint_check_required_fields(const struct tracepoint_format *fmt,
                                     const char *const *required,
                                     size_t required_count, char *reason,
                                     size_t reason_len)
{
    size_t i;

    if (!fmt || !reason)
        return -1;

    if (reason_len > 0)
        reason[0] = '\0';

    if (required_count > 0 && !required)
        return -1;

    for (i = 0; i < required_count; i++) {
        if (tracepoint_find_field(fmt, required[i]) < 0) {
            snprintf(reason, reason_len, "缺少必需字段 '%s'", required[i]);
            return -1;
        }
    }

    return 0;
}

static int candidate_is_heap(enum km_event_kind kind)
{
    return kind == KM_EVENT_HEAP_ALLOC || kind == KM_EVENT_HEAP_FREE;
}

/* 检查候选事件并填充 result；返回值仅表示探测过程是否正常完成 */
static void verify_candidate(const struct tracefs_location *loc,
                             const struct candidate_spec *spec,
                             struct tracepoint_candidate *result)
{
    char path[512];
    char errbuf[256];
    int i;
    int missing_recommended = 0;
    char missing_names[192] = "";

    memset(result, 0, sizeof(*result));
    result->status = KM_STATUS_UNKNOWN;
    result->kind = spec->kind;
    km_strlcpy(result->event, spec->event, sizeof(result->event));

    if (!loc->found) {
        km_strlcpy(result->reason, "tracefs 不可用，无法验证该事件",
                   sizeof(result->reason));
        result->status = KM_STATUS_UNAVAILABLE;
        return;
    }

    if (!tracefs_event_exists(loc->root, spec->event)) {
        km_strlcpy(result->reason, "事件目录不存在（目标内核未提供该事件）",
                   sizeof(result->reason));
        result->status = KM_STATUS_UNAVAILABLE;
        return;
    }
    result->exists = 1;

    {
        int n = snprintf(path, sizeof(path), "%s/events/%s/format", loc->root,
                         spec->event);

        if (n < 0 || (size_t)n >= sizeof(path)) {
            km_strlcpy(result->reason, "format 路径超长，无法构造",
                       sizeof(result->reason));
            result->status = KM_STATUS_FAILED;
            return;
        }
    }

    if (tracefs_parse_format(path, spec->event, &result->format, errbuf,
                             sizeof(errbuf)) != KM_OK) {
        km_strlcpy(result->reason, errbuf, sizeof(result->reason));
        result->status = KM_STATUS_FAILED;
        return;
    }
    result->format_readable = 1;
    result->has_format = 1;

    if (tracepoint_check_required_fields(&result->format, spec->required,
                                         spec->required_count, errbuf,
                                         sizeof(errbuf)) != 0) {
        km_strlcpy(result->reason, errbuf, sizeof(result->reason));
        result->status = KM_STATUS_UNAVAILABLE;
        return;
    }

    if (result->format.unparsed_field_count > 0) {
        /* 有字段解析失败：字段语义不完整，只能算受限可用 */
        snprintf(result->reason, sizeof(result->reason),
                 "必需字段齐备，但有 %zu 个字段无法解析，布局核对不完整",
                 result->format.unparsed_field_count);
        result->status = KM_STATUS_DEGRADED;
        return;
    }

    if (!candidate_is_heap(spec->kind)) {
        /*
         * 页级事件：字段齐备，但它不是 Heap 对象事件，
         * 必须明确标注边界，绝不能作为 Object Ledger 的事件源。
         */
        snprintf(result->reason, sizeof(result->reason),
                 "format 已验证（%zu 个字段），但这是页级事件，"
                 "不能作为 Heap 对象账本事件源",
                 result->format.field_count);
        result->status = KM_STATUS_AVAILABLE;
        return;
    }

    for (i = 0; i < (int)spec->recommended_count; i++) {
        if (tracepoint_find_field(&result->format, spec->recommended[i]) < 0) {
            missing_recommended++;
            if (strlen(missing_names) + strlen(spec->recommended[i]) + 3 <
                sizeof(missing_names)) {
                if (missing_names[0])
                    strncat(missing_names, ",",
                            sizeof(missing_names) - strlen(missing_names) - 1);
                strncat(missing_names, spec->recommended[i],
                        sizeof(missing_names) - strlen(missing_names) - 1);
            }
        }
    }

    if (missing_recommended > 0) {
        snprintf(result->reason, sizeof(result->reason),
                 "必需字段齐备，建议字段缺失：%s（影响归属/统计完整性）",
                 missing_names);
        result->status = KM_STATUS_DEGRADED;
        return;
    }

    snprintf(result->reason, sizeof(result->reason),
             "format 已验证：%zu 个字段，必需字段与建议字段齐备",
             result->format.field_count);
    result->status = KM_STATUS_AVAILABLE;
}

void probe_select_events(struct capability_report *report)
{
    size_t i;

    if (!report)
        return;

    report->selected_alloc_index = -1;
    report->selected_free_index = -1;

    for (i = 0; i < report->candidate_count; i++) {
        struct tracepoint_candidate *c = &report->candidates[i];

        /*
         * 只接受 HEAP 类型且状态为 AVAILABLE 的事件源。
         * DEGRADED 记录在案但不自动选为默认源；
         * 页级事件（KM_EVENT_PAGE_*）永不参与账本源选择。
         */
        if (c->status != KM_STATUS_AVAILABLE)
            continue;

        if (c->kind == KM_EVENT_HEAP_ALLOC && report->selected_alloc_index < 0)
            report->selected_alloc_index = (int)i;
        else if (c->kind == KM_EVENT_HEAP_FREE &&
                 report->selected_free_index < 0)
            report->selected_free_index = (int)i;
    }
}

int probe_tracefs(struct capability_report *report)
{
    size_t i;
    int rc;
    char reason[256];

    if (!report)
        return -KM_ERR_INVALID_ARG;

    rc = tracefs_locate(&report->tracefs);

    if (rc != KM_OK) {
        /*
         * 区分三种原因，不笼统写"可能未挂载或权限不足"：
         *   1. 目录不存在      -> 内核未启用 tracefs
         *   2. 目录存在但非 root -> 权限不足（绝大多数桌面发行版默认如此）
         *   3. 目录存在且为 root -> 确实未挂载
         */
        int tracing_dir = km_path_is_dir("/sys/kernel/tracing");
        int debug_dir = km_path_is_dir("/sys/kernel/debug/tracing");
        int is_root = (geteuid() == 0);

        if (tracing_dir || debug_dir) {
            const char *dir = tracing_dir ? "/sys/kernel/tracing"
                                          : "/sys/kernel/debug/tracing";

            if (!is_root) {
                snprintf(reason, sizeof(reason),
                         "%s/events 不可读：当前为非 root（euid=%d），"
                         "tracefs 需要特权才能读取",
                         dir, (int)geteuid());
                capability_add(report, "tracefs", KM_STATUS_UNAVAILABLE, dir,
                               reason,
                               "以 root 运行（sudo）后重新探测；"
                               "非 root 下不能据此认为目标内核不支持 tracefs");
            } else {
                snprintf(reason, sizeof(reason),
                         "%s 存在但 events 目录不可读（已为 root），"
                         "tracefs 可能未挂载",
                         dir);
                capability_add(report, "tracefs", KM_STATUS_UNAVAILABLE, dir,
                               reason,
                               "可用 mount -t tracefs nodev /sys/kernel/tracing "
                               "尝试挂载后重新探测");
            }
        } else {
            capability_add(report, "tracefs", KM_STATUS_UNAVAILABLE,
                           "/sys/kernel/tracing,/sys/kernel/debug/tracing",
                           "未找到 tracefs 根目录",
                           "目标内核可能未启用 tracefs/FTRACE 配置");
        }
        report->candidate_count = 0;
        return KM_OK;
    }

    {
        char reason2[256];

        snprintf(reason2, sizeof(reason2),
                 "tracefs 根目录 %s 可用，events 目录可读（mount 表%s）",
                 report->tracefs.root,
                 report->tracefs.mounted ? "中存在 tracefs" : "中未见 tracefs");
        capability_add(report, "tracefs", KM_STATUS_AVAILABLE,
                       report->tracefs.root, reason2,
                       report->tracefs.mounted
                           ? NULL
                           : "mount 表未识别到 tracefs 条目，但 events 可读；"
                             "可能是其他挂载方式");
    }

    if (tracefs_scan_events(report->tracefs.root, &report->event_index) ==
        KM_OK) {
        report->event_index_valid = 1;
        snprintf(reason, sizeof(reason),
                 "共 %zu 个子系统、%zu 个事件%s",
                 report->event_index.subsystem_count,
                 report->event_index.event_count,
                 report->event_index.partial ? "（部分子目录不可读）" : "");
        capability_add(report, "tracefs events",
                       report->event_index.partial ? KM_STATUS_DEGRADED
                                                   : KM_STATUS_AVAILABLE,
                       "events/ 目录遍历", reason,
                       report->event_index.partial
                           ? "存在不可读子目录，事件清单可能不完整"
                           : NULL);
    } else {
        capability_add(report, "tracefs events", KM_STATUS_FAILED, "events/",
                       "events 目录遍历失败", "事件清单不可用");
    }

    report->candidate_count = 0;
    for (i = 0; i < KM_CANDIDATE_SPEC_COUNT &&
                report->candidate_count < KM_CAP_CANDIDATES;
         i++) {
        struct tracepoint_candidate *slot =
            &report->candidates[report->candidate_count];
        char name[KM_CAP_NAME_LEN];

        verify_candidate(&report->tracefs, &k_candidates[i], slot);
        report->candidate_count++;

        /* 事件名最长 127 字节，配合前缀仍在 KM_CAP_NAME_LEN 内，不会截断 */
        snprintf(name, sizeof(name), "Tracepoint: %s", slot->event);
        capability_add(report, name, slot->status,
                       slot->exists ? "events/.../format" : "events/",
                       slot->reason,
                       slot->status == KM_STATUS_AVAILABLE
                           ? (candidate_is_heap(slot->kind)
                                  ? "候选事件仅表示字段齐备，附加与字段语义仍需"
                                    "真实负载验证"
                                  : "页级事件，不可作为 Heap 对象账本事件源")
                           : NULL);
    }

    return KM_OK;
}
