/*
 * capability.c - 能力探测编排与能力条目管理
 *
 * 设计依据：设计文档 §7.2（能力状态）、§23 阶段 0 验收
 */
#include "capability.h"

#include <stdio.h>
#include <string.h>

#include "probe.h"

int capability_add(struct capability_report *report, const char *name,
                   enum km_status status, const char *source,
                   const char *reason, const char *limitation)
{
    size_t i;
    struct capability_item *item = NULL;

    if (!report || !name)
        return -1;

    for (i = 0; i < report->item_count; i++) {
        if (strcmp(report->items[i].name, name) == 0) {
            item = &report->items[i];
            break;
        }
    }

    if (!item) {
        if (report->item_count >= KM_CAP_MAX_ITEMS)
            return -1;
        item = &report->items[report->item_count++];
        memset(item, 0, sizeof(*item));
        km_strlcpy(item->name, name, sizeof(item->name));
    }

    item->status = status;
    km_strlcpy(item->source, source ? source : "-", sizeof(item->source));
    km_strlcpy(item->reason, reason ? reason : "-", sizeof(item->reason));
    km_strlcpy(item->limitation, limitation ? limitation : "",
               sizeof(item->limitation));
    return (int)(item - report->items);
}

struct capability_item *capability_find(struct capability_report *report,
                                        const char *name)
{
    size_t i;

    if (!report || !name)
        return NULL;

    for (i = 0; i < report->item_count; i++) {
        if (strcmp(report->items[i].name, name) == 0)
            return &report->items[i];
    }
    return NULL;
}

const char *km_event_kind_name(enum km_event_kind kind)
{
    switch (kind) {
    case KM_EVENT_HEAP_ALLOC:
        return "heap-alloc";
    case KM_EVENT_HEAP_FREE:
        return "heap-free";
    case KM_EVENT_PAGE_ALLOC:
        return "page-alloc";
    case KM_EVENT_PAGE_FREE:
        return "page-free";
    case KM_EVENT_KIND_UNKNOWN:
    default:
        return "unknown";
    }
}

void capability_report_free(struct capability_report *report)
{
    if (!report)
        return;
    buddy_snapshot_free(&report->buddy_sample);
}

/*
 * 汇总：路线 A 的硬性前置条件。
 * 依据 §23 阶段 0 / §21.2 Gate A 的"进入 Heap 采集实现"最低要求：
 *   1) BTF 可用（CO-RE 路径依赖）
 *   2) tracefs 可用且至少一个 alloc 事件字段验证通过
 *   3) 至少一个 free 事件字段验证通过
 *   4) eBPF 具备加载条件
 * 任一项不满足则不宣称具备路线 A 前置条件，但 Buddy-only 仍可交付。
 *
 * 判定顺序按"阻塞性从强到弱"排列，确保原因指向真正的第一阻塞点，
 * 而不是被下游症状（如"未找到事件源"）掩盖。
 */
static void summarize_route_a(struct capability_report *report)
{
    struct capability_item *btf = capability_find(report, "BTF");
    struct capability_item *ebpf = capability_find(report, "eBPF loading");
    struct capability_item *tracefs = capability_find(report, "tracefs");
    int alloc_ok;
    int free_ok;

    alloc_ok = report->selected_alloc_index >= 0;
    free_ok = report->selected_free_index >= 0;

    report->route_a_precondition = 0;
    report->route_a_reason[0] = '\0';

    if (!btf || btf->status != KM_STATUS_AVAILABLE) {
        snprintf(report->route_a_reason, sizeof(report->route_a_reason),
                 "BTF 不可用，CO-RE Heap 采集路径不具备前置条件");
        return;
    }

    /* tracefs 不可读时，事件源必然找不到；先报这一层，避免误导 */
    if (!tracefs || tracefs->status != KM_STATUS_AVAILABLE) {
        snprintf(report->route_a_reason, sizeof(report->route_a_reason),
                 "tracefs 不可用（%.200s），无法验证任何 Heap 事件源",
                 tracefs ? tracefs->reason : "未探测");
        return;
    }

    if (!ebpf || ebpf->status != KM_STATUS_AVAILABLE) {
        snprintf(report->route_a_reason, sizeof(report->route_a_reason),
                 "eBPF 加载条件不满足（%.300s）",
                 ebpf ? ebpf->reason : "未探测");
        return;
    }

    if (!alloc_ok || !free_ok) {
        snprintf(report->route_a_reason, sizeof(report->route_a_reason),
                 "Tracepoint 事件源不足：alloc=%s，free=%s",
                 alloc_ok ? "已选定" : "未找到可用事件",
                 free_ok ? "已选定" : "未找到可用事件");
        return;
    }

    report->route_a_precondition = 1;
    snprintf(report->route_a_reason, sizeof(report->route_a_reason),
             "alloc=%.60s，free=%.60s，字段验证通过",
             report->candidates[report->selected_alloc_index].event,
             report->candidates[report->selected_free_index].event);
}

int capability_probe_all(struct capability_report *report)
{
    if (!report)
        return -KM_ERR_INVALID_ARG;

    memset(report, 0, sizeof(*report));
    report->selected_alloc_index = -1;
    report->selected_free_index = -1;

    probe_env(report);
    probe_btf(report);
    probe_tracefs(report);
    probe_ebpf(report);
    probe_buddy(report);
    probe_cma(report);

    probe_select_events(report);
    summarize_route_a(report);

    return KM_OK;
}
