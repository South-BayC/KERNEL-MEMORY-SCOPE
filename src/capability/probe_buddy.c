/*
 * probe_buddy.c - Buddy 数据源探测
 *
 * 设计依据：设计文档 §12.1、§23 阶段 3 前置。
 * 要求：可读 -> 可解析 -> 至少一个 Zone -> 记录解析诊断。
 * 同时探测 /proc/pagetypeinfo（存在且可解析才标记可用，否则明确不可用）。
 */
#include "probe.h"

#include <stdio.h>
#include <string.h>

#include "fsutil.h"
#include "pagetypeinfo.h"

int probe_buddy(struct capability_report *report)
{
    char errbuf[KM_CAP_REASON_LEN];
    int readable = 0;
    int err = 0;
    int rc;

    if (!report)
        return -KM_ERR_INVALID_ARG;

    if (km_path_exists(KM_BUDDYINFO_PATH) != KM_PATH_EXISTS) {
        capability_add(report, "Buddy snapshot", KM_STATUS_UNAVAILABLE,
                       KM_BUDDYINFO_PATH, "文件不存在",
                       "无法提供 Buddy 快照；Buddy-only 路线同样不成立");
        return KM_OK;
    }

    km_path_readable(KM_BUDDYINFO_PATH, &readable, &err);
    if (!readable) {
        capability_add(report, "Buddy snapshot", KM_STATUS_UNAVAILABLE,
                       KM_BUDDYINFO_PATH,
                       km_is_permission_error(err) ? "无读权限"
                                                   : "无法读取",
                       "需调整权限后重新探测");
        return KM_OK;
    }
    report->buddy_info_readable = 1;

    errbuf[0] = '\0';
    rc = buddy_snapshot_parse_file(KM_BUDDYINFO_PATH, &report->buddy_sample,
                                   errbuf, sizeof(errbuf));

    if (rc != KM_OK) {
        km_strlcpy(report->buddy_error, errbuf, sizeof(report->buddy_error));
        snprintf(errbuf, sizeof(errbuf),
                 "文件可读但解析失败：%.400s", report->buddy_error);
        capability_add(report, "Buddy snapshot", KM_STATUS_FAILED,
                       KM_BUDDYINFO_PATH, errbuf,
                       "解析器需针对目标内核输出格式修正，不能静默跳过");
        return KM_OK;
    }

    report->buddy_parse_ok = 1;

    {
        char reason[KM_CAP_REASON_LEN];
        char limitation[KM_CAP_LIMIT_LEN];
        size_t i;
        size_t total_orders = 0;

        for (i = 0; i < report->buddy_sample.zone_count; i++)
            total_orders += report->buddy_sample.zones[i].order_count;

        snprintf(reason, sizeof(reason),
                 "解析成功：%zu 行，%zu 个 Node/Zone，共 %zu 个 Order 计数%s",
                 report->buddy_sample.line_count,
                 report->buddy_sample.zone_count, total_orders,
                 report->buddy_sample.bad_line_count
                     ? "（存在异常行，见 limitation）"
                     : "");

        if (report->buddy_sample.bad_line_count > 0) {
            snprintf(limitation, sizeof(limitation),
                     "有 %zu 行无法解析（总行数 %zu），该部分 Zone 未纳入统计",
                     report->buddy_sample.bad_line_count,
                     report->buddy_sample.line_count);
            capability_add(report, "Buddy snapshot", KM_STATUS_DEGRADED,
                           KM_BUDDYINFO_PATH, reason, limitation);
        } else {
            capability_add(report, "Buddy snapshot", KM_STATUS_AVAILABLE,
                           KM_BUDDYINFO_PATH, reason,
                           "Buddy 统计为估算口径，不等于 meminfo 的其他内存指标；"
                           "理论可拆分数量不代表分配一定成功");
        }
    }

    /* 可选数据源：pagetypeinfo */
    if (km_path_exists(KM_PAGETYPEINFO_PATH) != KM_PATH_EXISTS) {
        capability_add(report, "Buddy pagetypeinfo", KM_STATUS_UNAVAILABLE,
                       KM_PAGETYPEINFO_PATH, "文件不存在",
                       "不影响 Buddy 基础快照；迁移类型细分不可用");
    } else {
        km_path_readable(KM_PAGETYPEINFO_PATH, &readable, &err);
        if (!readable) {
            int perm = km_is_permission_error(err);

            capability_add(
                report, "Buddy pagetypeinfo", KM_STATUS_UNAVAILABLE,
                KM_PAGETYPEINFO_PATH,
                perm ? "文件存在但当前用户无读权限（需 root）"
                     : "文件存在但不可读",
                perm ? "迁移类型细分需读取 /proc/pagetypeinfo，"
                        "该文件通常仅 root 可读；可用 sudo 重试"
                      : "迁移类型细分不可用，不影响基础快照");
        } else {
            /*
             * 文件可读：实际解析一次再定状态。
             *
             * §12.1 的要求是"存在且解析实现经过验证时"才可作为数据源。
             * 因此不能仅凭"文件可读"就报 AVAILABLE——必须由解析结果决定，
             * 否则能力矩阵会与实际能力不符。
             *
             * 用静态缓冲：该结构体约 38 KB，探测在启动时执行一次，
             * 放静态区避免在大栈/受限栈环境下出问题。
             */
            static struct pagetypeinfo_snapshot pt;
            char pti_err[KM_CAP_REASON_LEN];
            int prc;

            pti_err[0] = '\0';
            prc = pagetypeinfo_parse_file(KM_PAGETYPEINFO_PATH, &pt, pti_err,
                                          sizeof(pti_err));
            if (prc != KM_OK) {
                char reason[KM_CAP_REASON_LEN];

                snprintf(reason, sizeof(reason),
                         "文件可读但解析失败：%.400s",
                         pti_err[0] ? pti_err : "未知原因");
                capability_add(
                    report, "Buddy pagetypeinfo", KM_STATUS_FAILED,
                    KM_PAGETYPEINFO_PATH, reason,
                    "解析器需针对目标内核输出格式修正；"
                    "迁移类型细分暂不可用，不影响基础快照");
            } else {
                char reason[KM_CAP_REASON_LEN];
                size_t types = 0;
                size_t zi;

                for (zi = 0; zi < pt.zone_count; zi++)
                    types += pt.zones[zi].type_count;

                snprintf(reason, sizeof(reason),
                         "解析成功：%zu 行，%zu 个 Zone，共 %zu 个迁移类型计数%s",
                         pt.data_line_count, pt.zone_count, types,
                         pt.complete ? ""
                                     : "（存在丢弃/异常，见 limitation）");

                if (pt.complete) {
                    capability_add(
                        report, "Buddy pagetypeinfo", KM_STATUS_AVAILABLE,
                        KM_PAGETYPEINFO_PATH, reason,
                        "迁移类型是分配策略分类，不是物理属性；"
                        "Movable 的空闲块不能被 Unmovable 请求直接使用（§12.5）");
                } else {
                    capability_add(
                        report, "Buddy pagetypeinfo", KM_STATUS_DEGRADED,
                        KM_PAGETYPEINFO_PATH, reason,
                        "部分行/类型/Order 未能完整解析，"
                        "迁移类型细分可能不完整");
                }
            }
        }
    }

    return KM_OK;
}
