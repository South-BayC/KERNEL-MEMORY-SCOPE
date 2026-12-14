/*
 * probe_env.c - 目标系统与运行环境探测
 *
 * 采集内容（设计文档 §7.1）：内核 release、架构、权限、页大小、探测时间。
 * 全部为只读读取，不修改任何系统状态。
 */
#include "probe.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

/* 页大小以 sysconf 为准，getpagesize 仅作兜底 */
static uint64_t detect_page_size(char *source, size_t source_len)
{
    long v;

    errno = 0;
    v = sysconf(_SC_PAGESIZE);
    if (v > 0) {
        km_strlcpy(source, "sysconf(_SC_PAGESIZE)", source_len);
        return (uint64_t)v;
    }
    km_strlcpy(source, "fallback 4096（sysconf 失败）", source_len);
    return 4096;
}

int probe_env(struct capability_report *report)
{
    struct target_info *t;
    struct utsname uts;
    long ncpu;

    if (!report)
        return -KM_ERR_INVALID_ARG;

    t = &report->target;
    km_utc_now_iso8601(t->probe_time, sizeof(t->probe_time));

    if (uname(&uts) == 0) {
        km_strlcpy(t->kernel_release, uts.release, sizeof(t->kernel_release));
        km_strlcpy(t->arch, uts.machine, sizeof(t->arch));
        km_strlcpy(t->hostname, uts.nodename, sizeof(t->hostname));
    } else {
        km_strlcpy(t->kernel_release, "unknown", sizeof(t->kernel_release));
        km_strlcpy(t->arch, "unknown", sizeof(t->arch));
        km_strlcpy(t->hostname, "unknown", sizeof(t->hostname));
    }

    t->uid = (int)getuid();
    t->euid = (int)geteuid();
    t->is_root = (t->euid == 0);

    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    t->cpu_count = (ncpu > 0) ? (uint64_t)ncpu : 0;
    t->page_size = detect_page_size(t->page_size_source,
                                    sizeof(t->page_size_source));

    capability_add(report, "Target env", KM_STATUS_AVAILABLE, "uname/sysconf",
                   t->kernel_release, NULL);

    capability_add(report, "Privilege", t->is_root ? KM_STATUS_AVAILABLE
                                                   : KM_STATUS_DEGRADED,
                   "geteuid", t->is_root ? "以 root 运行"
                                         : "非 root，eBPF 加载可能受限",
                   t->is_root ? NULL
                              : "多数 Tracepoint/eBPF 操作需要 CAP_BPF 或 "
                                "CAP_SYS_ADMIN；结论需按实际加载结果判定");

    return KM_OK;
}
