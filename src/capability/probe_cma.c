/*
 * probe_cma.c - CMA 数据源探测（仅探测，不分析）
 *
 * 设计依据：设计文档 §13.2 / §13.3。
 * 关键约束：CMA 不是 DMA 同义词；无可靠数据源时标记 UNAVAILABLE，
 * 不用普通 DMA 指标替代，不阻塞 Heap + Buddy MVP。
 *
 * 探测项：
 *   1. /proc/meminfo 的 CmaTotal / CmaFree（只有内核启用 CMA 才出现）
 *   2. debugfs 下的 CMA 区域信息（cma/ 目录，存在才算线索）
 *   3. 内核配置 CONFIG_CMA（/boot/config-$(uname -r) 或 /proc/config.gz，尽力而为）
 */
#include "probe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

#include "fsutil.h"

static int debugfs_has_cma(void)
{
    static const char *const candidates[] = {
        "/sys/kernel/debug/cma",
        "/sys/kernel/debug/dma_buf",
    };
    size_t i;

    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (km_path_exists(candidates[i]) == KM_PATH_EXISTS)
            return 1;
    }
    return 0;
}

/*
 * 读取内核配置文件中的 CONFIG_CMA；返回 1=开启，0=关闭，-1=未知
 * 仅精确匹配 "CONFIG_CMA=y" / "CONFIG_CMA=m" / "# CONFIG_CMA is not set"，
 * 避免被 CONFIG_CMA_SIZE_MBYTES 等派生项误判。
 */
static int read_config_cma(void)
{
    struct utsname uts;
    char path[256];
    char *buf;
    size_t len = 0;
    int truncated = 0;
    int found = -1;
    int rc;

    if (uname(&uts) != 0)
        return -1;

    buf = malloc(1024 * 1024);
    if (!buf)
        return -1;

    snprintf(path, sizeof(path), "/boot/config-%s", uts.release);
    rc = km_read_small_file(path, buf, 1024 * 1024, &len, &truncated);
    if (rc != 0) {
        free(buf);
        return -1;
    }

    {
        const char *p = buf;
        static const char *const not_set = "# CONFIG_CMA is not set";

        while (*p) {
            const char *eol = strchr(p, '\n');
            size_t linelen = eol ? (size_t)(eol - p) : strlen(p);

            if (strncmp(p, "CONFIG_CMA=", 11) == 0) {
                found = 1;
                break;
            }
            if (linelen == strlen(not_set) &&
                strncmp(p, not_set, linelen) == 0) {
                found = 0;
                break;
            }

            if (!eol)
                break;
            p = eol + 1;
        }
    }

    free(buf);
    return found;
}

int probe_cma(struct capability_report *report)
{
    struct meminfo_probe *mi;

    if (!report)
        return -KM_ERR_INVALID_ARG;

    mi = &report->meminfo;

    if (meminfo_probe_read(KM_MEMINFO_PATH, mi) != KM_OK) {
        capability_add(report, "CMA snapshot", KM_STATUS_UNKNOWN, KM_MEMINFO_PATH,
                       "/proc/meminfo 读取失败，无法判断 CMA 统计是否暴露",
                       "本阶段不阻塞 MVP；需人工确认");
        return KM_OK;
    }

    if (mi->has_cma_total) {
        char reason[KM_CAP_REASON_LEN];
        enum cma_data_state state = meminfo_cma_state(mi);

        /*
         * 只有 CMA_DATA_USABLE / CMA_DATA_PARTIAL 才可能用于分析。
         * CmaTotal=0 表示未预留区域；CmaFree>CmaTotal 表示数据自相矛盾。
         * 两者都不得输出 CMA 结论（设计文档 §13.3、§16.3）。
         */
        if (state == CMA_DATA_ZERO_TOTAL) {
            snprintf(reason, sizeof(reason),
                     "/proc/meminfo 存在 CmaTotal 但值为 0 kB%s，"
                     "说明目标系统未预留 CMA 区域",
                     mi->has_cma_free ? "（CmaFree 字段亦存在）" : "");

            capability_add(report, "CMA snapshot", KM_STATUS_UNAVAILABLE,
                           "/proc/meminfo CmaTotal", reason,
                           "无可用 CMA 区域，不进行 CMA 分析；"
                           "不得以 DMA 指标替代，CMA 专项分析属 P2");
            return KM_OK;
        }

        if (state == CMA_DATA_INCONSISTENT) {
            snprintf(reason, sizeof(reason),
                     "/proc/meminfo 数据自相矛盾：CmaFree=%llu kB "
                     "大于 CmaTotal=%llu kB",
                     (unsigned long long)mi->cma_free_kb,
                     (unsigned long long)mi->cma_total_kb);

            capability_add(report, "CMA snapshot", KM_STATUS_FAILED,
                           "/proc/meminfo CmaTotal+CmaFree", reason,
                           "数据不可信，禁止用于任何 CMA 趋势或结论；"
                           "需在目标内核上复核 meminfo 语义与解析逻辑");
            return KM_OK;
        }

        snprintf(reason, sizeof(reason),
                 "/proc/meminfo 暴露 CmaTotal=%llu kB%s",
                 (unsigned long long)mi->cma_total_kb,
                 mi->has_cma_free ? "，CmaFree 亦可读" : "，但缺少 CmaFree");

        if (state == CMA_DATA_PARTIAL) {
            capability_add(report, "CMA snapshot", KM_STATUS_DEGRADED,
                           "/proc/meminfo CmaTotal", reason,
                           "仅有总量，无法计算使用量趋势");
        } else {
            capability_add(report, "CMA snapshot", KM_STATUS_DEGRADED,
                           "/proc/meminfo CmaTotal+CmaFree", reason,
                           "只有区域总量/空闲量，缺少分配事件与调用方信息；"
                           "CMA 专项分析属 P2，当前不输出 CMA 诊断结论");
        }
        return KM_OK;
    }

    /* meminfo 无 CmaTotal：进一步确认这是"未启用"还是"格式不同" */
    {
        int cfg = read_config_cma();
        int dbg = debugfs_has_cma();
        char reason[KM_CAP_REASON_LEN];

        if (cfg == 0) {
            snprintf(reason, sizeof(reason),
                     "/proc/meminfo 无 CmaTotal，内核配置显示 CONFIG_CMA 未启用%s",
                     dbg ? "；但 debugfs 存在 cma 目录，需人工复核" : "");
        } else if (cfg == 1) {
            snprintf(reason, sizeof(reason),
                     "/proc/meminfo 无 CmaTotal，但内核配置显示 CONFIG_CMA=y"
                     "（可能未预留 CMA 区域，或 meminfo 口径不同）");
        } else {
            snprintf(reason, sizeof(reason),
                     "/proc/meminfo 无 CmaTotal，内核配置不可读，无法确认原因");
        }

        capability_add(report, "CMA snapshot", KM_STATUS_UNAVAILABLE,
                       "/proc/meminfo,/boot/config-*,debugfs", reason,
                       "不得用普通 DMA 指标替代 CMA；不阻塞 Heap + Buddy MVP，"
                       "不输出未经验证的 CMA 结论");
    }

    return KM_OK;
}
