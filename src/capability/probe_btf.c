/*
 * probe_btf.c - BTF 可用性探测
 *
 * 设计依据：设计文档 §7.4。
 * 要求：存在 -> 可读 -> 文件非空且具有 BTF 魔数，逐级判定，
 * 不因为"文件存在"就直接宣称 CO-RE 可用。
 */
#include "probe.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "fsutil.h"

#define KM_BTF_VMLINUX "/sys/kernel/btf/vmlinux"
#define KM_BTF_MAGIC 0xEB9F

int probe_btf(struct capability_report *report)
{
    struct stat st;
    FILE *fp;
    unsigned char magic[2] = {0, 0};
    size_t rd;
    int err = 0;
    int readable = 0;

    if (!report)
        return -KM_ERR_INVALID_ARG;

    if (km_path_exists(KM_BTF_VMLINUX) != KM_PATH_EXISTS) {
        capability_add(report, "BTF", KM_STATUS_UNAVAILABLE, KM_BTF_VMLINUX,
                       "文件不存在，内核未提供 vmlinux BTF",
                       "CO-RE 不可用；若 Heap 采集依赖 BTF，则该路径不可用，"
                       "Buddy-only 不受影响");
        return KM_OK;
    }

    km_path_readable(KM_BTF_VMLINUX, &readable, &err);
    if (!readable) {
        capability_add(report, "BTF", KM_STATUS_UNAVAILABLE, KM_BTF_VMLINUX,
                       km_is_permission_error(err) ? "文件存在但无读权限"
                                                   : "文件存在但无法读取",
                       "CO-RE 不可用；需要 root 或调整权限后重新探测");
        return KM_OK;
    }

    if (stat(KM_BTF_VMLINUX, &st) != 0) {
        capability_add(report, "BTF", KM_STATUS_UNKNOWN, KM_BTF_VMLINUX,
                       "可读但 stat 失败", "需人工复核");
        return KM_OK;
    }

    fp = fopen(KM_BTF_VMLINUX, "rb");
    if (!fp) {
        capability_add(report, "BTF", KM_STATUS_FAILED, KM_BTF_VMLINUX,
                       "打开失败", "需人工复核");
        return KM_OK;
    }

    rd = fread(magic, 1, sizeof(magic), fp);
    fclose(fp);

    if (rd != sizeof(magic)) {
        capability_add(report, "BTF", KM_STATUS_FAILED, KM_BTF_VMLINUX,
                       "文件头部读取不足，BTF 可能为空或不完整",
                       "CO-RE 不可用");
        return KM_OK;
    }

    if (magic[0] != (KM_BTF_MAGIC & 0xff) || magic[1] != (KM_BTF_MAGIC >> 8)) {
        capability_add(report, "BTF", KM_STATUS_FAILED, KM_BTF_VMLINUX,
                       "头部魔数不匹配（0xEB9F），不是有效 BTF",
                       "CO-RE 不可用；需检查内核 BTF 生成配置");
        return KM_OK;
    }

    {
        char reason[256];

        snprintf(reason, sizeof(reason), "vmlinux BTF 可读，魔数校验通过，大小 %lld 字节",
                 (long long)st.st_size);
        capability_add(report, "BTF", KM_STATUS_AVAILABLE, KM_BTF_VMLINUX,
                       reason,
                       "BTF 存在不代表目标类型/字段必然存在，仍需加载时验证");
    }

    return KM_OK;
}
