/*
 * probe_ebpf.c - eBPF 加载权限与 Ring Buffer 支持探测
 *
 * 设计依据：设计文档 §7.1（eBPF 加载权限、Ring Buffer 支持）、
 *           §7.5（"BPF Ring Buffer AVAILABLE: load test passed"）。
 *
 * 探测方式：
 *   1. 读取 capability 位（CAP_BPF / CAP_SYS_ADMIN）；
 *   2. 读取 unprivileged_bpf_disabled 策略；
 *   3. 做一次最小化真实探测：创建 1 个极小的 ARRAY map（不写入数据，
 *      创建后立即关闭），验证 bpf() 系统调用是否被允许；
 *   4. 创建 1 个 RINGBUF map，验证 Ring Buffer 是否受支持。
 * 以上均为瞬时创建并立即释放的内核对象，不修改任何系统内存策略，
 * 不加载任何 BPF 程序，符合 §19.3"默认只读观测"约束。
 */
#include "probe.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "fsutil.h"

#ifdef KMSCOPE_HAVE_LINUX_BPF
#include <linux/bpf.h>
#endif

/*
 * map 类型常量直接取自内核 UAPI 数值，不依赖头文件版本：
 *   BPF_MAP_TYPE_ARRAY   = 2
 *   BPF_MAP_TYPE_RINGBUF = 27
 */
#define KM_BPF_MAP_TYPE_ARRAY 2
#define KM_BPF_MAP_TYPE_RINGBUF 27

#ifndef __NR_bpf
#ifdef SYS_bpf
#define __NR_bpf SYS_bpf
#else
#define __NR_bpf 321 /* 兜底：x86_64 编号，其他架构需显式提供 */
#endif
#endif

/* capability 编号（与 linux/capability.h 保持一致） */
#define KM_CAP_BPF 39
#define KM_CAP_SYS_ADMIN 21

/* 从 /proc/self/status 读取 CapEff 并检查指定位 */
static int has_capability(int cap_id)
{
    FILE *fp;
    char line[256];
    unsigned long long cap_eff = 0;
    int found = 0;

    fp = fopen("/proc/self/status", "r");
    if (!fp)
        return 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "CapEff:", 7) == 0) {
            if (sscanf(line + 7, "%llx", &cap_eff) == 1)
                found = 1;
            break;
        }
    }
    fclose(fp);

    if (!found)
        return 0;

    if (cap_id < 0 || cap_id > 63)
        return 0;
    return (cap_eff >> cap_id) & 0x1ULL ? 1 : 0;
}

/* 返回：1=允许，0=禁止，-1=未知 */
static int read_unprivileged_bpf_policy(void)
{
    char buf[64];
    size_t n = 0;
    int truncated = 0;

    if (km_read_small_file("/proc/sys/kernel/unprivileged_bpf_disabled", buf,
                           sizeof(buf), &n, &truncated) != 0)
        return -1;

    km_trim(buf);
    if (buf[0] == '\0')
        return -1;
    return (buf[0] == '0') ? 1 : 0;
}

/*
 * 尝试创建指定类型的 map，成功返回 0 并写 fd。
 * 失败返回 -errno。
 */
#ifdef KMSCOPE_HAVE_LINUX_BPF
static int try_create_map(uint32_t type, uint32_t key_size, uint32_t value_size,
                          uint32_t max_entries)
{
    union bpf_attr attr;
    int fd;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = max_entries;

    fd = (int)syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (fd < 0)
        return -errno;

    close(fd);
    return 0;
}
#endif

static void probe_loading(struct capability_report *report, int cap_bpf,
                          int cap_sys_admin, int unpriv)
{
#ifdef KMSCOPE_HAVE_LINUX_BPF
    int map_rc;
    char reason[KM_CAP_REASON_LEN];

    /* 真实探测：最小 ARRAY map（创建后立即关闭，不写入任何数据） */
    map_rc = try_create_map(KM_BPF_MAP_TYPE_ARRAY, 4, 8, 1);

    if (map_rc == 0) {
        snprintf(reason, sizeof(reason),
                 "bpf() 系统调用可用；CAP_BPF=%s，CAP_SYS_ADMIN=%s，"
                 "unprivileged_bpf_disabled=%s",
                 cap_bpf ? "有" : "无", cap_sys_admin ? "有" : "无",
                 unpriv == 0 ? "1(仅特权)"
                             : (unpriv == 1 ? "0(允许非特权)" : "未知"));
        capability_add(report, "eBPF loading", KM_STATUS_AVAILABLE,
                       "syscall(__NR_bpf, MAP_CREATE) 实测", reason,
                       "本次仅验证 map 创建；BPF 程序加载还需目标 type 的"
                       "附加权限与内核配置允许");
        return;
    }

    if (map_rc == -EPERM || map_rc == -EACCES) {
        snprintf(reason, sizeof(reason),
                 "bpf() 被拒绝（%s）：需要 CAP_BPF 或 CAP_SYS_ADMIN，"
                 "当前 CAP_BPF=%s，CAP_SYS_ADMIN=%s",
                 km_errno_text(-map_rc), cap_bpf ? "有" : "无",
                 cap_sys_admin ? "有" : "无");
        capability_add(report, "eBPF loading", KM_STATUS_UNAVAILABLE,
                       "syscall(__NR_bpf, MAP_CREATE) 实测", reason,
                       "以 root 运行，或授予 CAP_BPF/CAP_SYS_ADMIN 后重新探测");
        return;
    }

    if (map_rc == -ENOSYS) {
        capability_add(report, "eBPF loading", KM_STATUS_UNAVAILABLE,
                       "syscall(__NR_bpf) 实测",
                       "bpf() 系统调用不可用（内核未启用 CONFIG_BPF_SYSCALL）",
                       "Heap 采集链路不可用；Buddy-only 不受影响");
        return;
    }

    if (map_rc == -EINVAL) {
        capability_add(report, "eBPF loading", KM_STATUS_DEGRADED,
                       "syscall(__NR_bpf, MAP_CREATE) 实测",
                       "bpf() 返回 EINVAL，参数或内核版本能力不匹配",
                       "需在目标内核上进一步用真实 map 类型复测");
        return;
    }

    snprintf(reason, sizeof(reason), "bpf() 探测失败：%s（errno=%d）",
             km_errno_text(-map_rc), -map_rc);
    capability_add(report, "eBPF loading", KM_STATUS_FAILED,
                   "syscall(__NR_bpf, MAP_CREATE) 实测", reason,
                   "需结合完整 libbpf 错误上下文定位");
#else
    /*
     * 编译环境没有 linux/bpf.h：无法实测。此时既不能宣称可用，
     * 也不能断言内核不支持，只能标 UNKNOWN（设计文档 §7.2）。
     */
    (void)cap_bpf;
    (void)cap_sys_admin;
    (void)unpriv;
    capability_add(report, "eBPF loading", KM_STATUS_UNKNOWN,
                   "构建期头文件检查",
                   "编译环境缺少 linux/bpf.h，无法执行 bpf() 实测；"
                   "这不代表目标内核不支持 eBPF",
                   "安装 linux-libc-dev（或对应发行版 UAPI 头）后重新构建以实测");
#endif
}

static void probe_ringbuf(struct capability_report *report)
{
#ifdef KMSCOPE_HAVE_LINUX_BPF
    int ringbuf_rc = try_create_map(KM_BPF_MAP_TYPE_RINGBUF, 0, 0, 4096);
    char reason[KM_CAP_REASON_LEN];

    if (ringbuf_rc == 0) {
        capability_add(report, "BPF Ring Buffer", KM_STATUS_AVAILABLE,
                       "syscall(__NR_bpf, MAP_CREATE, RINGBUF) 实测",
                       "Ring Buffer map 创建成功（4096 字节）",
                       "创建成功不等于消费路径已打通，仍需事件提交/轮询实测");
        return;
    }

    if (ringbuf_rc == -EINVAL || ringbuf_rc == -EOPNOTSUPP) {
        capability_add(report, "BPF Ring Buffer", KM_STATUS_UNAVAILABLE,
                       "syscall(__NR_bpf, MAP_CREATE, RINGBUF) 实测",
                       "内核不支持 BPF Ring Buffer map 类型",
                       "可退化为 perf buffer，但本项目 MVP 设计要求 Ring Buffer；"
                       "需在报告中标注该限制");
        return;
    }

    if (ringbuf_rc == -EPERM || ringbuf_rc == -EACCES) {
        capability_add(report, "BPF Ring Buffer", KM_STATUS_UNAVAILABLE,
                       "syscall(__NR_bpf, MAP_CREATE, RINGBUF) 实测",
                       "权限不足，无法验证 Ring Buffer",
                       "无法与\"内核不支持\"区分；需以特权身份复测");
        return;
    }

    snprintf(reason, sizeof(reason), "Ring Buffer 探测失败：%s（errno=%d）",
             km_errno_text(-ringbuf_rc), -ringbuf_rc);
    capability_add(report, "BPF Ring Buffer", KM_STATUS_FAILED,
                   "syscall(__NR_bpf, MAP_CREATE, RINGBUF) 实测", reason,
                   "需结合完整 libbpf 错误上下文定位");
#else
    capability_add(report, "BPF Ring Buffer", KM_STATUS_UNKNOWN,
                   "构建期头文件检查",
                   "编译环境缺少 linux/bpf.h，无法执行 Ring Buffer 实测",
                   "需在目标内核环境重新构建后实测；不得据内核版本号推断支持情况");
#endif
}

/*
 * 页面分配失败探针的能力条目（§4.3 P2 / §12.5）。
 *
 * 为什么单独探测而不在 probe_ebpf 里顺带做：
 * 它依赖目标内核是否导出分配器符号，与 bpf() 权限是两个维度。
 * 探测方式为只读 /proc/kallsyms，不需要 root 也能给出结论
 * （无权限时 kallsyms 地址为 0，但符号名仍可见）。
 */
static void probe_page_fail(struct capability_report *report)
{
    int frozen = 0;
    int noproft = 0;
    int alloc_pages = 0;
    char reason[KM_CAP_REASON_LEN];
    int rc1;
    int rc2;
    int rc3;

    /*
     * 三项探测分别判断返回码：用 || 串联会让"前两项成功、第三项读取失败"
     * 也走失败分支，从而把一个可用的内核误报成 UNKNOWN。
     *
     * 顺序与采集侧一致：6.16+ 的分配热路径汇入 __alloc_frozen_pages_noprof，
     * __alloc_pages_noprof 退化成只服务少数旧调用方的包装函数，
     * 因此必须先认前者，否则会给出"可用但几乎收不到事件"的错误印象。
     */
    rc1 = km_kallsyms_has_symbol("__alloc_frozen_pages_noprof", &frozen);
    rc2 = km_kallsyms_has_symbol("__alloc_pages_noprof", &noproft);
    rc3 = km_kallsyms_has_symbol("__alloc_pages", &alloc_pages);

    if (rc1 != 0 || rc2 != 0 || rc3 != 0) {
        capability_add(report, "page alloc failure probe", KM_STATUS_UNKNOWN,
                       "/proc/kallsyms",
                       "无法读取 /proc/kallsyms，无法确认分配器入口符号是否导出",
                       "以 root 运行或确认 /proc/kallsyms 可读后重新探测");
        return;
    }

    if (frozen) {
        capability_add(report, "page alloc failure probe", KM_STATUS_AVAILABLE,
                       "/proc/kallsyms: __alloc_frozen_pages_noprof",
                       "分配器核心入口 __alloc_frozen_pages_noprof 存在"
                       "（6.16+ 内核），可挂 kprobe/kretprobe 采集失败事件",
                       "失败时无 page 指针，无法记录最终 Zone/迁移类型；"
                       "kretprobe 开销落在全部分配路径上，默认关闭");
        return;
    }

    if (noproft) {
        capability_add(report, "page alloc failure probe", KM_STATUS_AVAILABLE,
                       "/proc/kallsyms: __alloc_pages_noprof",
                       "分配器入口符号 __alloc_pages_noprof 存在"
                       "（6.11~6.15 内核），可挂 kprobe/kretprobe 采集失败事件",
                       "失败时无 page 指针，无法记录最终 Zone/迁移类型；"
                       "kretprobe 开销落在全部分配路径上，默认关闭");
        return;
    }

    if (alloc_pages) {
        capability_add(report, "page alloc failure probe", KM_STATUS_AVAILABLE,
                       "/proc/kallsyms: __alloc_pages",
                       "未找到带 noprof 的入口，退回旧内核符号 "
                       "__alloc_pages，可采集失败事件",
                       "失败时无 page 指针，无法记录最终 Zone/迁移类型；"
                       "kretprobe 开销落在全部分配路径上，默认关闭");
        return;
    }

    snprintf(reason, sizeof(reason),
             "未找到 __alloc_frozen_pages_noprof / __alloc_pages_noprof / "
             "__alloc_pages 符号");
    capability_add(report, "page alloc failure probe", KM_STATUS_UNAVAILABLE,
                   "/proc/kallsyms", reason,
                   "本次无法采集页面分配失败事件；"
                   "高阶页风险结论只能停留在「风险信号」（§12.5）");
}

int probe_ebpf(struct capability_report *report)
{
    int cap_bpf;
    int cap_sys_admin;
    int unpriv;

    if (!report)
        return -KM_ERR_INVALID_ARG;

    cap_bpf = has_capability(KM_CAP_BPF);
    cap_sys_admin = has_capability(KM_CAP_SYS_ADMIN);
    unpriv = read_unprivileged_bpf_policy();

    probe_loading(report, cap_bpf, cap_sys_admin, unpriv);
    probe_ringbuf(report);
    probe_page_fail(report);

    return KM_OK;
}
