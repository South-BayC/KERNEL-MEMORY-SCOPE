#!/usr/bin/env bash
#
# check_env.sh - 阶段 0 环境与能力摸底（只读）
#
# 对应设计文档 V1.1 §23 阶段 0 交付物与 §28.2 开发前检查清单。
# 本脚本不修改任何系统状态：仅读取文件、检查权限、输出结论。
#
# 用法: ./scripts/check_env.sh [--tracefs-mount]
#   --tracefs-mount  当 tracefs 未挂载时尝试挂载（需要 root，会改变系统状态）
#
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/build/phase0"
TRY_MOUNT=0

for arg in "$@"; do
    case "$arg" in
        --tracefs-mount) TRY_MOUNT=1 ;;
        -h|--help)
            sed -n '2,12p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            echo "未知参数: $arg" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${OUT_DIR}"

# ---------------------------------------------------------------------------
# 输出辅助
# ---------------------------------------------------------------------------
section() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }
kv()      { printf '  %-28s %s\n' "$1" "$2"; }
note()    { printf '  %s\n' "$1"; }

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# 1. 目标系统信息
# ---------------------------------------------------------------------------
section "1. 目标系统信息"
kv "hostname"        "$(hostname 2>/dev/null || echo unknown)"
kv "kernel release"  "$(uname -r)"
kv "arch"            "$(uname -m)"
kv "page size"       "$(getconf PAGESIZE 2>/dev/null || echo unknown)"
kv "CPU 数量"        "$(nproc 2>/dev/null || echo unknown)"
kv "uid/euid"        "$(id -ru)/$(id -u)"
kv "当前用户"        "$(id -un 2>/dev/null || echo unknown)"
if [ "$(id -u)" -ne 0 ]; then
    note "注意: 非 root 运行，eBPF 加载与部分 tracefs 操作可能受限"
fi

# ---------------------------------------------------------------------------
# 2. 工具链
# ---------------------------------------------------------------------------
section "2. 工具链"
for tool in gcc clang cmake make pkg-config bpftool; do
    if have "$tool"; then
        kv "$tool" "$(command -v "$tool")"
    else
        kv "$tool" "缺失"
    fi
done

if have gcc;  then kv "gcc 版本"  "$(gcc --version 2>/dev/null | head -1)"; fi
if have clang; then kv "clang 版本" "$(clang --version 2>/dev/null | head -1)"; fi
if have cmake; then kv "cmake 版本" "$(cmake --version 2>/dev/null | head -1)"; fi

if have pkg-config; then
    if pkg-config --exists libbpf; then
        kv "libbpf" "$(pkg-config --modversion libbpf)" 
    else
        kv "libbpf" "pkg-config 未找到（后续采集阶段需要）"
    fi
fi

# ---------------------------------------------------------------------------
# 3. BTF
# ---------------------------------------------------------------------------
section "3. BTF（设计文档 §7.4）"
if [ -e /sys/kernel/btf/vmlinux ]; then
    if [ -r /sys/kernel/btf/vmlinux ]; then
        size=$(stat -c %s /sys/kernel/btf/vmlinux 2>/dev/null || echo '?')
        magic=$(od -An -tx1 -N2 /sys/kernel/btf/vmlinux 2>/dev/null | tr -d ' \n')
        kv "vmlinux BTF" "可读，大小 ${size} 字节，魔数 ${magic}"
        if [ "$magic" != "9feb" ]; then
            note "警告: 魔数不是 9feb（小端 0xEB9F），BTF 可能无效"
        fi
    else
        kv "vmlinux BTF" "存在但不可读（权限问题）"
    fi
else
    kv "vmlinux BTF" "不存在 -> CO-RE 不可用"
fi

# ---------------------------------------------------------------------------
# 4. tracefs 与 Tracepoint
# ---------------------------------------------------------------------------
section "4. tracefs（设计文档 §7.3）"
TRACEFS_ROOT=""
for cand in /sys/kernel/tracing /sys/kernel/debug/tracing /tracing; do
    if [ -d "${cand}/events" ]; then
        TRACEFS_ROOT="$cand"
        break
    fi
done

if [ -z "$TRACEFS_ROOT" ] && [ "$TRY_MOUNT" -eq 1 ]; then
    if [ "$(id -u)" -eq 0 ]; then
        mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
        [ -d /sys/kernel/tracing/events ] && TRACEFS_ROOT=/sys/kernel/tracing
    else
        note "--tracefs-mount 需要 root，已跳过"
    fi
fi

if [ -n "$TRACEFS_ROOT" ]; then
    kv "tracefs 根目录" "$TRACEFS_ROOT"
    mounts=$(grep -c 'tracefs' /proc/mounts 2>/dev/null || true)
    kv "挂载记录" "${mounts:-0} 条"
    subsys=$(find "${TRACEFS_ROOT}/events" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l)
    events=$(find "${TRACEFS_ROOT}/events" -maxdepth 2 -name format 2>/dev/null | wc -l)
    kv "子系统数量" "$subsys"
    kv "事件数量" "$events"
else
    kv "tracefs" "不可用（events 目录不可读）"
    note "可尝试: sudo mount -t tracefs nodev /sys/kernel/tracing"
fi

section "5. 候选 Tracepoint 与字段验证"
CANDIDATES="kmem/kmalloc kmem/kfree kmem/kmem_cache_alloc kmem/kmem_cache_free kmem/mm_page_alloc kmem/mm_page_free"

if [ -n "$TRACEFS_ROOT" ]; then
    for ev in $CANDIDATES; do
        fmt="${TRACEFS_ROOT}/events/${ev}/format"
        if [ -r "$fmt" ]; then
            fields=$(grep -c '^field:' "$fmt" 2>/dev/null || echo 0)
            has_ptr=$(grep -c 'field:.*\bptr;' "$fmt" 2>/dev/null || echo 0)
            kv "$ev" "可用，字段数=${fields}，含 ptr=${has_ptr}"
        elif [ -e "${TRACEFS_ROOT}/events/${ev}" ]; then
            kv "$ev" "事件存在但 format 不可读"
        else
            kv "$ev" "事件不存在"
        fi
    done
else
    note "tracefs 不可用，跳过"
fi

# ---------------------------------------------------------------------------
# 6. eBPF 权限与 Ring Buffer
# ---------------------------------------------------------------------------
section "6. eBPF 权限（设计文档 §7.1）"
if [ -r /proc/sys/kernel/unprivileged_bpf_disabled ]; then
    kv "unprivileged_bpf_disabled" "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)"
fi
if [ -r /proc/sys/kernel/perf_event_paranoid ]; then
    kv "perf_event_paranoid" "$(cat /proc/sys/kernel/perf_event_paranoid)"
fi
if [ -r /proc/self/status ]; then
    capeff=$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null)
    kv "CapEff" "${capeff:-unknown}"
    note "Ring Buffer 与 BPF 程序加载的实际可用性由 kmscope caps 实测判定"
fi

# ---------------------------------------------------------------------------
# 7. Buddy 数据源
# ---------------------------------------------------------------------------
section "7. Buddy 数据源（设计文档 §12.1）"
if [ -r /proc/buddyinfo ]; then
    kv "/proc/buddyinfo" "可读，行数=$(wc -l < /proc/buddyinfo)"
    note "内容预览:"
    sed -n '1,3p' /proc/buddyinfo | sed 's/^/    /'
else
    kv "/proc/buddyinfo" "不可读 -> Buddy 路线不成立"
fi

if [ -r /proc/pagetypeinfo ]; then
    kv "/proc/pagetypeinfo" "可读（解析器尚未验证，暂不作为数据源）"
else
    kv "/proc/pagetypeinfo" "不可读"
fi

# ---------------------------------------------------------------------------
# 8. CMA 数据源
# ---------------------------------------------------------------------------
section "8. CMA 数据源（设计文档 §13.2）"
if [ -r /proc/meminfo ]; then
    cma_total=$(awk '/^CmaTotal:/ {print $2}' /proc/meminfo)
    cma_free=$(awk '/^CmaFree:/ {print $2}' /proc/meminfo)
    kv "CmaTotal" "${cma_total:-未暴露}"
    kv "CmaFree"  "${cma_free:-未暴露}"
else
    kv "/proc/meminfo" "不可读"
fi

cfg="/boot/config-$(uname -r)"
if [ -r "$cfg" ]; then
    kv "CONFIG_CMA" "$(grep -E '^(CONFIG_CMA=|# CONFIG_CMA is not set)' "$cfg" | head -1)"
else
    kv "CONFIG_CMA" "内核配置文件不可读（$cfg）"
fi

for d in /sys/kernel/debug/cma /sys/kernel/debug/dma_buf; do
    if [ -e "$d" ]; then kv "$d" "存在"; else kv "$d" "不存在"; fi
done
note "CMA 不可用不阻塞 MVP；不得用 DMA 指标替代 CMA"

# ---------------------------------------------------------------------------
# 9. 环境摘要
# ---------------------------------------------------------------------------
section "9. 结论摘要"
{
    echo "probe_time_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "kernel=$(uname -r)"
    echo "arch=$(uname -m)"
    echo "btf=$([ -r /sys/kernel/btf/vmlinux ] && echo AVAILABLE || echo UNAVAILABLE)"
    echo "tracefs_root=${TRACEFS_ROOT:-UNAVAILABLE}"
    echo "buddyinfo=$([ -r /proc/buddyinfo ] && echo AVAILABLE || echo UNAVAILABLE)"
    echo "cma=$([ -r /proc/meminfo ] && awk '/^CmaTotal:/ {found=1} END {print (found ? "AVAILABLE" : "UNAVAILABLE")}' /proc/meminfo || echo UNKNOWN)"
} | tee "${OUT_DIR}/env_summary.txt" >/dev/null

note "摘要已写入: ${OUT_DIR}/env_summary.txt"
note "详细能力矩阵请运行: ./build/kmscope caps --format text"
echo
