#!/usr/bin/env bash
#
# check_tracepoints.sh - 候选 Tracepoint 详细核查（只读）
#
# 对应设计文档 V1.1 §7.3：对每个候选事件检查目录、读取 format、
# 验证所需字段、输出实际布局，供人工核对 offset/size/signed。
#
# 用法: ./scripts/check_tracepoints.sh [输出目录]
#
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/build/phase0/tracepoints}"

TRACEFS_ROOT=""
for cand in /sys/kernel/tracing /sys/kernel/debug/tracing /tracing; do
    if [ -d "${cand}/events" ]; then
        TRACEFS_ROOT="$cand"
        break
    fi
done

if [ -z "$TRACEFS_ROOT" ]; then
    echo "错误: 未找到可用的 tracefs events 目录" >&2
    echo "可尝试: sudo mount -t tracefs nodev /sys/kernel/tracing" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

CANDIDATES="kmem/kmalloc kmem/kfree kmem/kmem_cache_alloc kmem/kmem_cache_free kmem/mm_page_alloc kmem/mm_page_free"

echo "tracefs 根目录: $TRACEFS_ROOT"
echo "输出目录      : $OUT_DIR"
echo

# kmalloc 需要 ptr；kfree 需要 ptr
for ev in $CANDIDATES; do
    fmt="${TRACEFS_ROOT}/events/${ev}/format"
    safe_name="$(echo "$ev" | tr '/' '_')"
    out_file="${OUT_DIR}/${safe_name}.txt"

    {
        echo "event: $ev"
        echo "checked_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo
    } > "$out_file"

    echo "---- $ev ----"

    if [ ! -e "${TRACEFS_ROOT}/events/${ev}" ]; then
        echo "  事件不存在"
        echo "  事件不存在" >> "$out_file"
        continue
    fi

    if [ ! -r "$fmt" ]; then
        echo "  事件存在但 format 不可读（权限问题）"
        echo "  事件存在但 format 不可读" >> "$out_file"
        continue
    fi

    cat "$fmt" >> "$out_file"

    field_count=$(grep -c '^field:' "$fmt" 2>/dev/null || echo 0)
    echo "  字段数: $field_count"

    # 必需字段检查
    for required in ptr; do
        if grep -qE "^field:.*[ *]${required};" "$fmt"; then
            echo "  必需字段 '$required': 存在"
        else
            echo "  必需字段 '$required': 缺失 -> 该事件不可作为事件源"
        fi
    done

    # 关键字段布局
    echo "  关键字段布局:"
    grep -E '^field:.*(call_site|ptr|bytes_req|bytes_alloc|gfp_flags|order|page);' "$fmt" \
        | sed 's/^field:/    /' | sed 's/;	/  /g'
    echo
done

echo "详细 format 已保存到: $OUT_DIR"
echo
echo "注意事项（设计文档 §7.3 / §8.2）:"
echo "  - 事件名与字段以目标内核实际输出为准，不能视为跨版本保证"
echo "  - 字段语义必须结合内核源码确认，不能只凭名字推断"
echo "  - 通过本检查只代表字段齐备，不代表事件在负载下按预期触发"
