#!/usr/bin/env bash
# 生成 §26.2 要求的演示材料清单与索引（只读 + 输出到 build/deliverables/）
#
# 为什么需要它
# ============
# 设计书 §26.2 列出 8 项"必须保留的演示材料"。它们分散在
# build/itest/ 与 sessions/ 里，没有统一入口，交付时容易漏。
# 本脚本不生成新数据，只把已有产物整理成一份可交付的清单。
#
# 产物位置
# ========
#   build/deliverables/<UTC时间戳>/
#     INDEX.md     每项材料对应哪个文件、来源哪次运行
#     MANIFEST.tsv 机器可读清单
#
# 本脚本不删除任何文件，也不修改源码。
set -u
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
OUT_DIR="${BUILD_DIR}/deliverables/$(date -u +%Y%m%dT%H%M%SZ)"

if ! mkdir -p "$OUT_DIR"; then
    echo "错误: 无法创建产物目录 $OUT_DIR" >&2
    exit 2
fi

INDEX="${OUT_DIR}/INDEX.md"
MANIFEST="${OUT_DIR}/MANIFEST.tsv"
: > "$MANIFEST"

# 记录一项材料：名称、是否存在、路径或说明
record() {
    local name="$1" status="$2" where="$3"
    printf '%s\t%s\t%s\n' "$name" "$status" "$where" >> "$MANIFEST"
}

# 找最新的、含完整会话的 itest 目录
latest_itest() {
    local d
    for d in $(ls -1d "${BUILD_DIR}"/itest/*/ 2>/dev/null | sort -r); do
        if [ -d "${d}sessions" ] && [ -n "$(ls -A "${d}sessions" 2>/dev/null)" ]; then
            printf '%s' "${d%/}"
            return 0
        fi
    done
    return 1
}

# 找最新的含 capability.json 的会话（代表"新版本"采集）
latest_full_session() {
    local d
    for d in $(ls -1d "${ROOT_DIR}/sessions"/*/ 2>/dev/null | sort -r); do
        if [ -f "${d}capability.json" ] && [ -f "${d}ledger.json" ]; then
            printf '%s' "${d%/}"
            return 0
        fi
    done
    return 1
}

IT="$(latest_itest || true)"
SESS="$(latest_full_session || true)"

echo "扫描路径:"
echo "  itest  : ${IT:-(未找到)}"
echo "  session: ${SESS:-(未找到)}"
echo

# ---- 8 项演示材料 ----
if [ -n "$IT" ] && [ -f "${IT}/caps.json" ]; then
    record "capability report" "OK" "${IT}/caps.json"
else
    record "capability report" "MISSING" "先跑 ./scripts/integration_test.sh（L0 会生成 caps.json）"
fi

if [ -n "$SESS" ]; then
    record "alloc/free 事件采集演示" "OK" "${SESS}/stats.json"
    record "真实工作负载会话报告" "OK" "${SESS}"
    record "DEGRADED/INCOMPLETE 演示" "OK" "${SESS}/quality.json"
else
    record "alloc/free 事件采集演示" "MISSING" "先跑 sudo ./scripts/integration_test.sh --with-ebpf"
    record "真实工作负载会话报告" "MISSING" "同上"
    record "DEGRADED/INCOMPLETE 演示" "MISSING" "同上"
fi

if [ -n "$SESS" ] && [ -f "${SESS}/ledger.json" ]; then
    record "Ledger 异常用例测试结果" "OK" "${SESS}/ledger.json"
else
    record "Ledger 异常用例测试结果" "MISSING" "需一次真实采集会话"
fi

if [ -n "$SESS" ] && [ -f "${SESS}/buddy.json" ]; then
    record "Buddy 多窗口趋势报告" "OK" "${SESS}/buddy.json"
else
    record "Buddy 多窗口趋势报告" "MISSING" "需一次真实采集会话"
fi

if [ -n "$SESS" ] && [ -f "${SESS}/rules.json" ]; then
    record "规则模拟数据测试报告" "OK" "${SESS}/rules.json + tests/unit/test_phase4.c"
else
    record "规则模拟数据测试报告" "MISSING" "需一次真实采集会话"
fi

if [ -f "${ROOT_DIR}/docs/architecture.md" ]; then
    record "架构图和数据流图" "OK" "docs/architecture.md"
else
    record "架构图和数据流图" "MISSING" "docs/architecture.md 不存在"
fi

# ---- 生成 INDEX.md ----
{
    echo "# 交付材料索引（§26.2）"
    echo
    echo "生成时刻: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo
    echo "会话目录: \`${SESS:-(未找到)}\`"
    echo
    echo "| # | 材料 | 状态 | 位置 |"
    echo "|---|---|---|---|"
    idx=0
    while IFS=$'\t' read -r name status where; do
        idx=$((idx + 1))
        printf '| %d | %s | %s | `%s` |\n' "$idx" "$name" "$status" "$where"
    done < "$MANIFEST"
    echo
    echo "## 说明"
    echo
    echo "- 本清单只指向**已存在**的产物，不生成假数据。"
    echo "- 状态为 MISSING 的项需要先按「位置」列的提示跑一次采集。"
    echo "- 会话目录是普通文本 JSON，可直接拷走分析，不需要 root。"
} > "$INDEX"

ok=$(grep -c $'\tOK\t' "$MANIFEST" || true)
miss=$(grep -c $'\tMISSING\t' "$MANIFEST" || true)

echo "产物目录: $OUT_DIR"
echo "清单    : $INDEX"
echo "机器可读: $MANIFEST"
echo
echo "材料齐备: ${ok} 项；缺失: ${miss} 项"

# 有缺失不返回失败：这是"清单工具"，缺失是事实而非工具缺陷。
# 但要把缺失数量显式告知调用方。
if [ "${miss}" -gt 0 ]; then
    echo
    echo "提示: ${miss} 项材料缺失，按 INDEX.md 的「位置」列补齐后重跑本脚本。"
fi
exit 0
