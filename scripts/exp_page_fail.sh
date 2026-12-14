#!/usr/bin/env bash
#
# exp_page_fail.sh - 页面分配失败成因调查（对照实验）
#
# 目的
# ====
# 1) 把 --page-fail 的【失败事件路径】从"仅单元测试覆盖"提升为真机实测覆盖：
#    集成测试的缺页负载只会产生成功分配，total 恒为 0；
# 2) 在同一台机器上采集"基线"与"压力"两份会话，对照失败 Order 分布与
#    Buddy 空闲块形态，为成因调查提供数据。
#
# 两种压力模式（自动选择）
# ======================
# fault：内核故障注入（默认，需 CONFIG_FAIL_PAGE_ALLOC）
#   把 /sys/kernel/debug/fail_page_alloc 限定为 min-order=9、probability=100%，
#   只让大页级分配（Order>=9）失败，4 KiB 分配完全不受影响。
#   这样做是确定性的：同一台空闲机器上也能真实走通"分配器返回 NULL"的路径，
#   而且可以精确恢复原设置，不存在 OOM 风险。
#   注意：这是【仪器验证】——受控地制造失败，用来证明探针、计数、报告正确；
#   它不证明"碎片化导致了失败"，结论里不得混用。
#
# thp：真实碎片化 + 高阶合并请求（无故障注入）
#   在内存里制造 4 KiB 空洞后反复请求 Order 9 大页，观察自然失败。
#   失败是否发生取决于机器当时的空闲内存与碎片状态，可能为 0；
#   为 0 时脚本判定"实验不成立"，不会把 0 当成通过。
#
# synthetic：合成注入（开发机无 CONFIG_FAULT_INJECTION 时的确定性手段）
#   构建时设置 -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9，
#   运行时由 --inject-synthetic 打开；
#   探针把 order>=9 的【成功返回】在观测侧伪装成失败。
#   内核中的分配实际成功，因此请求侧 failures 必然为 0。
#   本模式只验证"记录 -> 聚合 -> JSON -> 报告"链路是否自洽，
#   不能与请求侧交叉验证，也不构成任何因果证据（§12.5）。
#
# 交叉验证
# ========
# 请求进程自己记录 attempts/failures，这是独立于 kmscope 的失败信号：
#   - 两边都有失败 -> 探针与报告链路成立；
#   - 请求失败 >0 而 page_fail.total == 0 -> 该路径未被入口符号覆盖，
#     属于能力边界，必须如实报告，不能当成测试通过。
#   - synthetic 模式不适用：伪造只发生在观测侧，请求侧一定没有失败。
#
# 用法
# ====
#   sudo ./scripts/exp_page_fail.sh [每轮秒数] [输出根目录]
#   默认: 20 秒/轮，输出到 build/exp_page_fail/<UTC 时间戳>/
#
# 可调环境变量
#   KM_EXP_LOAD=auto|fault|thp|synthetic  压力模式（默认 auto）
#     sudo 默认 env_reset，会丢弃前置赋值；必须写在 sudo 之后：
#       sudo KM_EXP_LOAD=synthetic ./scripts/exp_page_fail.sh
#   KM_EXP_HOLD_PCT              thp 模式保留内存百分比（默认 45）
#   KM_EXP_CHUNK_MB              THP 合并请求分块 MiB（默认 64）
#   KM_EXP_STACKS=1              同时采集调用栈（更重，默认关闭）
#
# 退出码
#   0 = 压力轮捕获到失败事件（实验成立）
#   3 = 压力轮未捕获失败（实验不成立；已如实标注）
#   1 = 环境/工具问题
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/build/kmscope"
DUR="${1:-20}"
OUT_ROOT="${2:-${ROOT_DIR}/build/exp_page_fail}"
HOLD_PCT="${KM_EXP_HOLD_PCT:-45}"
CHUNK_MB="${KM_EXP_CHUNK_MB:-64}"
USE_STACKS="${KM_EXP_STACKS:-0}"
LOAD_MODE="${KM_EXP_LOAD:-auto}"

FAULT_DIR="/sys/kernel/debug/fail_page_alloc"
RUN_DIR="${OUT_ROOT}/$(date -u +%Y%m%dT%H%M%SZ)"
BASELINE_DIR="${RUN_DIR}/baseline"
PRESSURE_DIR="${RUN_DIR}/pressure"
FAULT_SAVE="${RUN_DIR}/fault_page_alloc_before.txt"
FAULT_ACTIVE=0

FRAG_PID=""
THP_PID=""

write_fault_attr() {
    [ -f "${FAULT_DIR}/$1" ] || return 0
    printf '%s' "$2" >"${FAULT_DIR}/$1" 2>/dev/null
}

restore_fault() {
    local k v p

    [ "$FAULT_ACTIVE" = "1" ] || return 0
    [ -f "$FAULT_SAVE" ] || return 0

    # 先彻底关闭，再恢复其余参数，最后恢复 probability，
    # 避免恢复过程中出现"参数已改、注入已开"的中间状态。
    write_fault_attr probability 0
    write_fault_attr times 0

    while IFS='=' read -r k v; do
        [ -n "$k" ] || continue
        [ "$k" = "probability" ] && continue
        write_fault_attr "$k" "$v"
    done <"$FAULT_SAVE"

    p="$(sed -n 's/^probability=//p' "$FAULT_SAVE")"
    [ -n "$p" ] && write_fault_attr probability "$p"
    FAULT_ACTIVE=0
    echo "  已恢复 fail_page_alloc 原设置。"
}

enable_fault() {
    local k v

    FAULT_ACTIVE=0
    for k in probability interval times min-order ignore-gfp-wait \
             ignore-gfp-highmem ignore-gfp-direct-reclaim; do
        [ -f "${FAULT_DIR}/${k}" ] || continue
        v="$(cat "${FAULT_DIR}/${k}" 2>/dev/null)" || continue
        printf '%s=%s\n' "$k" "$v" >>"$FAULT_SAVE"
    done

    # 从此刻起进入"已改动"状态：即使后续写入失败，cleanup 也必须恢复原设置
    FAULT_ACTIVE=1

    write_fault_attr probability 0
    write_fault_attr times 0
    write_fault_attr min-order 9
    write_fault_attr interval 1
    write_fault_attr ignore-gfp-wait 0
    write_fault_attr ignore-gfp-highmem 0
    write_fault_attr ignore-gfp-direct-reclaim 0
    write_fault_attr times -1
    write_fault_attr probability 100

    # min-order 是安全边界：写不进去就等于对所有 Order 生效，
    # 绝不能在这种情况下开启注入。因此必须回读确认，而不是假定成功。
    if [ "$(cat "${FAULT_DIR}/min-order" 2>/dev/null)" != "9" ]; then
        restore_fault
        die "min-order 写入未生效，拒绝开启注入（避免影响 Order 0-8 分配）"
    fi
    if [ "$(cat "${FAULT_DIR}/probability" 2>/dev/null)" != "100" ]; then
        restore_fault
        die "故障注入写入后未生效（probability != 100）"
    fi
}

cleanup() {
    if [ -n "$THP_PID" ]; then
        kill "$THP_PID" 2>/dev/null || true
        wait "$THP_PID" 2>/dev/null || true
    fi
    if [ -n "$FRAG_PID" ]; then
        kill "$FRAG_PID" 2>/dev/null || true
        wait "$FRAG_PID" 2>/dev/null || true
    fi
    restore_fault
}
trap cleanup EXIT INT TERM

die() {
    echo "错误: $*" >&2
    exit 1
}

[ -x "$BIN" ] || die "找不到 $BIN，请先构建"
[ "$(id -u)" -eq 0 ] || die "需要 root（eBPF 加载）；请用 sudo 运行"

THP_MODE="$(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || echo unknown)"
case "$THP_MODE" in
*"[never]"*)
    die "THP 已全局禁用（$THP_MODE），无法用 MADV_COLLAPSE 触发高阶请求"
    ;;
esac

if [ "$LOAD_MODE" = "auto" ]; then
    if [ -f "${FAULT_DIR}/probability" ]; then
        LOAD_MODE="fault"
    else
        LOAD_MODE="thp"
        echo "注意: 未检测到 ${FAULT_DIR}，回退到 thp 模式。" >&2
        echo "      该模式依赖机器当时的空闲内存，可能无法制造失败。" >&2
        echo "      若需要确定性验证，请确认内核启用 CONFIG_FAIL_PAGE_ALLOC。" >&2
        echo "      若已按 -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9 构建，" >&2
        echo "      可用 sudo KM_EXP_LOAD=synthetic 做观测链路验证。" >&2
    fi
fi

case "$LOAD_MODE" in
fault)
    [ -f "${FAULT_DIR}/probability" ] || die \
        "内核未启用 CONFIG_FAIL_PAGE_ALLOC（缺少 ${FAULT_DIR}）；请用 sudo KM_EXP_LOAD=thp"
    # 没有 min-order 就无法把注入限制在高阶分配上，不能拿整机稳定性冒险
    [ -f "${FAULT_DIR}/min-order" ] || die \
        "fail_page_alloc 缺少 min-order 属性，拒绝在整机范围注入；请用 sudo KM_EXP_LOAD=thp"
    ;;
thp) ;;
synthetic) ;;
*) die "未知 KM_EXP_LOAD=$LOAD_MODE（可选 auto|fault|thp|synthetic）" ;;
esac

mkdir -p "$RUN_DIR"

MEM_AVAIL_KB="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
MEM_TOTAL_KB="$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
[ -n "$MEM_AVAIL_KB" ] || die "读不到 MemAvailable"
HOLD_MB=$((MEM_AVAIL_KB / 1024 * HOLD_PCT / 100))
[ "$HOLD_MB" -ge 256 ] || HOLD_MB=256
[ "$HOLD_MB" -le 2048 ] || HOLD_MB=2048

echo "=== 页面分配失败成因调查（对照实验） ==="
echo "  每轮时长      : ${DUR}s"
echo "  压力模式      : ${LOAD_MODE}"
echo "  内存          : 总 $((MEM_TOTAL_KB / 1024)) MiB，"\
"可用 $((MEM_AVAIL_KB / 1024)) MiB"
if [ "$LOAD_MODE" = "thp" ]; then
    echo "  碎片化保留    : ${HOLD_MB} MiB（可用内存的 ${HOLD_PCT}%）"
    echo "  THP 合并分块  : ${CHUNK_MB} MiB"
fi
echo "  THP 全局模式  : ${THP_MODE}"
echo "  输出          : ${RUN_DIR}"
echo

start_thp_requester() {
    local stat="$1"

    python3 - "$((CHUNK_MB * 1024 * 1024))" "$((DUR + 5))" "$stat" <<'PY' &
import ctypes
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]

chunk = int(sys.argv[1])
end = time.time() + float(sys.argv[2])
stat_path = sys.argv[3]

MADV_COLLAPSE = 25
EINVAL = 22
tries = 0
fails = 0


def dump(extra=""):
    with open(stat_path, "w", encoding="utf-8") as f:
        f.write("attempts=%d failures=%d%s\n" % (tries, fails, extra))


while time.time() < end:
    addr = libc.mmap(None, chunk, 3, 0x22, -1, 0)
    if addr in (None, ctypes.c_void_p(-1).value):
        time.sleep(0.05)
        continue

    # 先让每一页都有 4 KiB 后备页，合并才有意义
    ctypes.memset(addr, 1, chunk)
    tries += 1
    if libc.madvise(ctypes.c_void_p(addr), chunk, MADV_COLLAPSE) != 0:
        if ctypes.get_errno() == EINVAL:
            dump(" unsupported=1")
            sys.exit(3)
        fails += 1

    libc.munmap(ctypes.c_void_p(addr), chunk)
    if tries % 5 == 0:
        dump()

dump()
PY
    THP_PID=$!
}

start_fragmenter() {
    python3 - "$((HOLD_MB * 1024 * 1024))" "$((DUR + 20))" <<'PY' &
import ctypes
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]

size = int(sys.argv[1])
end = time.time() + float(sys.argv[2])

addr = libc.mmap(None, size, 3, 0x22, -1, 0)
if addr in (None, ctypes.c_void_p(-1).value):
    print("fragmenter: mmap 失败", file=sys.stderr)
    sys.exit(1)

ctypes.memset(addr, 1, size)

# MADV_DONTNEED 释放第 0、2、4... 页，保留奇数页
for off in range(0, size, 8192):
    libc.madvise(ctypes.c_void_p(addr + off), 4096, 4)

while time.time() < end:
    time.sleep(0.2)

libc.munmap(ctypes.c_void_p(addr), size)
PY
    FRAG_PID=$!
}

start_session() {
    local name="$1"
    local dir="$2"
    local inject="${3:-0}"
    local extra=(--page-fail)

    if [ "$USE_STACKS" = "1" ]; then
        extra+=(--stacks)
    fi

    # 只有 pressure 轮才注入；基线轮必须保持纯净，作为反向对照。
    if [ "$inject" = "1" ] && [ "$LOAD_MODE" = "synthetic" ]; then
        extra+=(--inject-synthetic)
    fi

    "$BIN" start --duration "$DUR" "${extra[@]}" \
        --session-dir "$dir" --pid-file "${RUN_DIR}/${name}.pid" \
        >"${RUN_DIR}/${name}.out" 2>"${RUN_DIR}/${name}.err" \
        || die "${name} 采集失败，见 ${RUN_DIR}/${name}.err"
}

# 每轮采集结束后的读数；total 写入 verdict 文件供 shell 判定
summarize() {
    local name="$1"
    local dir="$2"
    local sess
    local verdict_file="${RUN_DIR}/${name}.verdict"

    sess="$(ls -1d "${dir}"/*/ 2>/dev/null | tail -1)"
    [ -n "$sess" ] || die "${name} 找不到会话目录"

    python3 - "$sess" "$name" "$verdict_file" <<'PY'
import json
import os
import sys

sess, name, verdict_file = sys.argv[1:4]
p = json.load(open(os.path.join(sess, "page_fail.json"), encoding="utf-8"))
p = p["page_fail"]
g = p["diagnostics"]

print("[%s]" % name)
print("  探针符号        : %s（attach=%s，measured=%s）"
      % (p.get("symbol"), p.get("attach_ok"), p.get("measured")))
print("  失败次数        : %d（其中参数缺失 %d）"
      % (p.get("total", 0), p.get("unattributed_failures", 0)))
print("  合成注入        : %s（%d 次）"
      % (str(p.get("synthetic", False)).lower(),
         g.get("synthetic_injected", 0)))
print("  观测跨度        : %d 秒" % p.get("covered_seconds", 0))

hist = {k: v for k, v in p.get("order_histogram", {}).items() if k != "empty"}
if hist:
    print("  Order 分布      : %s"
          % ", ".join("order %s=%s" % (k, v) for k, v in sorted(hist.items())))
else:
    print("  Order 分布      : 无（没有带参数的失败事件）")

print("  入口/返回       : %s / %s"
      % (g.get("entry_seen"), g.get("exit_seen")))
print("  入口失配        : %s（溢出 %s，暂存失败 %s）"
      % (g.get("entry_missed"), g.get("stack_overflow"),
         g.get("entry_update_fail")))
print("  提交失败        : %s" % g.get("submit_fail"))

try:
    b = json.load(open(os.path.join(sess, "buddy.json"), encoding="utf-8"))["buddy"]
    r = b.get("risk") or {}
    if r:
        print("  Buddy 风险信号  : level=%s  Zone %s/%s  Order>=%s  %s -> %s（Δ=%s）"
              % (r.get("level"), r.get("node_name"), r.get("zone_name"),
                 r.get("from_order"), r.get("start_blocks"), r.get("end_blocks"),
                 r.get("delta")))
except (OSError, ValueError, KeyError):
    print("  Buddy 风险信号  : 不可用")

with open(verdict_file, "w", encoding="utf-8") as f:
    # 第一列：失败总数；第二列：其中合成注入次数。
    # 两列分开保存，结论才能判断"是否混入真实失败"。
    f.write("%d %d\n" % (p.get("total", 0), g.get("synthetic_injected", 0)))
PY
    echo
}

echo "=== 第 1 轮：基线（同一请求负载，不注入失败） ==="
start_thp_requester "${RUN_DIR}/baseline_requester.txt"
start_session "baseline" "$BASELINE_DIR"
kill "$THP_PID" 2>/dev/null || true
wait "$THP_PID" 2>/dev/null || true
THP_PID=""
summarize "baseline" "$BASELINE_DIR"
echo "  高阶请求        : $(cat "${RUN_DIR}/baseline_requester.txt" 2>/dev/null || echo 未写出)"
echo

echo "=== 第 2 轮：压力（同一请求负载 + 受控失败） ==="
if [ "$LOAD_MODE" = "fault" ]; then
    echo "  故障注入        : min-order=9，probability=100%，times=-1"
    echo "                    （只影响 Order>=9，4 KiB 分配不受影响）"
    enable_fault
elif [ "$LOAD_MODE" = "synthetic" ]; then
    echo "  合成注入        : order>=9 的成功返回在探针内伪装为失败"
    echo "                    请求侧不会出现失败（内核实际分配成功）"
else
    start_fragmenter
fi

start_thp_requester "${RUN_DIR}/pressure_requester.txt"
if [ "$LOAD_MODE" = "thp" ]; then
    # 给碎片化留出落地时间，再开始采集
    sleep 2
fi
start_session "pressure" "$PRESSURE_DIR" 1

kill "$THP_PID" 2>/dev/null || true
wait "$THP_PID" 2>/dev/null || true
THP_PID=""
if [ -n "$FRAG_PID" ]; then
    kill "$FRAG_PID" 2>/dev/null || true
    wait "$FRAG_PID" 2>/dev/null || true
    FRAG_PID=""
fi
restore_fault

summarize "pressure" "$PRESSURE_DIR"
echo "  高阶请求        : $(cat "${RUN_DIR}/pressure_requester.txt" 2>/dev/null || echo 未写出)"
if grep -q "unsupported=1" "${RUN_DIR}/pressure_requester.txt" 2>/dev/null; then
    die "内核不支持 MADV_COLLAPSE（EINVAL），本实验无法进行"
fi
echo

BASE_TOTAL="$(awk '{print $1}' "${RUN_DIR}/baseline.verdict" 2>/dev/null || echo 0)"
BASE_INJ="$(awk '{print $2}' "${RUN_DIR}/baseline.verdict" 2>/dev/null || echo 0)"
PRES_TOTAL="$(awk '{print $1}' "${RUN_DIR}/pressure.verdict" 2>/dev/null || echo 0)"
PRES_INJ="$(awk '{print $2}' "${RUN_DIR}/pressure.verdict" 2>/dev/null || echo 0)"
[ -n "$BASE_TOTAL" ] || BASE_TOTAL=0
[ -n "$BASE_INJ" ] || BASE_INJ=0
[ -n "$PRES_TOTAL" ] || PRES_TOTAL=0
[ -n "$PRES_INJ" ] || PRES_INJ=0
REQ_FAILS="$(sed -n 's/.*failures=\([0-9]*\).*/\1/p' \
    "${RUN_DIR}/pressure_requester.txt" 2>/dev/null || echo 0)"
[ -n "$REQ_FAILS" ] || REQ_FAILS=0

echo "=== 结论 ==="
echo "  基线失败次数: ${BASE_TOTAL}（合成 ${BASE_INJ}）"\
"；压力失败次数: ${PRES_TOTAL}（合成 ${PRES_INJ}）"
echo "  请求侧高阶失败: ${REQ_FAILS} 次（独立于探针）"

# 合成模式必须单独判定：它不是"有没有真实失败"的问题，
# 而是"观测链路是否自洽"的问题，且请求侧一定为 0。
if [ "$LOAD_MODE" = "synthetic" ]; then
    if [ "$BASE_TOTAL" -ne 0 ] || [ "$BASE_INJ" -ne 0 ]; then
        echo "  ! 基线轮出现失败（total=${BASE_TOTAL}，合成=${BASE_INJ}），"
        echo "    注入可能泄漏到基线轮，或同期存在真实失败，结果不可用。"
        exit 3
    fi
    if [ "$PRES_TOTAL" -gt 0 ] && [ "$PRES_INJ" -gt 0 ]; then
        if [ "$PRES_INJ" -gt "$PRES_TOTAL" ]; then
            echo "  ! 账目异常：合成注入 ${PRES_INJ} > 失败总数 ${PRES_TOTAL}，"
            echo "    差额 $((PRES_INJ - PRES_TOTAL)) 条记录已被内核计数但没落盘。"
            echo "    原因可能是停止时 Ring Buffer 尾部未排空，"
            echo "    或缓冲区满导致提交失败（对照 submit_fail）。"
            echo "    这不是「同期真实失败」，本次结果不可用于判定。"
            exit 3
        fi
        if [ "$PRES_TOTAL" -eq "$PRES_INJ" ]; then
            echo "  链路验证成立：total == synthetic_injected = ${PRES_TOTAL}，"
            echo "  观测期内只有合成事件，未混入真实失败。"
        else
            echo "  链路验证部分成立：total=${PRES_TOTAL}，"\
"synthetic=${PRES_INJ}，"
            echo "  差额 $((PRES_TOTAL - PRES_INJ)) 为同期真实失败。"
        fi
        echo "  注意：合成事件由观测侧伪造，内核中的分配实际成功（请求侧"
        echo "  失败=${REQ_FAILS} 是预期结果，不是缺陷）。"
        echo "  本结果只证明记录与上报链路正确，不证明真实失败的覆盖率，"
        echo "  也不构成「碎片化导致失败」的因果证据（§12.5）。"
        exit 0
    fi
    echo "  链路验证不成立：注入已开启但没有产生事件。"
    echo "  请检查压力轮 synthetic_injected 与请求侧 attempts："
    echo "  attempts>0 而 synthetic_injected=0，说明没有 order>=9 的请求，"
    echo "  或 BPF 对象未按 -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9 重新编译。"
    exit 3
fi

if [ "$PRES_TOTAL" -gt 0 ]; then
    if [ "$LOAD_MODE" = "fault" ]; then
        echo "  实验成立：受控注入下，探针与报告链路在真机上捕获到失败事件。"
        echo "  注意：这是仪器验证，不是「碎片化导致失败」的因果证据。"
    else
        echo "  实验成立：真实压力下捕获到失败事件。"
        echo "  下一步：把 pressure 会话的 page_fail 与 buddy 数据并排查看，"
        echo "  只描述共现关系，不做因果归因（§12.5）。"
    fi
    exit 0
fi

echo "  实验不成立：压力轮没有捕获到失败事件。"
if [ "$REQ_FAILS" -gt 0 ]; then
    echo "  注意：请求侧已确认高阶分配失败，但探针没有记录失败请求。"
    echo "  这指向「该高阶分配路径未被当前入口符号覆盖」，属于能力边界，"
    echo "  不是测试通过；需要更换触发路径复核后再下结论。"
else
    echo "  请求侧也没有失败，说明负载未触发高阶分配失败："
    if [ "$LOAD_MODE" = "thp" ]; then
        echo "  可调大 KM_EXP_HOLD_PCT 或 KM_EXP_CHUNK_MB 重试；"
        echo "  或改用 sudo KM_EXP_LOAD=fault（若内核支持 CONFIG_FAIL_PAGE_ALLOC）。"
    else
        echo "  故障注入未生效，请检查 ${FAULT_DIR} 的写入权限与取值。"
    fi
fi
exit 3
