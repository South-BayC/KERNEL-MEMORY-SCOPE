#!/usr/bin/env bash
# =============================================================================
# integration_test.sh - 功能契约集成测试（半自动、可重复、只判硬契约）
#
# 与另外两个脚本的分工
#   check_env.sh         这台机器"能不能"跑（环境探测，只读）
#   stress_test.sh       高负载下"稳不稳"（只测量，不判定）
#   integration_test.sh  命令"行为对不对"（退出码/文件齐全/等式成立/JSON 合法）
#
# 用法
#   bash scripts/integration_test.sh [选项]
#     --with-ebpf        追加 L1：真实 eBPF 采集（需要 root）
#     --duration <秒>    L1 单次采集时长（默认 10）
#     --timeout <秒>     单个命令超时（默认 60）
#     --session <目录>   L0 指定会话（默认自动选 sessions/ 下最新的有效会话）
#     --no-ctest         跳过 ctest
#     -h, --help         显示本帮助
#
# 退出码
#   0 全部通过（允许 SKIP）  1 存在 FAIL  2 用法/环境错误  3 指定 L1 但非 root
#
# 产物（全部保留，不删除）
#   build/itest/<UTC时间戳>-<pid>/{results.tsv, NN-*.out, NN-*.err, python.log}
#
# 判定纪律
#   只断言"必须成立"的关系；不对快慢/多少下判断；缺 python3 记 SKIP 不记 FAIL。
# =============================================================================
set -u

# 固定为字节序比较：避免 tr 的范围在 UTF-8 locale 下产生警告，
# 也让 sort/grep 的结果与 locale 无关。
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KMSCOPE="${ROOT_DIR}/build/kmscope"
BUILD_DIR="${ROOT_DIR}/build"

WITH_EBPF=0
DURATION=10
STEP_TIMEOUT=60
RUN_CTEST=1
SESSION_ARG=""

# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *)           return 0 ;;
    esac
}

usage() {
    sed -n '3,28p' "${BASH_SOURCE[0]}"
}

need_value() {
    # $1=选项名 $2=当前剩余参数个数
    if [ "$2" -lt 2 ]; then
        echo "错误: $1 缺少参数" >&2
        exit 2
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --with-ebpf)
            WITH_EBPF=1
            shift
            ;;
        --duration)
            need_value "$1" $#
            DURATION="$2"
            shift 2
            ;;
        --timeout)
            need_value "$1" $#
            STEP_TIMEOUT="$2"
            shift 2
            ;;
        --session)
            need_value "$1" $#
            SESSION_ARG="$2"
            shift 2
            ;;
        --no-ctest)
            RUN_CTEST=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "错误: 未知参数 $1（用 --help 查看用法）" >&2
            exit 2
            ;;
    esac
done

if ! is_uint "$DURATION" || [ "$DURATION" -le 0 ]; then
    echo "错误: --duration 必须是正整数秒" >&2
    exit 2
fi
if ! is_uint "$STEP_TIMEOUT" || [ "$STEP_TIMEOUT" -le 0 ]; then
    echo "错误: --timeout 必须是正整数秒" >&2
    exit 2
fi

if [ ! -x "$KMSCOPE" ]; then
    echo "错误: 找不到可执行文件 $KMSCOPE" >&2
    echo "      请先构建: cmake -S . -B build && cmake --build build -j" >&2
    exit 2
fi

if [ -n "$SESSION_ARG" ] && [ ! -d "$SESSION_ARG" ]; then
    echo "错误: --session 指定的目录不存在: $SESSION_ARG" >&2
    exit 2
fi

# ---------------------------------------------------------------------------
# 产物目录与计数
# ---------------------------------------------------------------------------

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
IT_DIR="${BUILD_DIR}/itest/${STAMP}-$$"
if ! mkdir -p "$IT_DIR"; then
    echo "错误: 无法创建产物目录 $IT_DIR" >&2
    exit 2
fi

RESULTS="${IT_DIR}/results.tsv"
: > "$RESULTS"

PASS=0
FAIL=0
SKIP=0
STEP=0
LAST_OUT=""
LAST_ERR=""
BG_JOB=""
STAB_JOB=""

section() {
    printf '\n\033[1m== %s ==\033[0m\n' "$1"
}

record() {
    # $1=名称 $2=PASS|FAIL|SKIP $3=说明
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$RESULTS"
    case "$2" in
        PASS) PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1" ;;
        FAIL) FAIL=$((FAIL + 1)); printf '  [FAIL] %s  %s\n' "$1" "$3" >&2 ;;
        SKIP) SKIP=$((SKIP + 1)); printf '  [SKIP] %s  %s\n' "$1" "$3" ;;
    esac
}

# 只向"确实是 kmscope"的子进程发信号。
# 与 kmscope stop 同一条纪律：pid 可能被系统复用，
# 只凭一个数字就 kill 有误杀无关进程的风险。
kill_own_child() {
    local pid="${1:-}"
    local sig="${2:-TERM}"

    [ -n "$pid" ] || return 0
    if [ -r "/proc/${pid}/comm" ] &&
       [ "$(cat "/proc/${pid}/comm" 2>/dev/null)" = "kmscope" ]; then
        kill "-${sig}" "$pid" 2>/dev/null || true
    fi
}

cleanup() {
    # 只清理本脚本自己启动的后台采集进程，绝不触碰其他进程
    if [ -n "$BG_JOB" ] && kill -0 "$BG_JOB" 2>/dev/null; then
        kill_own_child "$BG_JOB" TERM
    fi
    if [ -n "$STAB_JOB" ] && kill -0 "$STAB_JOB" 2>/dev/null; then
        kill_own_child "$STAB_JOB" KILL
    fi
}
trap cleanup EXIT INT TERM

finish() {
    local forced="${1:-}"

    section "汇总"
    printf '  PASS=%d  FAIL=%d  SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
    printf '  产物目录: %s\n' "$IT_DIR"
    printf '  明细    : %s\n' "$RESULTS"

    if [ -n "$forced" ]; then
        exit "$forced"
    fi
    if [ "$FAIL" -gt 0 ]; then
        printf '  结论    : 存在失败项，请查看上述 FAIL 与对应 .err 文件\n'
        exit 1
    fi
    printf '  结论    : 全部通过（SKIP 项表示环境缺依赖，未做该检查）\n'
    exit 0
}

# ---------------------------------------------------------------------------
# 执行与断言辅助
# ---------------------------------------------------------------------------

# 运行命令并保存输出。返回命令自身的退出码。
run_capture() {
    local name="$1"
    shift
    [ "${1:-}" = "--" ] && shift

    STEP=$((STEP + 1))
    local safe
    safe="$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')"
    LAST_OUT="${IT_DIR}/$(printf '%02d' "$STEP")-${safe}.out"
    LAST_ERR="${IT_DIR}/$(printf '%02d' "$STEP")-${safe}.err"

    if command -v timeout >/dev/null 2>&1; then
        timeout "$STEP_TIMEOUT" "$@" >"$LAST_OUT" 2>"$LAST_ERR"
    else
        "$@" >"$LAST_OUT" 2>"$LAST_ERR"
    fi
    return $?
}

# 断言退出码：expect_rc <名称> <期望码> <命令...>
expect_rc() {
    local name="$1"
    local want="$2"
    shift 2

    local rc=0
    run_capture "$name" -- "$@" || rc=$?

    if [ "$rc" -eq "$want" ]; then
        record "$name" PASS "退出码 $rc"
    elif [ "$rc" -eq 124 ]; then
        record "$name" FAIL "超时（>${STEP_TIMEOUT}s）"
    else
        record "$name" FAIL "退出码 $rc（期望 $want），见 $(basename "$LAST_ERR")"
    fi
}

# 断言上一条命令的 stdout 含某段文本（字面匹配，不做正则）
expect_out_contains() {
    local name="$1"
    local pat="$2"

    if grep -qF -- "$pat" "$LAST_OUT" 2>/dev/null; then
        record "$name" PASS ""
    else
        record "$name" FAIL "输出未包含: $pat（见 $(basename "$LAST_OUT")）"
    fi
}

# 用 python3 断言。代码里只用双引号，避免与 bash 单引号冲突。
# 注意：多行代码必须是【真正的换行】，不能写 \n——单引号不会解释转义。
expect_py() {
    local name="$1"
    local code="$2"
    shift 2

    if ! command -v python3 >/dev/null 2>&1; then
        record "$name" SKIP "python3 不可用，跳过 JSON 断言"
        return 0
    fi

    if python3 -c "$code" "$@" >>"${IT_DIR}/python.log" 2>&1; then
        record "$name" PASS ""
    else
        record "$name" FAIL "断言失败，见 python.log"
    fi
}

# 断言文件是合法 JSON（顺带证明"生成侧没有拼错"）
expect_json_ok() {
    local name="$1"
    local file="$2"

    if [ ! -s "$file" ]; then
        record "$name" FAIL "文件不存在或为空: $file"
        return 0
    fi

    expect_py "$name" \
        'import json,sys
json.load(open(sys.argv[1], encoding="utf-8"))' \
        "$file"
}

# 断言文件存在
expect_file() {
    local name="$1"
    local file="$2"

    if [ -f "$file" ]; then
        record "$name" PASS ""
    else
        record "$name" FAIL "缺少文件: $file"
    fi
}

# 列出"看起来完整"的会话：必须同时有 meta.json 与 ledger.json。
# 为什么不直接取最新目录：正在写入或中途失败的目录会让 diff 返回 1，
# 那是数据本身的问题，不该算成工具缺陷。
list_sessions() {
    local d

    for d in "${ROOT_DIR}/sessions"/*/; do
        [ -d "$d" ] || continue
        [ -f "${d}meta.json" ] || continue
        [ -f "${d}ledger.json" ] || continue
        printf '%s\n' "${d%/}"
    done | sort
}

pick_session() {
    if [ -n "$SESSION_ARG" ]; then
        printf '%s' "$SESSION_ARG"
        return 0
    fi
    list_sessions | tail -1
}

# ---------------------------------------------------------------------------
# L0：不需要 root 的契约
# ---------------------------------------------------------------------------

section "L0.1 基础命令与参数校验"

expect_rc "version 退出码" 0 "$KMSCOPE" version
expect_out_contains "version 含 schema" "schema"

expect_rc "help 退出码" 0 "$KMSCOPE" help
expect_rc "未知子命令返回 2" 2 "$KMSCOPE" no_such_subcommand

expect_rc "caps 文本" 0 "$KMSCOPE" caps
expect_out_contains "caps 文本含结论" "结论"

CAPS_JSON="${IT_DIR}/caps.json"
expect_rc "caps JSON 写入" 0 "$KMSCOPE" caps --format json --out "$CAPS_JSON"
expect_json_ok "caps JSON 合法" "$CAPS_JSON"
expect_rc "caps 非法 format 返回 2" 2 "$KMSCOPE" caps --format yaml

section "L0.1.1 源码静态检查（不需要编译产物）"

# 这三项检查挡的是"写完没验证"导致的真实缺陷。
# 每一条都对应过实际发生的错误，不是凭空加的：
#   check_static.py         -> struct run_ctx 重复成员导致编译失败
#   check_session_compat.py -> 旧会话缺字段被渲染成 0（同类错误复发 4 次）
#   check_comment_sync.py   -> 注释引用已改名的常量/函数
for chk in check_static check_session_compat check_comment_sync; do
    if [ ! -f "${ROOT_DIR}/scripts/${chk}.py" ]; then
        record "静态检查 ${chk}" SKIP "脚本不存在"
    elif ! command -v python3 >/dev/null 2>&1; then
        record "静态检查 ${chk}" SKIP "python3 不可用"
    elif (cd "$ROOT_DIR" && python3 "scripts/${chk}.py") \
            >>"${IT_DIR}/static.log" 2>&1; then
        record "静态检查 ${chk}" PASS ""
    else
        record "静态检查 ${chk}" FAIL "见 static.log"
    fi
done

# §27 MVP 完成定义：13 项硬性验收，逐条核对代码证据
if [ ! -f "${ROOT_DIR}/scripts/check_mvp_definition.py" ]; then
    record "§27 MVP 完成定义" SKIP "脚本不存在"
elif ! command -v python3 >/dev/null 2>&1; then
    record "§27 MVP 完成定义" SKIP "python3 不可用"
elif (cd "$ROOT_DIR" && python3 scripts/check_mvp_definition.py) \
        >>"${IT_DIR}/static.log" 2>&1; then
    record "§27 MVP 完成定义" PASS "13/13"
else
    record "§27 MVP 完成定义" FAIL "见 static.log"
fi

section "L0.2 snapshot（不需要 root）"

expect_rc "snapshot 文本" 0 "$KMSCOPE" snapshot --once
expect_out_contains "snapshot 含 Zone 表" "Zone"

SNAP_JSON="${IT_DIR}/buddy.json"
expect_rc "snapshot JSON 写入" 0 \
    "$KMSCOPE" snapshot --once --format json --out "$SNAP_JSON"
expect_json_ok "snapshot JSON 合法" "$SNAP_JSON"
expect_py "snapshot 含 zones 数组" \
    'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(d.get("zones"), list), "zones 不是数组"
assert len(d["zones"]) >= 1, "zones 为空"
for z in d["zones"]:
    assert isinstance(z.get("orders"), list), "orders 不是数组"' \
    "$SNAP_JSON"

expect_rc "snapshot 缺 --once 返回 2" 2 "$KMSCOPE" snapshot
expect_rc "snapshot 非法 format 返回 2" 2 \
    "$KMSCOPE" snapshot --once --format yaml

section "L0.3 status / stop 的未运行语义"

MISSING_PID="${IT_DIR}/no-such.pid"
expect_rc "status 未运行返回 3" 3 "$KMSCOPE" status --pid-file "$MISSING_PID"
expect_rc "stop 未运行返回 3" 3 \
    "$KMSCOPE" stop --pid-file "$MISSING_PID" --timeout 1
expect_rc "stop 非法 timeout 返回 2" 2 \
    "$KMSCOPE" stop --pid-file "$MISSING_PID" --timeout 0

section "L0.4 report / analyze / diff 的错误路径"

expect_rc "report 缺 --session 返回 2" 2 "$KMSCOPE" report
expect_rc "report 非法 format 返回 2" 2 \
    "$KMSCOPE" report --session /tmp --format yaml
expect_rc "report 目录不存在返回 1" 1 \
    "$KMSCOPE" report --session /nonexistent_kmscope_itest
expect_rc "analyze 缺 --session 返回 2" 2 "$KMSCOPE" analyze
expect_rc "diff 缺 --b 返回 2" 2 "$KMSCOPE" diff --a /tmp
expect_rc "diff 非法 format 返回 2" 2 \
    "$KMSCOPE" diff --a /tmp --b /tmp --format yaml
expect_rc "diff 目录不存在返回 1" 1 \
    "$KMSCOPE" diff --a /nonexistent_kmscope_itest \
    --b /nonexistent_kmscope_itest

SESS="$(pick_session)"

if [ -n "$SESS" ] && [ -d "$SESS" ]; then
    section "L0.5 会话报告与自比对（会话: $(basename "$SESS")）"

    expect_rc "report 文本" 0 "$KMSCOPE" report --session "$SESS"
    # 报告概览已改为三段时长；旧的“观测时长”字样不再出现于该行，
    # 断言必须跟着输出走，否则要么误报失败，要么靠规则文本里的
    # “观测时长不足”侥幸通过——那测的就不是会话时长了。
    expect_out_contains "report 含三段时长" "运行时长 / 采集 / 事件跨度"
    expect_out_contains "report 含数据源" "数据源"

    # §18.4 的 12 段：能力矩阵 / 热点 / Buddy 趋势 / CMA 都必须出现在文本报告里。
    # 少一段很难被察觉，所以每段都断言标题存在。
    expect_out_contains "report 含能力矩阵段" "能力矩阵"
    expect_out_contains "report 含分配路径热点段" "分配路径热点"
    expect_out_contains "report 含 Buddy 趋势段" "Buddy 页面趋势"
    expect_out_contains "report 含 CMA 状态段" "CMA 状态"
    expect_out_contains "report 含逐窗口趋势段" "逐窗口趋势"

    # report 的 JSON 走 stdout，直接校验上一步捕获的输出
    expect_rc "report JSON" 0 "$KMSCOPE" report --session "$SESS" --format json
    expect_json_ok "report JSON 合法" "$LAST_OUT"

    # capability 段只在会话确实保存了 capability.json 时出现；
    # 旧会话（本版本之前采集）没有该文件，不能作为缺陷断言。
    if [ -f "${SESS}/capability.json" ]; then
        expect_py "report JSON 含 capability 段" \
            'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert "capability" in d, sorted(d.keys())' \
            "$LAST_OUT"
    else
        record "report JSON 含 capability 段" SKIP \
            "该会话未保存 capability.json（旧版本采集）"
    fi

    expect_rc "analyze" 0 "$KMSCOPE" analyze --session "$SESS"

    # 文本自比对：只检查措辞边界存在，不检查数值（数值在 JSON 里断言）
    expect_rc "diff 自比对（文本）" 0 \
        "$KMSCOPE" diff --a "$SESS" --b "$SESS"
    expect_out_contains "diff 文本含判读边界" "判读边界"
    # diff 必须显式声明可比性（内核版本 / 指纹算法），否则数值差会被误读
    expect_out_contains "diff 含可比性说明" "可比性"

    DIFF_JSON="${IT_DIR}/diff-self.json"
    expect_rc "diff 自比对（--out）" 0 \
        "$KMSCOPE" diff --a "$SESS" --b "$SESS" --format json --out "$DIFF_JSON"
    expect_json_ok "diff 自比对 JSON 合法" "$DIFF_JSON"

    # 同一个会话对自身，任何数值差值都必须是 0。
    # 只检查数值型并跳过 bool；字符串/结构字段不参与。
    expect_py "diff 自比对差值全为 0" \
        'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
bad = []
for g in ("ledger", "stacks"):
    grp = d.get("delta", {}).get(g) or {}
    for k, v in grp.items():
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)) and v != 0:
            bad.append((g, k, v))
assert not bad, bad' \
        "$DIFF_JSON"

    # 若存在第二个有效会话，再做一次跨会话对比（只校验结构，不判定数值）
    mapfile -t SESS_LIST < <(list_sessions)
    if [ "${#SESS_LIST[@]}" -ge 2 ]; then
        IDX_A=$((${#SESS_LIST[@]} - 2))
        IDX_B=$((${#SESS_LIST[@]} - 1))
        SESS_A="${SESS_LIST[$IDX_A]}"
        SESS_B="${SESS_LIST[$IDX_B]}"

        CROSS_JSON="${IT_DIR}/diff-cross.json"
        expect_rc "diff 跨会话对比" 0 \
            "$KMSCOPE" diff --a "$SESS_A" --b "$SESS_B" --format json \
            --out "$CROSS_JSON"
        expect_json_ok "diff 跨会话 JSON 合法" "$CROSS_JSON"
        expect_py "diff 跨会话结构完整" \
            'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(d.get("delta"), dict), "缺少 delta"
assert isinstance(d["delta"].get("ledger"), dict), "缺少 delta.ledger"
assert isinstance(d["delta"].get("stacks"), dict), "缺少 delta.stacks"
for side in ("a", "b"):
    s = d.get(side)
    assert isinstance(s, dict), "缺少侧 %s" % side
    for key in ("session_id", "ledger", "stacks"):
        assert key in s, "侧 %s 缺少 %s" % (side, key)
print("a=%s b=%s" % (d["a"]["session_id"], d["b"]["session_id"]))' \
            "$CROSS_JSON"
    else
        record "diff 跨会话对比" SKIP "sessions/ 下不足两个有效会话"
    fi
else
    record "report/analyze/diff 会话检查" SKIP "sessions/ 下没有有效会话"
fi

# ---------------------------------------------------------------------------
# L0.6 ctest
# ---------------------------------------------------------------------------

section "L0.6 单元测试"

if [ "$RUN_CTEST" -eq 0 ]; then
    record "ctest" SKIP "指定了 --no-ctest"
elif [ ! -f "${BUILD_DIR}/CTestTestfile.cmake" ]; then
    record "ctest" SKIP "build/ 未配置测试（先运行 cmake 配置）"
else
    expect_rc "ctest 全部通过" 0 \
        bash -c "cd \"${BUILD_DIR}\" && ctest --output-on-failure"
    expect_out_contains "ctest 报告 100%" "100% tests passed"
fi

# ---------------------------------------------------------------------------
# L0.7 路线 B：Buddy-only（不加载 eBPF，不需要 root）
# ---------------------------------------------------------------------------

section "L0.7 路线 B：Buddy-only（enable_heap=false）"

BUDDY_CFG="${IT_DIR}/buddy-only.json"
BUDDY_SESS_ROOT="${IT_DIR}/sessions-buddy"
BUDDY_PID="${IT_DIR}/buddy.pid"

cat > "$BUDDY_CFG" <<'JSON'
{
  "collector": {
    "enable_heap": false,
    "enable_buddy": true
  }
}
JSON

expect_rc "Buddy-only start" 0 \
    "$KMSCOPE" start --duration 3 --config "$BUDDY_CFG" \
    --session-dir "$BUDDY_SESS_ROOT" --pid-file "$BUDDY_PID"

if grep -qF "没有任何 tracepoint 被附加" "$LAST_ERR" 2>/dev/null; then
    record "Buddy-only 不加载 eBPF" FAIL "仍出现 attach 失败提示"
else
    record "Buddy-only 不加载 eBPF" PASS ""
fi

# 路线 B 下不得出现与"已关闭 Heap"矛盾的提示：
#   - "未找到可用的 kmem ... Tracepoint，Heap 采集很可能失败"
#   - "账本处理延迟: 无样本"
# 这两句在路线 A 是有效提示，在路线 B 会让使用者以为配置没生效。
BUDDY_CONTRADICT=0
if grep -qF "Heap 采集很可能失败" "$LAST_ERR" 2>/dev/null; then
    BUDDY_CONTRADICT=1
fi
if grep -qF "账本处理延迟        : 无样本" "$LAST_OUT" 2>/dev/null; then
    BUDDY_CONTRADICT=1
fi

if [ "$BUDDY_CONTRADICT" -eq 1 ]; then
    record "Buddy-only 无矛盾警告" FAIL "仍出现与已关闭 Heap 矛盾的输出"
else
    record "Buddy-only 无矛盾警告" PASS ""
fi

BUDDY_SESS="$(ls -1d "${BUDDY_SESS_ROOT}"/*/ 2>/dev/null | sort | tail -1 | sed 's:/*$::')"

if [ -z "$BUDDY_SESS" ] || [ ! -d "$BUDDY_SESS" ]; then
    record "Buddy-only 生成会话目录" FAIL "未找到 ${BUDDY_SESS_ROOT}/*/"
else
    record "Buddy-only 生成会话目录" PASS "$(basename "$BUDDY_SESS")"

    expect_file "Buddy-only 会话 buddy.json" "${BUDDY_SESS}/buddy.json"
    expect_file "Buddy-only 会话 stats.json" "${BUDDY_SESS}/stats.json"
    expect_file "Buddy-only 会话 quality.json" "${BUDDY_SESS}/quality.json"

    expect_py "Buddy-only 数据源仅含 Buddy" \
        'import json,sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert m.get("data_sources") == "buddy", m.get("data_sources")
assert m.get("data_sources_bits") == 2, m.get("data_sources_bits")' \
        "${BUDDY_SESS}/meta.json"

    expect_py "Buddy-only buddy.json 有帧且 enabled" \
        'import json,sys
b = json.load(open(sys.argv[1], encoding="utf-8"))["buddy"]
assert b.get("enabled") is True, b.get("enabled")
f = b.get("frames")
assert isinstance(f, list) and f, "frames 为空"' \
        "${BUDDY_SESS}/buddy.json"

    expect_py "Buddy-only stats.json 无 Heap 事件" \
        'import json,sys
s = json.load(open(sys.argv[1], encoding="utf-8"))["stats"]
assert s["transport"]["ringbuf_consumed"] == 0, s["transport"]
assert s["kernel"]["submit_fail"] == 0, s["kernel"]' \
        "${BUDDY_SESS}/stats.json"

    expect_py "Buddy-only quality 为 DEGRADED" \
        'import json,sys
q = json.load(open(sys.argv[1], encoding="utf-8"))["quality"]
assert q.get("state") == "DEGRADED", q.get("state")' \
        "${BUDDY_SESS}/quality.json"

    # §16.2 的时间对齐/运行连续性必须真的被评估过，而不是只写了字段。
    # 3 秒采集至少 2 帧；漏采应为 0，抖动应为可读数值。
    expect_py "Buddy-only 质量含时间对齐与连续性" \
        'import json,sys
q = json.load(open(sys.argv[1], encoding="utf-8"))["quality"]
assert q.get("alignment_measured") is True, q
assert q.get("continuity_measured") is True, q
assert q.get("continuity_missed_ticks") == 0, q
j = q.get("alignment_max_jitter_ms")
assert isinstance(j, (int, float)), q' \
        "${BUDDY_SESS}/quality.json"

    # 用三段时长里的两项校验“确实观测到了东西”：
    # duration_seconds 是兼容字段（等于 collect_seconds），单看它无法
    # 区分“窗口在跑”和“事件跨度为零”，因此同时断言 event_span。
    expect_py "Buddy-only 观测时长非 0" \
        'import json,sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert m.get("collect_seconds", 0) > 0, m
assert m.get("event_span_seconds", 0) > 0, m' \
        "${BUDDY_SESS}/meta.json"

    # 会话 config.json 的 format 字段是 json（来自配置文件）；这里显式要文本报告，
    # 才能校验“能力边界”这段人读声明。
    expect_rc "Buddy-only report 文本" 0 \
        "$KMSCOPE" report --session "$BUDDY_SESS" --format text
    expect_out_contains "Buddy-only report 声明 Heap 不可用" "未启用 Heap"
fi

# 两个数据源都关闭：必须在创建任何目录之前拒绝
BOTH_OFF_CFG="${IT_DIR}/both-off.json"
BOTH_OFF_SESS="${IT_DIR}/sessions-none"

cat > "$BOTH_OFF_CFG" <<'JSON'
{
  "collector": {
    "enable_heap": false,
    "enable_buddy": false
  }
}
JSON

expect_rc "Heap+Buddy 均禁用返回 2" 2 \
    "$KMSCOPE" start --duration 1 --config "$BOTH_OFF_CFG" \
    --session-dir "$BOTH_OFF_SESS" --pid-file "${IT_DIR}/none.pid"

if [ -d "$BOTH_OFF_SESS" ]; then
    record "双源皆关不创建会话目录" FAIL "残留: $BOTH_OFF_SESS"
else
    record "双源皆关不创建会话目录" PASS ""
fi

# ---------------------------------------------------------------------------
# L0.8 稳定性：重复启停与异常退出接管（§20.1）
#
# 用路线 B 跑：不加载 eBPF，非 root 也能执行，同时顺带验证 pid 文件
# 的默认路径回退在普通用户下可用（显式传 --pid-file 只用于隔离产物）。
# ---------------------------------------------------------------------------

section "L0.8 稳定性：重复启停与异常退出接管"

STAB_CFG="${IT_DIR}/buddy-only.json"   # 复用 L0.7 生成的路线 B 配置
STAB_DIR="${IT_DIR}/sessions-stab"
STAB_PID="${IT_DIR}/kmscope-stab.pid"

# ① 连续 3 次 start/stop：pid 文件必须每次都被清理，
#    否则第 2 次启动会被自己的残留登记挡成 BUSY。
REUSE_OK=1
REUSE_DETAIL=""
STAB_I=1
while [ "$STAB_I" -le 3 ]; do
    "$KMSCOPE" start --duration 1 --config "$STAB_CFG" \
        --session-dir "$STAB_DIR" --pid-file "$STAB_PID" \
        >"${IT_DIR}/stab-${STAB_I}.out" 2>"${IT_DIR}/stab-${STAB_I}.err"
    RC=$?
    if [ "$RC" -ne 0 ]; then
        REUSE_OK=0
        REUSE_DETAIL="第 ${STAB_I} 次 start 返回 ${RC}"
        break
    fi
    if [ -e "$STAB_PID" ]; then
        REUSE_OK=0
        REUSE_DETAIL="第 ${STAB_I} 次结束后 pid 文件残留"
        break
    fi
    STAB_I=$((STAB_I + 1))
done

if [ "$REUSE_OK" -eq 1 ]; then
    record "重复 start/stop 不残留 pid 文件" PASS "连续 3 次"
else
    record "重复 start/stop 不残留 pid 文件" FAIL "$REUSE_DETAIL"
fi

# ② 被 SIGKILL 后残留 pid 文件，下一次 start 必须接管而不是拒绝。
#    §17.3 / §20.1：异常退出不得永久拒绝启动。
"$KMSCOPE" start --duration 60 --config "$STAB_CFG" \
    --session-dir "$STAB_DIR" --pid-file "$STAB_PID" \
    >"${IT_DIR}/stab-kill.out" 2>"${IT_DIR}/stab-kill.err" &
STAB_JOB=$!

STAB_RUNNING=0
TRIES=0
while [ "$TRIES" -lt 40 ]; do
    "$KMSCOPE" status --pid-file "$STAB_PID" >/dev/null 2>&1 && {
        STAB_RUNNING=1
        break
    }
    sleep 0.5
    TRIES=$((TRIES + 1))
done

if [ "$STAB_RUNNING" -eq 1 ]; then
    kill_own_child "$STAB_JOB" KILL
    wait "$STAB_JOB" 2>/dev/null || true
    STAB_JOB=""

    if [ -e "$STAB_PID" ]; then
        record "SIGKILL 后残留 pid 文件" PASS "已确认残留（用于验证接管）"
    else
        record "SIGKILL 后残留 pid 文件" SKIP \
            "进程被杀死但未留下登记文件，无法验证接管"
    fi

    "$KMSCOPE" start --duration 1 --config "$STAB_CFG" \
        --session-dir "$STAB_DIR" --pid-file "$STAB_PID" \
        >"${IT_DIR}/stab-recover.out" 2>"${IT_DIR}/stab-recover.err"
    RC=$?
    if [ "$RC" -eq 0 ]; then
        record "残留登记被自动接管" PASS ""
    else
        record "残留登记被自动接管" FAIL "start 返回 ${RC}"
    fi
else
    # 采集没进入运行态：先确保没有遗留子进程，再如实记为 SKIP，
    # 不能让这一组静默消失（少记录比 FAIL 更难发现）。
    kill_own_child "$STAB_JOB" KILL
    wait "$STAB_JOB" 2>/dev/null || true
    STAB_JOB=""
    record "SIGKILL 后残留 pid 文件" SKIP "采集未进入运行态"
    record "残留登记被自动接管" SKIP "前置条件未满足"
fi

# ---------------------------------------------------------------------------
# L1：真实采集（需要 root）
# ---------------------------------------------------------------------------

if [ "$WITH_EBPF" -eq 1 ]; then
    if [ "$(id -u)" -ne 0 ]; then
        record "L1 真实采集" SKIP "需要 root（用 sudo 运行，或去掉 --with-ebpf）"
        finish 3
    fi

    section "L1.1 真实采集 ${DURATION} 秒（--stacks）"

    L1_DIR="${IT_DIR}/sessions"
    L1_PID="${IT_DIR}/kmscope.pid"

    expect_rc "start 采集" 0 \
        "$KMSCOPE" start --duration "$DURATION" --stacks \
        --session-dir "$L1_DIR" --pid-file "$L1_PID"

    # 正常结束后 pid 文件应已被清理
    if [ -e "$L1_PID" ]; then
        record "start 结束后清理 pid 文件" FAIL "残留: $L1_PID"
    else
        record "start 结束后清理 pid 文件" PASS ""
    fi

    L1_SESS="$(ls -1d "${L1_DIR}"/*/ 2>/dev/null | sort | tail -1 | sed 's:/*$::')"

    if [ -z "$L1_SESS" ] || [ ! -d "$L1_SESS" ]; then
        record "L1 生成会话目录" FAIL "未找到 ${L1_DIR}/*/"
    else
        record "L1 生成会话目录" PASS "$(basename "$L1_SESS")"

        section "L1.2 会话文件完整性"

        for f in meta.json config.json stats.json ledger.json windows.json \
                 buddy.json stacks.json quality.json rules.json perf.json \
                 page_fail.json; do
            expect_file "会话文件 ${f}" "${L1_SESS}/${f}"
        done

        # §18.3：能力探测结果必须随会话存档
        expect_file "会话文件 capability.json" "${L1_SESS}/capability.json"

        expect_py "capability.json 含能力条目" \
            'import json,sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
items = c.get("capabilities")
assert isinstance(items, list) and items, "capabilities 为空"
assert all("name" in i and "status" in i for i in items), items[0]' \
            "${L1_SESS}/capability.json"

        # §18.3：Buddy 快照序列必须落盘，否则离线无法重算趋势
        expect_py "buddy.json 保存原始快照序列" \
            'import json,sys
b = json.load(open(sys.argv[1], encoding="utf-8"))["buddy"]
assert b.get("enabled") is True, b.get("enabled")
frames = b.get("frames")
assert isinstance(frames, list) and frames, "frames 为空"
f = frames[0]
assert "timestamp_ns" in f, f.keys()
assert isinstance(f.get("zones"), list) and f["zones"], "zones 为空"' \
            "${L1_SESS}/buddy.json"

        # §12.1：迁移类型首末汇总（/proc/pagetypeinfo 通常仅 root 可读）
        if [ -r /proc/pagetypeinfo ]; then
            expect_py "buddy.json 记录迁移类型首末汇总" \
                'import json,sys
b = json.load(open(sys.argv[1], encoding="utf-8"))["buddy"]
m = b.get("migrate_types")
assert isinstance(m, dict), "migrate_types 缺失"
assert m.get("available") is True, m.get("error")
f = m.get("first")
l = m.get("last")
assert isinstance(f, dict) and isinstance(l, dict), "first/last 缺失"
assert isinstance(f.get("zones"), list) and f["zones"], "first.zones 为空"
t = f["zones"][0].get("types")
assert isinstance(t, list) and t, "first.zones[0].types 为空"
assert "free_blocks" in t[0] and "free_pages" in t[0]' \
                "${L1_SESS}/buddy.json"
        fi

        # §14.3：逐窗口数据必须落盘（否则无法离线回答"从第几窗开始涨"）
        expect_py "windows.json 保存逐窗口序列" \
            'import json,sys
w = json.load(open(sys.argv[1], encoding="utf-8"))["windows"]
s = w.get("series")
assert isinstance(s, list), "series 不是数组"
assert s, "series 为空（任何有事件的采集都应有窗口）"
e = s[0]
for k in ("end_ns", "alloc", "free", "active_objects", "active_bytes",
          "fp_active_bytes_total", "quality_state"):
    assert k in e, (k, sorted(e))' \
            "${L1_SESS}/windows.json"

        # 末窗口不能丢：series 长度必须等于 count。
        # 早期实现只在"事件跨越边界"时记录窗口，导致 5 秒采集 0 个窗口、
        # 40 秒采集丢最后一个不完整窗口（静默数据丢失）。
        #
        # 注意：旧版本会话没有 series 字段（count>0 但 series 缺失）。
        # 那是历史数据，不是缺陷，不能判 FAIL——只在"字段存在"时才校验。
        expect_py "窗口数与 count 一致（末窗口未丢）" \
            'import json,sys
w = json.load(open(sys.argv[1], encoding="utf-8"))["windows"]
if "series" not in w:
    print("SKIP: 旧版本会话无 series 字段"); sys.exit(0)
n = len(w["series"])
count = w["count"]
assert count > 0, "采集有事件却没有记录任何窗口"
assert n == count, ("series 长度与 count 不一致，末窗口可能被丢弃", n, count)' \
            "${L1_SESS}/windows.json"

        # 所有会话文件必须是合法 JSON（含合法 UTF-8）。
        # 中文理由被定长缓冲区拦腰截断时，json.load 会直接抛
        # UnicodeDecodeError；这不是测试挑剔，是产物契约。
        expect_py "会话 JSON 文件全部可解析" \
            'import glob,json,os,sys
d = sys.argv[1]
files = sorted(glob.glob(os.path.join(d, "*.json")))
assert files, "会话目录没有 JSON 文件"
for p in files:
    with open(p, encoding="utf-8") as f:
        json.load(f)' \
            "$L1_SESS"

        # §19.3：会话文件设置合理权限（目录 0700 / 文件 0600）。
        # 某些文件系统（虚拟机共享目录 vboxsf/hgfs）不支持 chmod，
        # 此时报 SKIP，不把"文件系统限制"误报成"工具缺陷"。
        perm_probe="${IT_DIR}/.perm_probe"
        : > "$perm_probe" && chmod 600 "$perm_probe" 2>/dev/null
        probe_mode="$(stat -c '%a' "$perm_probe" 2>/dev/null)"

        if [ "$probe_mode" != "600" ]; then
            record "会话目录权限 0700" SKIP \
                "文件系统不支持 chmod（探测结果 ${probe_mode:-未知}）"
            record "会话文件权限 0600" SKIP "文件系统不支持 chmod"
        else
            d_mode="$(stat -c '%a' "$L1_SESS" 2>/dev/null)"
            if [ "$d_mode" = "700" ]; then
                record "会话目录权限 0700" PASS ""
            else
                record "会话目录权限 0700" FAIL "实际 ${d_mode:-未知}"
            fi

            f_mode="$(stat -c '%a' "${L1_SESS}/ledger.json" 2>/dev/null)"
            if [ "$f_mode" = "600" ]; then
                record "会话文件权限 0600" PASS ""
            else
                record "会话文件权限 0600" FAIL "实际 ${f_mode:-未知}"
            fi
        fi

        section "L1.3 数据自洽性（硬契约）"

        expect_py "账本不变式成立" \
            'import json,sys
l = json.load(open(sys.argv[1], encoding="utf-8"))["ledger"]
assert l["invariant"]["ok"] is True, l["invariant"]' \
            "${L1_SESS}/ledger.json"

        # 指纹合计是"按分配路径归集"的结果，必须与账本同源同量。
        # 唯一例外是有界丢失：路径数超过上限时指纹会少记，
        # 此时只要求"不超过账本"，不要求相等——否则会把已知的
        # overflow 机制误报成数据不一致。
        expect_py "指纹活动对象与账本一致（溢出为 0 时严格相等）" \
            'import json,sys
l = json.load(open(sys.argv[1], encoding="utf-8"))["ledger"]
s = json.load(open(sys.argv[2], encoding="utf-8"))["stacks"]
ov = s["overflow_alloc_events"]
lo = l["counters"]["active_objects"]
so = s["active_objects_total"]
if ov == 0:
    assert lo == so, ("溢出为 0 但活动对象不等", lo, so)
else:
    assert so <= lo, ("指纹合计超过账本", so, lo)
print("overflow=%d ledger=%d stacks=%d" % (ov, lo, so))' \
            "${L1_SESS}/ledger.json" "${L1_SESS}/stacks.json"

        expect_py "指纹活动字节与账本一致（溢出为 0 时严格相等）" \
            'import json,sys
l = json.load(open(sys.argv[1], encoding="utf-8"))["ledger"]
s = json.load(open(sys.argv[2], encoding="utf-8"))["stacks"]
ov = s["overflow_alloc_events"]
lb = l["counters"]["active_bytes"]
sb = s["active_bytes_total"]
if ov == 0:
    assert lb == sb, ("溢出为 0 但活动字节不等", lb, sb)
else:
    assert sb <= lb, ("指纹字节超过账本", sb, lb)
print("overflow=%d ledger=%d stacks=%d" % (ov, lb, sb))' \
            "${L1_SESS}/ledger.json" "${L1_SESS}/stacks.json"

        expect_py "栈采集已启用" \
            'import json,sys
s = json.load(open(sys.argv[1], encoding="utf-8"))["stacks"]
assert s["enabled"] is True, s["enabled"]' \
            "${L1_SESS}/stacks.json"

        expect_py "质量状态是已知值" \
            'import json,sys
q = json.load(open(sys.argv[1], encoding="utf-8"))["quality"]
assert q["state"] in ("COMPLETE", "DEGRADED", "INCOMPLETE"), q["state"]' \
            "${L1_SESS}/quality.json"

        # §16.2 的三个新增维度在路线 A（--stacks + Buddy）必须都被评估
        expect_py "质量含栈获取率与时间对齐" \
            'import json,sys
q = json.load(open(sys.argv[1], encoding="utf-8"))["quality"]
assert q.get("stack_acquisition_measured") is True, q
assert q.get("alignment_measured") is True, q
assert q.get("continuity_measured") is True, q' \
            "${L1_SESS}/quality.json"

        expect_py "windows 含 skipped_earlier" \
            'import json,sys
w = json.load(open(sys.argv[1], encoding="utf-8"))["windows"]
assert "skipped_earlier" in w, "缺少 skipped_earlier"' \
            "${L1_SESS}/windows.json"

        # §4.3 P2：页面分配失败事件。
        # 本次 L1 未加 --page-fail，因此必须 measured=false 且计数为 0；
        # 关键断言是"未采集"必须能与"采集到 0 次"区分（measured 字段）。
        expect_py "page_fail.json 结构与未采集标记" \
            'import json,sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["page_fail"]
assert p.get("measured") is False, p
assert p.get("total") == 0, p.get("total")
assert "symbol" in p, "缺少 symbol"
assert "order_histogram" in p, "缺少 order_histogram"' \
            "${L1_SESS}/page_fail.json"

        # 溢出是"有界丢失"指标，不是必然失败：只报告，不判定
        if command -v python3 >/dev/null 2>&1; then
            OVERFLOW="$(python3 -c \
                'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["stacks"]["overflow_alloc_events"])' \
                "${L1_SESS}/stacks.json" 2>/dev/null)"
            record "指纹溢出计数（仅记录）" PASS \
                "overflow_alloc_events=${OVERFLOW:-?}"
        else
            record "指纹溢出计数（仅记录）" SKIP "python3 不可用"
        fi

        section "L1.4 新会话的报告与自比对"

        expect_rc "report 新会话" 0 "$KMSCOPE" report --session "$L1_SESS"
        expect_rc "analyze 新会话" 0 "$KMSCOPE" analyze --session "$L1_SESS"

        L1_DIFF="${IT_DIR}/diff-l1-self.json"
        expect_rc "diff 新会话自比对" 0 \
            "$KMSCOPE" diff --a "$L1_SESS" --b "$L1_SESS" \
            --format json --out "$L1_DIFF"
        expect_py "新会话自比对差值为 0" \
            'import json,sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
bad = []
for g in ("ledger", "stacks"):
    grp = d.get("delta", {}).get(g) or {}
    for k, v in grp.items():
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)) and v != 0:
            bad.append((g, k, v))
assert not bad, bad' \
            "$L1_DIFF"
    fi

    section "L1.5 status / stop 端到端"

    BG_DIR="${IT_DIR}/sessions-bg"
    BG_PID_FILE="${IT_DIR}/kmscope-bg.pid"
    BG_OUT="${IT_DIR}/bg-start.out"
    BG_ERR="${IT_DIR}/bg-start.err"

    "$KMSCOPE" start --duration 120 --stacks \
        --session-dir "$BG_DIR" --pid-file "$BG_PID_FILE" \
        >"$BG_OUT" 2>"$BG_ERR" &
    BG_JOB=$!

    # 轮询等待采集真正进入运行态（最多约 20 秒）
    STATUS_RC=3
    TRIES=0
    while [ "$TRIES" -lt 40 ]; do
        STATUS_RC=0
        "$KMSCOPE" status --pid-file "$BG_PID_FILE" >/dev/null 2>&1 \
            || STATUS_RC=$?
        [ "$STATUS_RC" -eq 0 ] && break
        sleep 0.5
        TRIES=$((TRIES + 1))
    done

    if [ "$STATUS_RC" -eq 0 ]; then
        record "status 识别运行中" PASS ""
    else
        record "status 识别运行中" FAIL "status 返回 $STATUS_RC"
    fi

    STOP_RC=0
    if command -v timeout >/dev/null 2>&1; then
        timeout 30 "$KMSCOPE" stop --pid-file "$BG_PID_FILE" --timeout 10 \
            >"${IT_DIR}/bg-stop.out" 2>"${IT_DIR}/bg-stop.err" || STOP_RC=$?
    else
        "$KMSCOPE" stop --pid-file "$BG_PID_FILE" --timeout 10 \
            >"${IT_DIR}/bg-stop.out" 2>"${IT_DIR}/bg-stop.err" || STOP_RC=$?
    fi

    if [ "$STOP_RC" -eq 0 ]; then
        record "stop 正常停止" PASS ""
    else
        record "stop 正常停止" FAIL "stop 返回 $STOP_RC"
    fi

    # 等进程真正退出；超时则强制结束，避免脚本被挂住
    EXITED=0
    TRIES=0
    while [ "$TRIES" -lt 30 ]; do
        if ! kill -0 "$BG_JOB" 2>/dev/null; then
            EXITED=1
            break
        fi
        sleep 0.5
        TRIES=$((TRIES + 1))
    done

    if [ "$EXITED" -eq 1 ]; then
        WAIT_RC=0
        wait "$BG_JOB" 2>/dev/null || WAIT_RC=$?
        BG_JOB=""
        if [ "$WAIT_RC" -eq 0 ]; then
            record "采集进程优雅退出（退出码 0）" PASS ""
        else
            record "采集进程优雅退出（退出码 0）" FAIL "退出码 $WAIT_RC"
        fi
    else
        kill_own_child "$BG_JOB" KILL
        wait "$BG_JOB" 2>/dev/null || true
        BG_JOB=""
        record "采集进程优雅退出（退出码 0）" FAIL \
            "stop 后进程仍存活，已强制结束"
    fi

    STATUS_RC=0
    "$KMSCOPE" status --pid-file "$BG_PID_FILE" >/dev/null 2>&1 \
        || STATUS_RC=$?
    if [ "$STATUS_RC" -eq 3 ]; then
        record "stop 后 status 返回 3" PASS ""
    else
        record "stop 后 status 返回 $STATUS_RC" FAIL "期望 3"
    fi

    # ------------------------------------------------------------------
    # L1.6 页面分配失败事件采集（§4.3 P2）
    #
    # 为什么单独一段而不是并入 L1.1：
    #   该采集需要额外挂 kprobe/kretprobe，开销落在全部分配路径上，
    #   与"纯 Heap 生命周期"的性能特征不同，混在一起会污染 L1.1 的观测。
    #
    # 判定口径（关键，不能写成"必须有失败"）：
    #   成功 = 探针确实生效（measured && attach_ok）且入口被触发过
    #   内核未导出分配器符号 -> SKIP（内核差异，不是本工具缺陷）
    #   探针挂上却完全无触发   -> FAIL（真的没工作）
    #
    # 为什么必须同时施加负载：
    #   实测这台机器空闲时 __alloc_pages_noprof 仅约 1~2 次/秒，
    #   5 秒窗口内完全可能为 0。若不加负载，本条断言就依赖
    #   "系统恰好有页分配"，会随机失败——这是测试的缺陷，不是代码的。
    #
    # 为什么不用 dd 写文件当负载：
    #   实测 dd + sync 反而让 entry_seen 从 12 降到 6：
    #   写普通文件走 page cache/shmem 路径，并不经过 buddy 页分配器。
    #   __alloc_pages_noprof 的主要触发源是【缺页异常】，
    #   因此这里用"反复分配并逐页触碰匿名内存"来制造确定的缺页。
    # ------------------------------------------------------------------
    section "L1.6 页面分配失败事件（--page-fail）"

    PF_DIR="${IT_DIR}/sessions-page-fail"
    PF_PID="${IT_DIR}/kmscope-page-fail.pid"
    PF_OUT="${IT_DIR}/page-fail-start.out"
    PF_ERR="${IT_DIR}/page-fail-start.err"

    # 后台制造缺页压力。每个进程反复申请 256 MiB 并逐页写，
    # 4096 字节步长 => 每轮 65536 次缺页，力度足以触发页分配与回收。
    #
    # 时长取"采集时长 + 5 秒"，并留 1 秒预热，确保整个采集窗口内
    # 负载都在持续产生缺页，而不是刚启动就结束。
    PF_LOAD_PIDS=""
    PF_LOAD_SEC=$((DURATION + 5))
    if command -v python3 >/dev/null 2>&1; then
        for pf_i in 1 2 3 4; do
            python3 - "$PF_LOAD_SEC" <<'PY' &
import sys, time
end = time.time() + float(sys.argv[1])
chunk = 256 * 1024 * 1024
while time.time() < end:
    buf = bytearray(chunk)
    for off in range(0, chunk, 4096):
        buf[off] = 1
PY
            PF_LOAD_PIDS="$PF_LOAD_PIDS $!"
        done
    else
        # 无 python3：退回 dd，虽不精确但仍能带来部分页分配
        for pf_i in 1 2 3 4; do
            ( end=$((SECONDS + PF_LOAD_SEC))
              while [ "$SECONDS" -lt "$end" ]; do
                  dd if=/dev/zero of="${IT_DIR}/pf-load-$pf_i.bin" \
                     bs=1M count=256 conv=fsync 2>/dev/null
                  rm -f "${IT_DIR}/pf-load-$pf_i.bin"
              done ) &
            PF_LOAD_PIDS="$PF_LOAD_PIDS $!"
        done
    fi
    # 给负载 1 秒预热，避免采集开始时负载进程仍在解释器启动阶段
    sleep 1

    expect_rc "start 采集（--page-fail）" 0 \
        "$KMSCOPE" start --duration 5 --page-fail \
        --session-dir "$PF_DIR" --pid-file "$PF_PID"

    for pf_p in $PF_LOAD_PIDS; do
        kill "$pf_p" 2>/dev/null
        # 只等这些负载进程，不用裸 wait：
        # 裸 wait 会等全部后台任务，可能被其他段的子进程挂住。
        wait "$pf_p" 2>/dev/null || true
    done
    rm -f "${IT_DIR}"/pf-load-*.bin

    if [ -e "$PF_PID" ]; then
        record "page-fail 采集后清理 pid 文件" FAIL "残留: $PF_PID"
    else
        record "page-fail 采集后清理 pid 文件" PASS ""
    fi

    PF_SESS="$(ls -1d "${PF_DIR}"/*/ 2>/dev/null | sort | tail -1 | sed 's:/*$::')"

    if [ -z "$PF_SESS" ] || [ ! -f "${PF_SESS}/page_fail.json" ]; then
        record "page-fail 生成会话与 page_fail.json" FAIL "未找到输出"
    else
        record "page-fail 生成会话与 page_fail.json" PASS \
            "$(basename "$PF_SESS")"

        PF_STATE="$(python3 -c '
import json,sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["page_fail"]
if not p.get("measured"):
    print("UNAVAILABLE")
elif not p.get("attach_ok"):
    print("ATTACH_FAILED")
else:
    print("MEASURED")
' "${PF_SESS}/page_fail.json" 2>/dev/null)"

        case "$PF_STATE" in
        MEASURED)
            # 先确认诊断计数确实读到了。读不到时所有计数恒为 0，
            # 与"探针没触发"无法区分，必须先排除这一类。
            expect_py "page_fail 诊断计数可读" \
                'import json,sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["page_fail"]
d = p["diagnostics"]
assert d.get("stat_readable") is True, (
    "page_fail_stat 读不到：计数全 0 不代表没有失败")' \
                "${PF_SESS}/page_fail.json"

            expect_py "page_fail 探针生效且入口被触发" \
                'import json,sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["page_fail"]
assert p["measured"] is True and p["attach_ok"] is True, p
assert p["symbol"] in ("__alloc_frozen_pages_noprof",
                       "__alloc_pages_noprof",
                       "__alloc_pages"), p["symbol"]
d = p["diagnostics"]

# 1) 探针必须真的执行过。已施加缺页负载（4 进程 × 256 MiB 逐页触碰），
#    5 秒内必然有大量 __alloc_pages；若这里仍为 0，
#    说明探针没有生效，必须 FAIL 而不是 PASS。
assert d["entry_seen"] > 0, d

# 1b) 启动自检：收集器在附加后主动制造缺页，入口探针必须被触发。
#     这条断言不依赖外部负载的时序与力度，是"探针真的会执行"的
#     确定性证据；只靠外部负载时，空闲机器可能整段窗口为 0，
#     无法区分"没有失败"与"探针没生效"。
st = d.get("selftest_entry")
assert isinstance(st, int) and st > 0, d

# 1c) 内核探针表核对：附加返回值只说明 link 创建成功，
#     不等于探针注册进了内核。文件不可读时渲染为 null，此时跳过。
#     这里只断言"至少有一条"：真正的功能守卫是上面的 selftest
#     （没注册就绝不可能触发）；而 kprobes/list 用 %pS 显示最近符号，
#     别名场景下可能不出现被探测的名字，严格比条数会误报。
kl = d.get("kprobe_listed")
if kl is not None:
    assert kl > 0, d

# 2) 入口与返回必须成对触发：只挂上一半会出现
#    "暂存表永久残留 + 失败记录错配"，属于必须暴露的缺陷。
assert d["exit_seen"] > 0, d
assert d["entry_seen"] <= d["exit_seen"] * 2 + 100, d

# 3) 入口失配必须能归因。
#    归因项 = 暂存创建失败 + 栈深 × 溢出次数
#    （每次栈满清空最多丢弃 DEPTH 个在途帧，这些帧返回时逐个计入失配）。
#
#    另有一项无法在 BPF 侧计数的失配：同一 CPU 上已有 BPF 程序执行时，
#    内核会静默跳过本次 kprobe（kernel/trace/bpf_trace.c 的 bpf_prog_active
#    判断），而对应的返回探针未必处于同样状态。真机重负载实测约 0.7%，
#    这里给 5% 预算，而不是把测试断言写成数据拟合。
depth = d.get("stack_depth", 8)
attributed = (d.get("entry_update_fail", 0) +
              depth * d.get("stack_overflow", 0))
budget = max(64, d["exit_seen"] // 20)
assert d["entry_missed"] <= attributed + budget, (
    "失配超出归因上界",
    {"entry_missed": d["entry_missed"], "attributed": attributed,
     "budget": budget, "depth": depth})

# 3b) 溢出次数本身必须有上界。
#     真实嵌套再深，也不会有一半以上的入口都撞上栈满；
#     一旦超过，说明失配在自我放大（历史上 depth >= DEPTH 被误判成
#     损坏，线程永久停在满栈，实测 454/510 溢出即由此产生）。
#     这条断言专防那一类回归，不依赖上面的线性归因项。
assert d["stack_overflow"] <= d["entry_seen"] // 2 + 64, (
    "栈溢出次数异常，疑似失配自我放大",
    {"stack_overflow": d["stack_overflow"],
     "entry_seen": d["entry_seen"]})

# 4) 失败次数可以为 0：观察期内是否真的发生分配失败取决于
#    内存压力，与探针正确性无关。但结构必须自洽。
assert isinstance(p["total"], int) and p["total"] >= 0, p["total"]
assert isinstance(p["order_histogram"], dict), p
assert isinstance(p["samples"], list), p
assert p["samples_kept"] == len(p["samples"]), (p["samples_kept"], len(p["samples"]))

# 5) 总数必须与"直方图 + 参数缺失"对账。
#    入口探针被跳过或帧被丢弃时参数不存在，这部分只进总数不进直方图；
#    差额必须显式给出，否则消费者会把差额当成丢数据。
hist_sum = sum(v for k, v in p["order_histogram"].items() if k != "empty")
assert p["total"] == hist_sum + p["unattributed_failures"], (
    "失败总数与直方图/参数缺失不对账",
    {"total": p["total"], "hist_sum": hist_sum,
     "unattributed": p["unattributed_failures"]})' \
                "${PF_SESS}/page_fail.json"
            ;;
        UNAVAILABLE)
            record "page_fail 探针生效" SKIP \
                "目标内核未导出 __alloc_frozen_pages_noprof / __alloc_pages_noprof / __alloc_pages"
            ;;
        *)
            record "page_fail 探针生效" FAIL "状态=${PF_STATE:-无法读取}"
            ;;
        esac
    fi
else
    record "L1 真实采集" SKIP "未指定 --with-ebpf"
fi

finish
