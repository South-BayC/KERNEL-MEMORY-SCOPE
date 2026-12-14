#!/usr/bin/env bash
#
# stress_test.sh - 分级压力测试（设计文档 §19.2 / §20.1 / §21.5）
#
# 目的：测量不同负载下采集链路的行为，而不是断言某个固定丢失率。
#
# §21.5 明确要求：
#   "不在设计阶段武断规定一个适用于所有设备和工作负载的固定丢失率。
#    通过低负载基线、中负载、高事件速率压力和长时间运行测量后，
#    再将项目验收阈值写入配置与测试报告。"
#
# 因此本脚本只【测量并记录】，不判定通过/失败。
# 判定需要人工结合目标设备与工作负载。
#
# 用法:
#   sudo ./scripts/stress_test.sh [输出目录]
#   默认输出: build/stress/
#
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/build/stress}"
BIN="${ROOT_DIR}/build/kmscope"

if [ ! -x "$BIN" ]; then
    echo "错误: 找不到 $BIN，请先构建" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "警告: 非 root 运行，eBPF 加载会失败" >&2
    echo "请用 sudo 运行本脚本" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

# ---------------------------------------------------------------------------
# 负载生成器
# ---------------------------------------------------------------------------

# 轻负载：少量内核分配，作为基线
load_light() {
    local n="$1"
    local i

    for i in $(seq 1 "$n"); do
        cat /proc/meminfo > /dev/null
        sleep 0.001 2>/dev/null || true
    done
}

# 中负载：持续的内核分配，主要是 seq_file 与网络栈
load_medium() {
    local n="$1"
    local i

    for i in $(seq 1 "$n"); do
        cat /proc/meminfo > /dev/null
        cat /proc/vmstat  > /dev/null
        cat /proc/self/status > /dev/null
    done

    ping -c 2000 -i 0.001 127.0.0.1 > /dev/null 2>&1 || true
}

# 高负载：制造大量内核内存事件
#
# 设计说明（重要）：
#   初版用 fork + 文件描述符操作，实测事件数反而比轻负载少——
#   因为进程创建的开销主要在调度和页表，内核堆分配路径反而低频。
#
#   有效的做法是高频读 /proc 与网络收发：
#   - 每次 cat /proc/* 会走 seq_file 路径，产生 kmalloc(PAGE_SIZE)
#   - ping 高速率会产生大量 skb 分配
#   这两条才是本项目观测范围内（kmalloc/kfree）的高频路径。
load_high() {
    local n="$1"
    local i
    local j

    # 并发 4 路 seq_file 读取
    for j in 1 2 3 4; do
        (
            for i in $(seq 1 "$n"); do
                cat /proc/meminfo > /dev/null
                cat /proc/vmstat  > /dev/null
                cat /proc/self/status > /dev/null
            done
        ) &
    done

    # 并发网络收发（skb 分配）
    (
        ping -c 8000 -i 0.0002 127.0.0.1 > /dev/null 2>&1 || true
    ) &

    wait 2>/dev/null || true
}

# 长时间稳定性：混合负载，用于观察内存是否持续增长
load_longrun() {
    local rounds="$1"
    local r

    for r in $(seq 1 "$rounds"); do
        cat /proc/meminfo > /dev/null
        cat /proc/vmstat  > /dev/null
        /bin/true
        if [ $((r % 50)) -eq 0 ]; then
            ping -c 20 -i 0.001 127.0.0.1 > /dev/null 2>&1 || true
        fi
    done
}

# ---------------------------------------------------------------------------
# 单轮测试
# ---------------------------------------------------------------------------

# run_case <名称> <时长秒> <负载函数> <负载参数>
run_case() {
    local name="$1"
    local duration="$2"
    local loader="$3"
    local arg="$4"
    local log="${OUT_DIR}/${name}.log"
    local load_log="${OUT_DIR}/${name}.load.log"

    echo "── 用例: ${name}（${duration}s，负载 ${loader}）"

    # 后台产生负载
    "$loader" "$arg" > "$load_log" 2>&1 &
    local load_pid=$!

    # 前台采集
    "$BIN" start --duration "$duration" > "$log" 2>&1
    local rc=$?

    wait "$load_pid" 2>/dev/null || true

    if [ $rc -ne 0 ]; then
        echo "   采集失败（退出码 $rc），详见 $log"
        return 1
    fi

    # 提取关键指标
    {
        echo "=== ${name} 摘要 ==="
        grep -E '^\s+(kernel_submit_fail_count|ringbuf_consumer_event|malformed_event_count|userspace_queue_drop_count|ledger_processed_event)' "$log" || true
        grep -E '^\s+(CPU 时间|占墙钟比例|峰值 RSS|事件处理速率)' "$log" || true
        grep -E '^\s+账本处理延迟' "$log" || true
    } | tee "${OUT_DIR}/${name}.summary"

    echo
    return 0
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

echo "KERNEL-MEMORY-SCOPE 分级压力测试"
echo "=================================================="
echo "输出目录: $OUT_DIR"
echo "内核    : $(uname -r)"
echo "架构    : $(uname -m)"
echo "CPU 数  : $(nproc)"
echo

START_TS=$(date +%s)

echo "【第 1 级】低负载基线（10 秒）"
echo "  目的：确认无事件时的基本行为，作为对照"
echo
# 低负载：采集但不施压，用极短时长
run_case "L1_idle" 10 load_light 1 || true

echo "【第 2 级】轻负载（15 秒）"
echo "  目的：确认正常负载下无丢失"
echo
run_case "L2_light" 15 load_light 300 || true

echo "【第 3 级】中负载（20 秒）"
echo "  目的：观察事件速率上升时的延迟变化"
echo
run_case "L3_medium" 20 load_medium 200 || true

echo "【第 4 级】高负载（20 秒）"
echo "  目的：验证高事件速率下 Ring Buffer 与队列的行为"
echo "  重点关注：kernel_submit_fail_count 与 userspace_queue_drop_count"
echo
run_case "L4_high" 20 load_high 300 || true

echo "【第 5 级】长时间稳定性（60 秒）"
echo "  目的：观察 RSS 是否持续增长（内存泄漏的迹象）"
echo
run_case "L5_longrun" 60 load_longrun 20000 || true

END_TS=$(date +%s)

# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------

echo "=================================================="
echo "汇总"
echo "=================================================="
printf "%-14s %-10s %-12s %-12s %-10s %s\n" \
    "用例" "事件数" "提交失败" "队列丢弃" "延迟(us)" "峰值RSS"

for name in L1_idle L2_light L3_medium L4_high L5_longrun; do
    log="${OUT_DIR}/${name}.log"
    [ -f "$log" ] || continue

    events=$(grep -oP '(?<=ringbuf_consumer_event     : )\d+' "$log" 2>/dev/null || echo "-")
    submit=$(grep -oP '(?<=kernel_submit_fail_count   : )\d+' "$log" 2>/dev/null || echo "-")
    drop=$(grep -oP '(?<=userspace_queue_drop_count : )\d+' "$log" 2>/dev/null || echo "-")
    lat=$(grep -oP '(?<=平均 )[\d.]+(?= us)' "$log" 2>/dev/null || echo "-")
    rss=$(grep -oP '(?<=峰值 RSS \(VmHWM\)    : )[\d.]+' "$log" 2>/dev/null || echo "-")

    printf "%-14s %-10s %-12s %-12s %-10s %s\n" \
        "$name" "$events" "$submit" "$drop" "$lat" "$rss"
done

echo
echo "=================================================="
echo "判读说明（§21.5：本脚本不判定通过/失败）"
echo "=================================================="
cat <<'EOF'
需要人工确认的三件事：

1. kernel_submit_fail_count 是否在所有级别下都为 0？
   - 若高负载下出现非 0：说明 Ring Buffer 不足，需增大
     （用 --ring-buffer 调整，或在报告中声明该限制）

2. userspace_queue_drop_count 是否在所有级别下都为 0？
   - 若出现非 0：说明消费速度跟不上，需增大 --queue 或优化处理

3. 从 L2 到 L5，峰值 RSS 是否稳定？
   - 若持续增长：可能存在内存泄漏，需排查
   - 稳定在某个值：符合"内存有界"要求（§19.1）

注意：
- 本机负载受虚拟机环境影响（如 vmwgfx 持续分配），
  绝对数字不可与其他设备直接比较
- 阈值应在目标设备上实测后写入配置（§21.5）
EOF

echo
echo "详细日志: $OUT_DIR"
echo "总耗时  : $((END_TS - START_TS)) 秒"
