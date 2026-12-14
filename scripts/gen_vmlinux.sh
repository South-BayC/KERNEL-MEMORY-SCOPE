#!/usr/bin/env bash
#
# gen_vmlinux.sh - 从目标内核 BTF 生成 vmlinux.h
#
# 设计依据：设计文档 V1.1 §6.3（CO-RE 的边界）、§7.4（BTF 检查）
#
# 为什么不在工程里直接放 vmlinux.h：
#   1) 它是目标内核 BTF 的导出产物，绑定具体内核（几 MB）；
#   2) 跨内核/跨架构必须重新生成，否则 CO-RE 重定位会失败；
#   3) 目标平台从 x86_64 迁移到 RK3588 时必须重新生成。
# 因此改为按需生成，输出到 build/ 而非源码目录。
#
# 用法: ./scripts/gen_vmlinux.sh [输出路径]
#   默认输出: build/bpf/vmlinux.h
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-${ROOT_DIR}/build/bpf/vmlinux.h}"
BTF="/sys/kernel/btf/vmlinux"

if ! command -v bpftool >/dev/null 2>&1; then
    echo "错误: 未找到 bpftool（用于从 BTF 导出 vmlinux.h）" >&2
    echo "Ubuntu/Debian 可安装: sudo apt install linux-tools-common linux-tools-\$(uname -r)" >&2
    exit 1
fi

if [ ! -r "$BTF" ]; then
    echo "错误: $BTF 不可读" >&2
    echo "该内核未提供 vmlinux BTF -> CO-RE 路径不可用" >&2
    echo "此时只能走 Buddy-only 降级路线（设计文档 §7.4）" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT")"

echo "从目标内核 BTF 生成 vmlinux.h"
echo "  内核      : $(uname -r)"
echo "  架构      : $(uname -m)"
echo "  输出      : $OUT"

bpftool btf dump file "$BTF" format c > "$OUT"

if [ ! -s "$OUT" ]; then
    echo "错误: 生成结果为空" >&2
    exit 1
fi

echo "完成: $(wc -l < "$OUT") 行, $(du -h "$OUT" | cut -f1)"
echo
echo "注意: 该文件绑定当前内核，换内核或换架构（如 RK3588）必须重新生成。"
