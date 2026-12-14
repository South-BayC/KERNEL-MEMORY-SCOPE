#!/usr/bin/env bash
#
# check_kallsyms.sh - 检查 kallsyms 规模与解析可行性（只读）
#
# 用途：确定符号表需要多大容量。设计文档 §11 要求栈地址
# 能翻译成函数名，而这依赖完整加载 kallsyms。
#
# 本脚本不修改任何系统状态。

set -u

echo "=== kallsyms 规模 ==="

if [ ! -r /proc/kallsyms ]; then
    echo "错误: /proc/kallsyms 不可读"
    exit 1
fi

total=$(wc -l < /proc/kallsyms)
echo "总行数        : $total"

# 只统计代码符号（t/T），这是栈解析唯一需要的类型
code=$(awk '$2 == "t" || $2 == "T"' /proc/kallsyms | wc -l)
echo "代码符号(t/T) : $code"

# 检查地址是否可用（kptr_restrict）
nonzero=$(awk '$1 != "0000000000000000"' /proc/kallsyms | head -1 | wc -l)
if [ "$nonzero" -eq 0 ]; then
    echo "地址状态      : 全部为 0（kptr_restrict 生效，非 root 无法解析）"
else
    echo "地址状态      : 可见"
fi

echo
echo "=== 容量建议 ==="
echo "当前 KM_SYMTAB_MAX = 200000"
if [ "$code" -gt 200000 ]; then
    echo "代码符号 $code > 200000：当前容量不足，需要提高"
    echo "建议值        : $(( (code / 50000 + 1) * 50000 ))"
else
    echo "代码符号 $code <= 200000：当前容量足够"
fi

echo
echo "=== 内存估算 ==="
# struct ksym: uint64_t addr(8) + char name[64] + char module[32] = 104 字节
per_sym=104
need_kb=$(( code * per_sym / 1024 ))
echo "struct ksym   : 约 $per_sym 字节/条（含对齐）"
echo "完整加载内存  : 约 ${need_kb} KB"
