/*
 * probe.h - 内部探测接口（仅被 capability.c 编排调用）
 *
 * 每个 probe_* 只负责"探测并把结论写入 capability_report"，
 * 不负责渲染，也不做跨模块决策。
 */
#ifndef KMSCOPE_PROBE_H
#define KMSCOPE_PROBE_H

#include "capability.h"

/* 目标系统与运行环境（内核版本、架构、权限、页大小） */
int probe_env(struct capability_report *report);

/* BTF 可用性（/sys/kernel/btf/vmlinux） */
int probe_btf(struct capability_report *report);

/* tracefs 挂载、events 可读、候选 Tracepoint 的 format 字段验证 */
int probe_tracefs(struct capability_report *report);

/* eBPF 加载权限与 Ring Buffer 支持情况 */
int probe_ebpf(struct capability_report *report);

/* Buddy 数据源（/proc/buddyinfo，可选 /proc/pagetypeinfo） */
int probe_buddy(struct capability_report *report);

/* CMA 数据源（/proc/meminfo CmaTotal/CmaFree，debugfs 区域信息） */
int probe_cma(struct capability_report *report);

/* 在候选事件集合中挑选 alloc / free 事件源 */
void probe_select_events(struct capability_report *report);

#endif /* KMSCOPE_PROBE_H */
