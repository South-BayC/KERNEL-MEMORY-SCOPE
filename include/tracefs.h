/*
 * tracefs.h - tracefs 定位与 Tracepoint format 解析
 *
 * 设计依据：设计文档 §7.3（Tracepoint 检查）、§7.1（字段名/偏移/大小/有符号性）
 */
#ifndef KMSCOPE_TRACEFS_H
#define KMSCOPE_TRACEFS_H

#include <stddef.h>
#include <stdint.h>

#define KM_TRACEFS_CANDIDATES 3
#define KM_MAX_FORMAT_FIELDS 64
#define KM_FIELD_NAME_LEN 64
#define KM_FIELD_TYPE_LEN 64

/* tracefs 根目录探测结果 */
struct tracefs_location {
    char root[256];
    int found;         /* 1=已找到可用 tracefs 根 */
    int mounted;       /* 1=已在 mount 表中
                          挂载 */
    int events_readable; /* 1=events 目录可读 */
};

/* 单个 Tracepoint 字段（来自 format 文件） */
struct tracepoint_field {
    char name[KM_FIELD_NAME_LEN];
    char type[KM_FIELD_TYPE_LEN]; /* 原始类型文本，如 "unsigned long" */
    uint32_t offset;
    uint32_t size;
    int is_signed;
};

struct tracepoint_format {
    char event_name[128];  /* "kmem/kmalloc" 形式 */
    uint32_t id;
    size_t field_count;
    struct tracepoint_field fields[KM_MAX_FORMAT_FIELDS];
    int has_common_type;    /* 是否解析到 common_type 字段 */
    /* 诊断 */
    size_t unparsed_field_count;
};

/* 探测 tracefs 根目录（按 /sys/kernel/tracing、/sys/kernel/debug/tracing 顺序） */
int tracefs_locate(struct tracefs_location *out);
/* 检查 events 下是否存在该事件目录，event 形如 "kmem/kmalloc" */
int tracefs_event_exists(const char *root, const char *event);

/*
 * 解析 format 文件。event 用于填充 event_name（可为 NULL）。
 * 返回 KM_OK 或负错误码；解析失败原因写入 errbuf。
 */
int tracefs_parse_format(const char *format_path, const char *event,
                         struct tracepoint_format *out, char *errbuf,
                         size_t errlen);
/* 在已解析的 format 中查找字段，返回索引或 -1 */
int tracepoint_find_field(const struct tracepoint_format *fmt,
                          const char *name);

/* 列出 /sys/kernel/tracing/events 下的子系统与事件数量（仅统计，不深挖） */
struct tracefs_event_index {
    size_t subsystem_count;
    size_t event_count;
    int partial; /* 1=存在无法读取的子目录 */
};
int tracefs_scan_events(const char *root, struct tracefs_event_index *out);

#endif /* KMSCOPE_TRACEFS_H */
