/*
 * strbuf.h - 简单定长可增长字符串缓冲（用于报告渲染）
 */
#ifndef KMSCOPE_STRBUF_H
#define KMSCOPE_STRBUF_H

#include <stddef.h>

struct strbuf {
    char *data;
    size_t len;
    size_t cap;
    int failed;
};

void strbuf_init(struct strbuf *sb);
void strbuf_free(struct strbuf *sb);
void strbuf_reset(struct strbuf *sb);

/* 追加格式化文本，失败时置 failed 标志 */
void strbuf_appendf(struct strbuf *sb, const char *fmt, ...);
/* 追加原样文本 */
void strbuf_append(struct strbuf *sb, const char *text);
/* 追加一个已转义的 JSON 字符串内容（不含外层引号） */
void strbuf_append_json_escaped(struct strbuf *sb, const char *text);

/*
 * 追加定宽单元格并按显示宽度补空格。
 * 中文等全宽字符按 2 列计算，避免表格错位（仅用于文本报告）。
 * 内容超出宽度时不截断，但会补一个分隔空格，避免与下一列粘连。
 */
void strbuf_append_cell(struct strbuf *sb, const char *text, size_t width);

/* 计算 UTF-8 字符串的显示列宽（CJK/全角按 2 列） */
size_t km_display_width(const char *text);

int strbuf_failed(const struct strbuf *sb);
const char *strbuf_cstr(const struct strbuf *sb);
size_t strbuf_len(const struct strbuf *sb);

#endif /* KMSCOPE_STRBUF_H */
