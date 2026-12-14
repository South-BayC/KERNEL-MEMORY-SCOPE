/*
 * strbuf.c - 定长可增长字符串缓冲实现
 */
#include "strbuf.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int sb_reserve(struct strbuf *sb, size_t need)
{
    size_t newcap;
    char *p;

    if (need <= sb->cap)
        return 0;

    newcap = sb->cap ? sb->cap : 256;
    while (newcap < need) {
        /* 防御倍增溢出 */
        if (newcap > (size_t)-1 / 2) {
            newcap = need;
            break;
        }
        newcap *= 2;
    }

    p = realloc(sb->data, newcap);
    if (!p)
        return -1;

    sb->data = p;
    sb->cap = newcap;
    return 0;
}

void strbuf_init(struct strbuf *sb)
{
    if (!sb)
        return;
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->failed = 0;
}

void strbuf_free(struct strbuf *sb)
{
    if (!sb)
        return;
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->failed = 0;
}

void strbuf_reset(struct strbuf *sb)
{
    if (!sb)
        return;
    sb->len = 0;
    sb->failed = 0;
    if (sb->data && sb->cap > 0)
        sb->data[0] = '\0';
}

void strbuf_append(struct strbuf *sb, const char *text)
{
    size_t n;

    if (!sb || !text || sb->failed)
        return;

    n = strlen(text);
    if (sb_reserve(sb, sb->len + n + 1) != 0) {
        sb->failed = 1;
        return;
    }

    memcpy(sb->data + sb->len, text, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void strbuf_appendf(struct strbuf *sb, const char *fmt, ...)
{
    va_list ap;
    va_list ap2;
    int need;

    if (!sb || !fmt || sb->failed)
        return;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);

    if (need < 0) {
        va_end(ap2);
        sb->failed = 1;
        return;
    }

    if (sb_reserve(sb, sb->len + (size_t)need + 1) != 0) {
        va_end(ap2);
        sb->failed = 1;
        return;
    }

    vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
}

void strbuf_append_json_escaped(struct strbuf *sb, const char *text)
{
    const unsigned char *p;

    if (!sb || !text)
        return;

    for (p = (const unsigned char *)text; *p && !sb->failed; p++) {
        switch (*p) {
        case '"':
            strbuf_append(sb, "\\\"");
            break;
        case '\\':
            strbuf_append(sb, "\\\\");
            break;
        case '\b':
            strbuf_append(sb, "\\b");
            break;
        case '\f':
            strbuf_append(sb, "\\f");
            break;
        case '\n':
            strbuf_append(sb, "\\n");
            break;
        case '\r':
            strbuf_append(sb, "\\r");
            break;
        case '\t':
            strbuf_append(sb, "\\t");
            break;
        default:
            if (*p < 0x20) {
                strbuf_appendf(sb, "\\u%04x", *p);
            } else if (*p < 0x80) {
                char one[2];

                one[0] = (char)*p;
                one[1] = '\0';
                strbuf_append(sb, one);
            } else {
                /*
                 * 多字节序列必须整体合法才写出。
                 * 上游用定长缓冲区截断字符串时可能留下半截 UTF-8
                 * （例如 3 字节汉字只留 2 字节），直接透传会让整份
                 * JSON 非法，json.load / jq 都会拒绝解析。
                 */
                size_t need = 0;
                size_t k;

                if ((*p & 0xE0) == 0xC0)
                    need = 2;
                else if ((*p & 0xF0) == 0xE0)
                    need = 3;
                else if ((*p & 0xF8) == 0xF0)
                    need = 4;

                for (k = 1; need > 0 && k < need; k++) {
                    if ((p[k] & 0xC0) != 0x80) {
                        need = 0;
                        break;
                    }
                }

                if (need > 0) {
                    char seq[5];

                    memcpy(seq, p, need);
                    seq[need] = '\0';
                    strbuf_append(sb, seq);
                    p += need - 1;
                } else if ((*p & 0xC0) != 0x80) {
                    /* 非法首字节：输出一个替换字符 */
                    strbuf_append(sb, "?");
                }
                /* 孤立续字节不单独输出：前导字节的 '?' 已代表整个坏序列 */
            }
            break;
        }
    }
}

/*
 * 计算 UTF-8 字符串的显示列宽。
 * 覆盖常见 CJK 与全角区间，其余按 1 列计。
 * 非法字节按 1 列处理，不猜测编码。
 */
size_t km_display_width(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    size_t width = 0;

    if (!text)
        return 0;

    while (*p) {
        unsigned int cp;
        size_t extra;

        if (*p < 0x80) {
            width += 1;
            p++;
            continue;
        }

        /* 解析 UTF-8 多字节序列 */
        if ((*p & 0xE0) == 0xC0) {
            extra = 1;
            cp = *p & 0x1Fu;
        } else if ((*p & 0xF0) == 0xE0) {
            extra = 2;
            cp = *p & 0x0Fu;
        } else if ((*p & 0xF8) == 0xF0) {
            extra = 3;
            cp = *p & 0x07u;
        } else {
            width += 1;
            p++;
            continue;
        }

        {
            size_t k;

            for (k = 1; k <= extra; k++) {
                if ((p[k] & 0xC0) != 0x80) {
                    /* 截断序列：按单字节处理，避免越界 */
                    cp = 0;
                    extra = 0;
                    break;
                }
                cp = (cp << 6) | (p[k] & 0x3Fu);
            }
        }

        p += extra + 1;

        /* CJK / 全角区间按 2 列 */
        if ((cp >= 0x1100 && cp <= 0x115F) ||   /* 韩文字母 */
            (cp >= 0x2E80 && cp <= 0xA4CF) ||   /* CJK 部首、汉字、日文假名 */
            (cp >= 0xAC00 && cp <= 0xD7A3) ||   /* 韩文音节 */
            (cp >= 0xF900 && cp <= 0xFAFF) ||   /* CJK 兼容汉字 */
            (cp >= 0xFE30 && cp <= 0xFE6F) ||   /* CJK 兼容形式 */
            (cp >= 0xFF00 && cp <= 0xFF60) ||   /* 全角 ASCII */
            (cp >= 0xFFE0 && cp <= 0xFFE6) ||
            (cp >= 0x20000 && cp <= 0x3FFFD)) { /* 扩展汉字 */
            width += 2;
        } else {
            width += 1;
        }
    }

    return width;
}

void strbuf_append_cell(struct strbuf *sb, const char *text, size_t width)
{
    size_t w;

    if (!sb)
        return;

    strbuf_append(sb, text ? text : "");
    w = km_display_width(text);

    /*
     * 内容达到或超出目标宽度时，仍需补一个分隔空格，
     * 否则会与下一列直接粘连（例如 "..._allocAVAILABLE"）。
     */
    if (w >= width) {
        strbuf_append(sb, " ");
        return;
    }

    while (w < width) {
        strbuf_append(sb, " ");
        w++;
    }
}

int strbuf_failed(const struct strbuf *sb)
{
    return sb ? sb->failed : 1;
}

const char *strbuf_cstr(const struct strbuf *sb)
{
    return (sb && sb->data) ? sb->data : "";
}

size_t strbuf_len(const struct strbuf *sb)
{
    return sb ? sb->len : 0;
}
