/*
 * json_scan.c - 扁平键名扫描实现
 *
 * 设计依据：设计文档 V1.1 §18.3、§18.4
 *
 * 实现纪律
 * ========
 * 1. 不做分配：全部在调用方提供的缓冲区上工作；
 * 2. 不修改输入：只读；
 * 3. 键不存在与值为 0 必须可区分（靠返回值，不靠哨兵值）。
 */
#include "json_scan.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 定位 "\"key\":" 之后的第一个值字符；找不到返回 NULL */
static const char *find_value(const char *json, const char *key)
{
    char pat[128];
    const char *p;

    if (!json || !key || key[0] == '\0')
        return NULL;

    if (snprintf(pat, sizeof(pat), "\"%s\"", key) >= (int)sizeof(pat))
        return NULL; /* 键名过长，不可能出现在本项目的文件里 */

    p = strstr(json, pat);
    if (!p)
        return NULL;

    p = strchr(p + strlen(pat), ':');
    if (!p)
        return NULL;

    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;

    return p;
}

int json_scan_u64(const char *json, const char *key, uint64_t *out)
{
    const char *p = find_value(json, key);
    char *end = NULL;
    unsigned long long v;

    if (!p || !out)
        return -1;

    /*
     * 负数不是合法的无符号值。这里显式拒绝，避免 strtoull 把
     * "-1" 解释成一个巨大的正数（C 标准允许这种转换）。
     */
    if (*p == '-')
        return -1;

    errno = 0;
    v = strtoull(p, &end, 10);
    if (end == p || errno == ERANGE)
        return -1;

    /*
     * 数字后面必须紧跟分隔符。
     *
     * 否则 "1791.5" 会被读成 1791、"12abc" 会被读成 12——
     * 对一个声称"报告可复核"的工具，静默截断比报错更危险。
     */
    if (*end != '\0' && *end != ',' && *end != '}' && *end != ']' &&
        *end != '\n' && *end != '\r' && *end != ' ' && *end != '\t')
        return -1;

    *out = (uint64_t)v;
    return 0;
}

int json_scan_bool(const char *json, const char *key, int *out)
{
    const char *p = find_value(json, key);

    if (!p || !out)
        return -1;

    if (strncmp(p, "true", 4) == 0) {
        *out = 1;
        return 0;
    }
    if (strncmp(p, "false", 5) == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

int json_scan_str(const char *json, const char *key, char *out, size_t outlen)
{
    const char *p = find_value(json, key);
    size_t i = 0;

    if (!p || !out || outlen == 0)
        return -1;

    if (*p != '"')
        return -1;
    p++;

    while (*p && *p != '"') {
        char c;

        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n':
                c = '\n';
                break;
            case 't':
                c = '\t';
                break;
            case 'r':
                c = '\r';
                break;
            case 'b':
                c = '\b';
                break;
            case 'f':
                c = '\f';
                break;
            default:
                /* \" \\ \/ 以及未知转义都按字面字符处理 */
                c = *p;
                break;
            }
            p++;
        } else {
            c = *p++;
        }

        if (i + 1 < outlen)
            out[i++] = c;
    }

    /*
     * 没有遇到结束引号说明文件被截断或损坏。
     * 此时返回失败并清空输出，避免把半截字符串当成完整值。
     */
    if (*p != '"') {
        out[0] = '\0';
        return -1;
    }

    out[i] = '\0';
    return 0;
}
