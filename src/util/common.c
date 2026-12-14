/*
 * common.c - 公共工具实现
 */
#include "common.h"

#include <string.h>
#include <time.h>

const char *km_status_name(enum km_status status)
{
    switch (status) {
    case KM_STATUS_AVAILABLE:
        return "AVAILABLE";
    case KM_STATUS_UNAVAILABLE:
        return "UNAVAILABLE";
    case KM_STATUS_DEGRADED:
        return "DEGRADED";
    case KM_STATUS_FAILED:
        return "FAILED";
    case KM_STATUS_UNKNOWN:
    default:
        return "UNKNOWN";
    }
}

const char *km_error_name(int err)
{
    switch (err) {
    case KM_OK:
        return "OK";
    case KM_ERR_FAIL:
        return "FAIL";
    case KM_ERR_INVALID_ARG:
        return "INVALID_ARG";
    case KM_ERR_NOMEM:
        return "NOMEM";
    case KM_ERR_IO:
        return "IO";
    case KM_ERR_PARSE:
        return "PARSE";
    case KM_ERR_UNSUPPORTED:
        return "UNSUPPORTED";
    case KM_ERR_PERMISSION:
        return "PERMISSION";
    default:
        return "UNKNOWN_ERROR";
    }
}

uint64_t km_monotonic_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void km_utc_now_iso8601(char *buf, size_t len)
{
    time_t now;
    struct tm tm_utc;

    if (!buf || len == 0)
        return;

    now = time(NULL);
    if (now == (time_t)-1 || gmtime_r(&now, &tm_utc) == NULL) {
        km_strlcpy(buf, "unknown", len);
        return;
    }
    if (strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0)
        km_strlcpy(buf, "unknown", len);
}

size_t km_strlcpy(char *dst, const char *src, size_t dstsize)
{
    size_t srclen;
    size_t n;

    if (!src)
        src = "";
    srclen = strlen(src);

    if (dst && dstsize > 0) {
        n = (srclen < dstsize - 1) ? srclen : dstsize - 1;
        memcpy(dst, src, n);
        dst[n] = '\0';
    }
    return srclen;
}

const char *km_errno_text(int err)
{
    return strerror(err);
}

void km_trim(char *s)
{
    size_t len;
    size_t start = 0;

    if (!s)
        return;

    len = strlen(s);
    while (len > 0) {
        char c = s[len - 1];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            break;
        s[--len] = '\0';
    }

    while (s[start] == ' ' || s[start] == '\t')
        start++;

    if (start > 0)
        memmove(s, s + start, len - start + 1);
}

void km_utf8_trim_incomplete(char *s)
{
    size_t len;
    size_t i;
    unsigned char lead;
    size_t need;

    if (!s)
        return;

    len = strlen(s);
    if (len == 0)
        return;

    /* 跳过末尾的续字节，定位最后一个字符的首字节 */
    i = len;
    while (i > 0 && ((unsigned char)s[i - 1] & 0xC0) == 0x80)
        i--;
    if (i == 0)
        return; /* 整个串都是续字节：不是合法 UTF-8，交给上层处理 */

    lead = (unsigned char)s[i - 1];
    if (lead < 0x80)
        return; /* ASCII 结尾，完整 */
    if ((lead & 0xE0) == 0xC0)
        need = 2;
    else if ((lead & 0xF0) == 0xE0)
        need = 3;
    else if ((lead & 0xF8) == 0xF0)
        need = 4;
    else {
        /* 非法首字节（孤立的 0x80-0xBF 或 0xF8-0xFF） */
        s[i - 1] = '\0';
        return;
    }

    if (len - (i - 1) < need)
        s[i - 1] = '\0'; /* 末字符被截断，去掉它 */
}
