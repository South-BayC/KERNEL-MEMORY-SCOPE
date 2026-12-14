/*
 * tracefs.c - tracefs 定位与 Tracepoint format 解析实现
 *
 * format 文件关键结构（Linux tracefs）：
 *   name: kmalloc
 *   ID: 1024
 *   format:
 *   	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
 *   	...
 *   	field:void * ptr;	offset:16;	size:8;	signed:0;
 *
 * 解析要求：字段名、偏移、大小、有符号属性都必须拿到（设计文档 §7.1）。
 * 解析不出的字段计入 unparsed_field_count，不静默丢弃。
 */
#include "tracefs.h"

#include "common.h"
#include "fsutil.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char *const k_default_roots[KM_TRACEFS_CANDIDATES] = {
    "/sys/kernel/tracing",
    "/sys/kernel/debug/tracing",
    "/tracing",
};

int tracefs_locate(struct tracefs_location *out)
{
    size_t i;

    if (!out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));

    /* 挂载信息仅作参考，不作为可用性判据（可能未挂载但已存在目录） */
    out->mounted = km_fs_mounted("/proc/mounts", "tracefs");

    for (i = 0; i < KM_TRACEFS_CANDIDATES; i++) {
        const char *root = k_default_roots[i];
        char events_path[320];
        DIR *d;

        if (km_path_exists(root) != KM_PATH_EXISTS)
            continue;

        snprintf(events_path, sizeof(events_path), "%s/events", root);
        d = opendir(events_path);
        if (!d)
            continue;

        out->found = 1;
        out->events_readable = 1;
        km_strlcpy(out->root, root, sizeof(out->root));
        closedir(d);
        return KM_OK;
    }

    return -KM_ERR_UNSUPPORTED;
}

int tracefs_event_exists(const char *root, const char *event)
{
    char path[512];
    struct stat st;

    if (!root || !event)
        return 0;

    if (snprintf(path, sizeof(path), "%s/events/%s", root, event) < 0)
        return 0;

    if (stat(path, &st) != 0)
        return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int tracepoint_find_field(const struct tracepoint_format *fmt, const char *name)
{
    size_t i;

    if (!fmt || !name)
        return -1;

    for (i = 0; i < fmt->field_count; i++) {
        if (strcmp(fmt->fields[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

/*
 * 解析一行 field 定义：
 *   field:void * ptr;	offset:16;	size:8;	signed:0;
 */
static int parse_field_line(const char *line, struct tracepoint_field *fld)
{
    const char *p;
    const char *semi;

    memset(fld, 0, sizeof(*fld));

    p = line;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (strncmp(p, "field:", 6) != 0)
        return -KM_ERR_PARSE;
    p += 6;

    while (*p && isspace((unsigned char)*p))
        p++;
    if (!*p)
        return -KM_ERR_PARSE;

    /* 声明部分以 ';' 结束，形如 "void * ptr" 或 "unsigned long size" */
    semi = strchr(p, ';');
    if (!semi)
        return -KM_ERR_PARSE;

    {
        char decl[KM_FIELD_TYPE_LEN * 2];
        size_t dlen = (size_t)(semi - p);
        char *name_start;

        if (dlen >= sizeof(decl))
            dlen = sizeof(decl) - 1;
        memcpy(decl, p, dlen);
        decl[dlen] = '\0';
        km_trim(decl);

        /*
         * 字段名是声明中的最后一个标识符；去掉可能紧跟的数组后缀（如 name[16]）。
         * 指针星号属于类型部分，不计入名字。
         */
        name_start = NULL;
        {
            size_t n = strlen(decl);
            size_t i = n;

            while (i > 0 && isspace((unsigned char)decl[i - 1]))
                i--;

            /* 去掉数组后缀 */
            if (i > 0 && decl[i - 1] == ']') {
                size_t j = i;

                while (j > 0 && decl[j - 1] != '[')
                    j--;
                if (j > 0) {
                    size_t k = j - 1;

                    while (k > 0 && isspace((unsigned char)decl[k - 1]))
                        k--;
                    decl[k] = '\0';
                    i = k;
                }
            }

            while (i > 0 && isspace((unsigned char)decl[i - 1]))
                i--;
            decl[i] = '\0';

            {
                size_t e = i;

                while (e > 0 && (isalnum((unsigned char)decl[e - 1]) ||
                                 decl[e - 1] == '_'))
                    e--;
                name_start = decl + e;
            }

            if (!*name_start)
                return -KM_ERR_PARSE;

            km_strlcpy(fld->name, name_start, sizeof(fld->name));

            /* 类型文本 = 去掉字段名后的剩余部分 */
            {
                size_t tlen = (size_t)(name_start - decl);

                while (tlen > 0 && isspace((unsigned char)decl[tlen - 1]))
                    tlen--;
                if (tlen >= sizeof(fld->type))
                    tlen = sizeof(fld->type) - 1;
                memcpy(fld->type, decl, tlen);
                fld->type[tlen] = '\0';
            }

            /* 指针类型标记为有符号性不适用，保持 signed 字段原值 */
        }
    }

    p = semi + 1;

    /* 解析 offset / size / signed 三段 */
    while (*p) {
        const char *key;
        const char *colon;
        char kbuf[32];
        size_t klen;
        char *end = NULL;
        unsigned long v;

        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;

        colon = strchr(p, ':');
        if (!colon)
            return -KM_ERR_PARSE;

        klen = (size_t)(colon - p);
        if (klen >= sizeof(kbuf))
            return -KM_ERR_PARSE;
        memcpy(kbuf, p, klen);
        kbuf[klen] = '\0';
        km_trim(kbuf);

        key = kbuf;
        p = colon + 1;
        while (*p && isspace((unsigned char)*p))
            p++;

        errno = 0;
        v = strtoul(p, &end, 10);
        if (end == p || errno == ERANGE)
            return -KM_ERR_PARSE;

        if (strcmp(key, "offset") == 0) {
            fld->offset = (uint32_t)v;
        } else if (strcmp(key, "size") == 0) {
            fld->size = (uint32_t)v;
        } else if (strcmp(key, "signed") == 0) {
            fld->is_signed = (v != 0);
        } else {
            /* 未知键忽略，但仍跳过其值 */
        }

        p = end;
        /* 跳过后续分号/空白 */
        while (*p && (*p == ';' || isspace((unsigned char)*p)))
            p++;
    }

    if (fld->size == 0)
        return -KM_ERR_PARSE;

    return KM_OK;
}

int tracefs_parse_format(const char *format_path, const char *event,
                         struct tracepoint_format *out, char *errbuf,
                         size_t errlen)
{
    FILE *fp;
    char line[4096];
    int in_format = 0;
    int rc = KM_OK;

    if (!format_path || !out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));
    if (event)
        km_strlcpy(out->event_name, event, sizeof(out->event_name));

    fp = fopen(format_path, "r");
    if (!fp) {
        if (errbuf)
            snprintf(errbuf, errlen, "打开 %s 失败: %s", format_path,
                     km_errno_text(errno));
        return -KM_ERR_IO;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        km_trim(line);

        if (line[0] == '\0')
            continue;

        if (!in_format) {
            if (strncmp(line, "name:", 5) == 0) {
                const char *v = line + 5;

                while (*v && isspace((unsigned char)*v))
                    v++;
                if (!event)
                    km_strlcpy(out->event_name, v, sizeof(out->event_name));
            } else if (strncmp(line, "ID:", 3) == 0) {
                const char *v = line + 3;
                char *end = NULL;
                unsigned long id;

                while (*v && isspace((unsigned char)*v))
                    v++;
                errno = 0;
                id = strtoul(v, &end, 10);
                if (end != v && errno != ERANGE)
                    out->id = (uint32_t)id;
            } else if (strncmp(line, "format:", 7) == 0) {
                in_format = 1;
            }
            continue;
        }

        if (strncmp(line, "field:", 6) == 0) {
            struct tracepoint_field fld;

            if (parse_field_line(line, &fld) != KM_OK) {
                out->unparsed_field_count++;
                continue;
            }

            if (out->field_count >= KM_MAX_FORMAT_FIELDS) {
                out->unparsed_field_count++;
                continue;
            }

            out->fields[out->field_count++] = fld;
            if (strcmp(fld.name, "common_type") == 0)
                out->has_common_type = 1;
        }
    }

    if (ferror(fp))
        rc = -KM_ERR_IO;

    fclose(fp);

    if (rc == KM_OK && !in_format) {
        if (errbuf)
            snprintf(errbuf, errlen, "%s 中未找到 format: 段", format_path);
        rc = -KM_ERR_PARSE;
    }

    if (rc == KM_OK && out->field_count == 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "%s 中未解析出任何字段", format_path);
        rc = -KM_ERR_PARSE;
    }

    return rc;
}

int tracefs_scan_events(const char *root, struct tracefs_event_index *out)
{
    DIR *dir;
    struct dirent *ent;
    char path[1024];
    int n;

    if (!root || !out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));

    n = snprintf(path, sizeof(path), "%s/events", root);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -KM_ERR_INVALID_ARG;

    dir = opendir(path);
    if (!dir)
        return -KM_ERR_IO;

    while ((ent = readdir(dir)) != NULL) {
        DIR *sub;
        struct dirent *subent;
        char subpath[1536];
        struct stat st;

        if (ent->d_name[0] == '.')
            continue;

        n = snprintf(subpath, sizeof(subpath), "%s/%s", path, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(subpath)) {
            /* 路径超长：计入诊断，不静默当作"不存在" */
            out->partial = 1;
            continue;
        }

        /*
         * events/ 目录下同时存在 header_event、header_page、enable 等普通文件，
         * 它们不是子系统，必须排除，否则会把文件误计为子系统并误报 partial。
         */
        if (stat(subpath, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;

        sub = opendir(subpath);
        if (!sub) {
            out->partial = 1;
            continue;
        }

        out->subsystem_count++;

        while ((subent = readdir(sub)) != NULL) {
            char evpath[2048];
            struct stat est;

            if (subent->d_name[0] == '.')
                continue;

            n = snprintf(evpath, sizeof(evpath), "%s/%s", subpath,
                         subent->d_name);
            if (n < 0 || (size_t)n >= sizeof(evpath)) {
                out->partial = 1;
                continue;
            }

            /* 只统计真正的事件目录（目录本身），排除 enable/filter/id/format */
            if (stat(evpath, &est) != 0)
                continue;
            if (!S_ISDIR(est.st_mode))
                continue;

            out->event_count++;
        }
        closedir(sub);
    }

    closedir(dir);
    return KM_OK;
}
