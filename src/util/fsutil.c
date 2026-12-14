/*
 * fsutil.c - 文件系统探测工具实现
 */
#include "fsutil.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common.h"

enum km_exists km_path_exists(const char *path)
{
    struct stat st;

    if (!path)
        return KM_PATH_MISSING;
    return (stat(path, &st) == 0) ? KM_PATH_EXISTS : KM_PATH_MISSING;
}

int km_path_is_dir(const char *path)
{
    struct stat st;

    if (!path)
        return 0;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

int km_path_readable(const char *path, int *readable, int *err)
{
    if (!path || !readable)
        return -1;

    *readable = 0;
    if (err)
        *err = 0;

    if (access(path, R_OK) == 0) {
        *readable = 1;
        return 0;
    }

    if (err)
        *err = errno;
    return 0;
}

int km_is_permission_error(int err)
{
    return err == EACCES || err == EPERM;
}

int km_read_small_file(const char *path, char *buf, size_t cap,
                       size_t *out_len, int *truncated)
{
    FILE *fp;
    size_t n;

    if (!path || !buf || cap == 0)
        return -1;

    if (out_len)
        *out_len = 0;
    if (truncated)
        *truncated = 0;

    fp = fopen(path, "r");
    if (!fp)
        return -errno;

    n = fread(buf, 1, cap - 1, fp);
    buf[n] = '\0';

    if (ferror(fp)) {
        int e = errno ? errno : EIO;
        fclose(fp);
        return -e;
    }

    /* 精确判断是否还有剩余内容：fread 填满缓冲区时 feof 尚未置位 */
    if (truncated && fgetc(fp) != EOF)
        *truncated = 1;
    if (out_len)
        *out_len = n;

    fclose(fp);
    return 0;
}

int km_foreach_line(const char *path, km_line_cb cb, void *ctx)
{
    FILE *fp;
    char line[4096];
    int rc = 0;

    if (!path || !cb)
        return -1;

    fp = fopen(path, "r");
    if (!fp)
        return -errno;

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        /* 超长行分片读取时，仅处理已读部分，避免无限增长 */
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';

        rc = cb(line, ctx);
        if (rc != 0)
            break;
    }

    if (rc == 0 && ferror(fp))
        rc = -EIO;

    fclose(fp);
    return rc;
}

int km_kallsyms_has_symbol(const char *name, int *out_found)
{
    FILE *fp;
    char line[4096];

    if (!name || !out_found)
        return -1;

    *out_found = 0;

    fp = fopen("/proc/kallsyms", "r");
    if (!fp)
        return -errno;

    /*
     * 行格式：<addr> <type> <name> [<module>]
     * 跳掉前两段，只取第 3 段比较；不做地址解析（kptr_restrict 下地址为 0
     * 但符号名仍然可读，这正是能力探测需要的信息）。
     *
     * 用 sscanf 而不是手写指针切分：手写切分容易在"多空白 / 行尾"上出错，
     * 且一旦读错字段，探测结论就会静默错误。
     */
    while (fgets(line, sizeof(line), fp) != NULL) {
        char sym[256];

        if (sscanf(line, "%*s %*s %255s", sym) == 1 &&
            strcmp(sym, name) == 0) {
            *out_found = 1;
            break;
        }
    }

    if (ferror(fp)) {
        fclose(fp);
        return -EIO;
    }

    fclose(fp);
    return 0;
}

int km_fs_mounted(const char *mounts_path, const char *fstype)
{
    FILE *fp;
    char line[4096];    int found = 0;
    size_t typelen;

    if (!mounts_path || !fstype)
        return 0;

    typelen = strlen(fstype);

    fp = fopen(mounts_path, "r");
    if (!fp)
        return 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        /*
         * /proc/mounts 行格式：<dev> <mnt> <fstype> <opts> <dump> <pass>
         * fstype 是第三个以空白分隔的字段。
         */
        char *save = NULL;
        char *tok;
        int idx = 0;

        for (tok = strtok_r(line, " \t\n", &save); tok != NULL;
             tok = strtok_r(NULL, " \t\n", &save)) {
            if (idx == 2) {
                if (strncmp(tok, fstype, typelen) == 0 && tok[typelen] == '\0')
                    found = 1;
                break;
            }
            idx++;
        }

        if (found)
            break;
    }

    fclose(fp);
    return found;
}

int km_ensure_parent_dir(const char *path)
{
    char tmp[1024];
    size_t len;
    char *p;

    if (!path)
        return 0;

    len = km_strlcpy(tmp, path, sizeof(tmp));
    if (len >= sizeof(tmp))
        return -1;

    for (p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    return 0;
}

int km_write_text_file(const char *path, const char *text)
{
    FILE *fp;
    int rc = 0;

    if (!path || !text)
        return -1;

    fp = fopen(path, "w");
    if (!fp)
        return -1;

    if (fputs(text, fp) == EOF) {
        /* 先保存 errno：fclose 可能覆盖它 */
        int saved = errno;

        fclose(fp);
        errno = saved;
        return -1;
    }

    if (fclose(fp) != 0)
        rc = -1;

    return rc;
}
