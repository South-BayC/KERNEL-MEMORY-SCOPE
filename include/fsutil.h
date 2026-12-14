/*
 * fsutil.h - 文件系统探测工具（只读）
 *
 * 设计依据：设计文档 §7.1（能力探测内容）、§19.3（默认只读观测）
 */
#ifndef KMSCOPE_FSUTIL_H
#define KMSCOPE_FSUTIL_H

#include <stddef.h>
#include <stdint.h>

enum km_exists {
    KM_PATH_MISSING = 0,   /* 不存在 */
    KM_PATH_EXISTS = 1     /* 存在 */
};

/* 路径是否存在（stat 成功） */
enum km_exists km_path_exists(const char *path);

/* 路径是否存在且为目录 */
int km_path_is_dir(const char *path);

/* 路径是否可读（access R_OK）；不存在返回 0 并写 err */
int km_path_readable(const char *path, int *readable, int *err);

/* 判断最近一次失败是否权限问题 */
int km_is_permission_error(int err);

/*
 * 读取整个小文件到缓冲区（最多 cap-1 字节 + NUL）。
 * 返回 KM_OK；大小超限时按 cap-1 截断（仍返回 KM_OK，*truncated 置 1）。
 */
int km_read_small_file(const char *path, char *buf, size_t cap,
                       size_t *out_len, int *truncated);

/*
 * 逐行读取文件并回调；自动去除行尾 \r\n。
 * 读取失败返回负错误码，回调返回非 0 时提前结束并返回该值。
 */
typedef int (*km_line_cb)(char *line, void *ctx);
int km_foreach_line(const char *path, km_line_cb cb, void *ctx);

/* 分析 /proc/mounts 风格的挂载表，判断某个文件系统类型是否已挂载 */
int km_fs_mounted(const char *mounts_path, const char *fstype);

/*
 * 确保文件的父目录存在（逐级 mkdir，已存在不算错误）。
 * 返回 0 成功，-1 失败（errno 保留）。
 */
int km_ensure_parent_dir(const char *path);

/*
 * 将文本覆盖写入文件。
 * 返回 0 成功，-1 失败（errno 保留；调用方可据此输出可读错误）。
 */
int km_write_text_file(const char *path, const char *text);

/*
 * 在 /proc/kallsyms 中查找某个符号名是否存在（只读、不建表）。
 *
 * 为什么不用 ksymtab_load：
 *   能力探测只需要"符号在不在这份名单里"，完整建表约 12 MB（§19.1）。
 *   这里逐行比对名称，内存恒定。
 *
 * 参数：
 *   name : 精确符号名（如 "__alloc_pages_noprof"）
 *   out_found : 置 1/0
 * 返回 0 表示探测过程正常完成（无论找到与否）；
 *   负值表示无法读取 kallsyms，此时 out_found 无意义。
 */
int km_kallsyms_has_symbol(const char *name, int *out_found);

#endif /* KMSCOPE_FSUTIL_H */
