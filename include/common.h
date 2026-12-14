/*
 * common.h - 公共定义：状态枚举、错误码、时间与字符串工具
 *
 * 设计依据：设计文档 V1.1 §7.2（能力状态）、§17.1（数据模型原则）、§17.3（错误处理）
 */
#ifndef KMSCOPE_COMMON_H
#define KMSCOPE_COMMON_H

#include <stddef.h>
#include <stdint.h>

#define KMSCOPE_VERSION "0.1.0"
#define KMSCOPE_SCHEMA_VERSION 1

/* 能力状态：与设计文档 §7.2 一致 */
enum km_status {
    KM_STATUS_UNKNOWN = 0,   /* 无法确认 */
    KM_STATUS_AVAILABLE,     /* 已探测并通过基本验证 */
    KM_STATUS_UNAVAILABLE,   /* 明确不存在或不支持 */
    KM_STATUS_DEGRADED,      /* 可用但存在限制 */
    KM_STATUS_FAILED         /* 尝试启用时失败 */
};

/* 统一错误码：负值表示失败 */
enum km_error {
    KM_OK = 0,
    KM_ERR_FAIL = -1,
    KM_ERR_INVALID_ARG = -2,
    KM_ERR_NOMEM = -3,
    KM_ERR_IO = -4,
    KM_ERR_PARSE = -5,
    KM_ERR_UNSUPPORTED = -6,
    KM_ERR_PERMISSION = -7
};

const char *km_status_name(enum km_status status);
const char *km_error_name(int err);

/* 单调时钟纳秒，用于会话内部计时（设计文档 §14.1） */
uint64_t km_monotonic_ns(void);

/* UTC ISO8601 秒级时间戳，用于记录探测时间 */
void km_utc_now_iso8601(char *buf, size_t len);

/* 安全字符串拷贝，返回源串长度（BSD strlcpy 语义） */
size_t km_strlcpy(char *dst, const char *src, size_t dstsize);

/* errno 文本；仅用于即时格式化输出 */
const char *km_errno_text(int err);

/* 原地去除首尾空白（含 \r \n \t 空格） */
void km_trim(char *s);

/*
 * 去掉字符串末尾不完整的 UTF-8 多字节序列。
 *
 * 定长缓冲区用 vsnprintf/km_strlcpy 截断时，可能正好切开一个汉字
 * （3 字节）。这种字节串写进 JSON 后整份文件就不是合法 UTF-8，
 * json.load / jq 会直接报错。所有可能被截断的中文串在写入前都应调用它。
 */
void km_utf8_trim_incomplete(char *s);

#endif /* KMSCOPE_COMMON_H */
