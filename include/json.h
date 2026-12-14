/*
 * json.h - 最小 JSON 解析器（只读，用于配置文件与会话文件）
 *
 * 设计依据：设计文档 V1.1 §18.2（配置文件）、§18.3（会话内容）
 *
 * 为什么自己写而不用第三方库
 * ========================
 * 1. 本项目零外部依赖是刻意选择：一个内核诊断工具不应为了读一个配置
 *    文件就引入 cJSON/jansson 这类库，增加目标设备上的部署负担。
 * 2. 我们只需要「读」，不需要「写」——写入已经在 report_json.c 里
 *    用 strbuf 直接拼接完成，那条路径更可控（能精确控制键序与缩进）。
 * 3. 需求范围明确：解析配置与会话文件，不需要处理超大文档或流式解析。
 *
 * 内存模型（关键设计）
 * ==================
 * 所有节点与字符串都从同一个 arena 一次性分配，json_destroy() 一次释放。
 *
 * 为什么这样设计：
 *   树形结构的 free 很容易漏掉某个分支，而漏掉一次就是内存泄漏。
 *   会话文件会被反复解析（report/analyze 每次都读），
 *   任何泄漏都会累积。用 arena 就没有这个问题——释放是 O(1) 且不可能漏。
 *
 * 局限（必须声明）
 * ==============
 * 不支持：注释（JSON 标准不允许）、NaN/Infinity、重复键的检测
 *         （重复键时后者覆盖前者，与多数实现一致）。
 * 深度限制 KM_JSON_MAX_DEPTH，防止恶意/损坏文件导致栈溢出。
 */
#ifndef KMSCOPE_JSON_H
#define KMSCOPE_JSON_H

#include <stddef.h>
#include <stdint.h>

/* 最大嵌套深度。防御恶意或损坏文件导致递归过深。 */
#define KM_JSON_MAX_DEPTH 64

/* 节点类型 */
enum json_type {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
};

struct json_node;

/* 对象成员（键值对）。用单向链表，保持插入顺序。 */
struct json_member {
    char *key;
    struct json_node *value;
    struct json_member *next;
};

/* 数组元素。用单向链表。 */
struct json_element {
    struct json_node *value;
    struct json_element *next;
};

struct json_node {
    enum json_type type;
    union {
        int boolean;
        double number;
        char *string;
        struct {
            struct json_member *head;
            struct json_member *tail;
            size_t count;
        } object;
        struct {
            struct json_element *head;
            struct json_element *tail;
            size_t count;
        } array;
    } u;
};

/*
 * 解析上下文。
 *
 * 调用方持有这个结构，用完调 json_destroy。
 * 内部指针不应被调用方直接访问。
 */
struct json_doc {
    struct json_node *root;
    /* arena：所有节点与字符串从这里分配，destroy 时统一释放 */
    void *arena_blocks;
    /*
     * 失败原因。指向静态字符串字面量（不是 arena 内），
     * 因此生命周期与程序相同，调用方无需复制即可长期持有。
     */
    const char *error;
    size_t error_pos;  /* 出错字节偏移 */
    size_t error_line; /* 出错行号（1 起） */
};

/*
 * 从字符串解析。返回 0 成功，负值失败。
 *
 * 失败时 doc->error / error_pos / error_line 给出可定位的原因。
 * 无论成功失败，都必须调用 json_destroy 释放 doc 内部资源。
 */
int json_parse(struct json_doc *doc, const char *text, size_t len);

/* 从文件解析。返回 0 成功。文件读取失败也返回负值。 */
int json_parse_file(struct json_doc *doc, const char *path);

/* 释放文档全部资源。可对未初始化的 doc 安全调用（需先 memset 0）。 */
void json_destroy(struct json_doc *doc);

/* 错误描述，成功时返回 NULL。指向静态字符串，可直接打印。 */
const char *json_error(const struct json_doc *doc);

/* 出错字节偏移与行号（1 起）。成功时均为 0。 */
size_t json_error_pos(const struct json_doc *doc);
size_t json_error_line(const struct json_doc *doc);

/* ---- 访问接口 ---- */

/* 根节点。解析失败时返回 NULL。 */
const struct json_node *json_root(const struct json_doc *doc);

/* 按类型取值；类型不匹配返回默认值 */
enum json_type json_type_of(const struct json_node *n);
int json_is_null(const struct json_node *n);
int json_bool(const struct json_node *n, int def);
double json_number(const struct json_node *n, double def);
const char *json_string(const struct json_node *n, const char *def);

/*
 * 取整数值。
 * 注意：JSON 只有 double，所有整数都是 double 存储。
 * 超出 int64 精确表示范围（2^53）时返回 def，避免静默截断。
 */
int64_t json_int(const struct json_node *n, int64_t def);
uint64_t json_uint(const struct json_node *n, uint64_t def);

/* 取 bool，接受 true/false 与 0/1（后者兼容手写配置） */
int json_bool_lenient(const struct json_node *n, int def);

/* 按路径取子节点。path 形如 "collector.enable_heap"（用 . 分隔）。
 * 中途任一层缺失返回 NULL。 */
const struct json_node *json_get(const struct json_node *n, const char *path);

/* 取对象成员（只取直接子级） */
const struct json_node *json_member(const struct json_node *obj,
                                    const char *key);

/* 数组遍历 */
size_t json_array_size(const struct json_node *arr);
const struct json_node *json_array_at(const struct json_node *arr, size_t idx);

/* 对象成员遍历（供「检查未知字段」使用） */
size_t json_object_size(const struct json_node *obj);
const struct json_member *json_object_first(const struct json_node *obj);

#endif /* KMSCOPE_JSON_H */
