/*
 * json.c - 最小 JSON 解析器实现
 *
 * 设计依据：设计文档 V1.1 §18.2、§18.3
 * 设计说明见 include/json.h
 *
 * 实现要点
 * ========
 * 1. arena 分配：所有节点与字符串来自同一组大块内存，destroy 一次释放。
 * 2. 递归下降解析：JSON 语法是 LL(1)，不需要回溯。
 * 3. 严格遵循 RFC 8259：不接受尾逗号、单引号、注释、NaN/Infinity。
 *    宽松解析会让配置文件里的笔误变成静默的行为差异。
 * 4. 深度限制 + 长度检查，防止损坏文件导致栈溢出或越界。
 */
#include "json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* arena 块大小。配置/会话文件通常几 KB 到几 MB，64KB 块合适。 */
#define KM_JSON_ARENA_BLOCK (64u * 1024)

/* 单个 arena 块 */
struct arena_block {
    struct arena_block *next;
    size_t used;
    size_t cap;
    /* 数据紧跟在结构体之后 */
};

/* 解析器状态 */
struct parser {
    const char *text;
    size_t len;
    size_t pos;

    struct json_doc *doc;
    int depth;      /* 当前嵌套深度 */
    int failed;
};

/* ------------------------------------------------------------------ */
/* arena                                                              */
/* ------------------------------------------------------------------ */

static void *arena_alloc(struct json_doc *doc, size_t size)
{
    struct arena_block *b;
    size_t need;

    if (!doc || size == 0)
        return NULL;

    /* 8 字节对齐，保证 double / 指针访问安全 */
    size = (size + 7u) & ~(size_t)7u;

    b = (struct arena_block *)doc->arena_blocks;
    if (!b || b->used + size > b->cap) {
        size_t cap = size > KM_JSON_ARENA_BLOCK ? size : KM_JSON_ARENA_BLOCK;
        struct arena_block *nb = malloc(sizeof(*nb) + cap);

        if (!nb)
            return NULL;
        nb->next = (struct arena_block *)doc->arena_blocks;
        nb->used = 0;
        nb->cap = cap;
        doc->arena_blocks = nb;
        b = nb;
    }

    need = b->used;
    b->used += size;
    return (char *)(b + 1) + need;
}

/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* 错误与字符工具                                                      */
/* ------------------------------------------------------------------ */

/* 计算 pos 所在行号（1 起）。只在出错时调用，O(n) 可接受。 */
static size_t line_of(const char *text, size_t pos)
{
    size_t i;
    size_t line = 1;

    for (i = 0; i < pos && text[i]; i++) {
        if (text[i] == '\n')
            line++;
    }
    return line;
}

static int fail(struct parser *p, const char *msg)
{
    if (!p->failed) {
        p->failed = 1;
        p->doc->error = (char *)msg;
        p->doc->error_pos = p->pos;
        p->doc->error_line = line_of(p->text, p->pos);
    }
    return -1;
}

static int at_end(const struct parser *p)
{
    return p->pos >= p->len;
}

static char peek(const struct parser *p)
{
    return at_end(p) ? '\0' : p->text[p->pos];
}

/* 跳过空白。JSON 只认这四种。 */
static void skip_ws(struct parser *p)
{
    while (!at_end(p)) {
        char c = p->text[p->pos];

        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            p->pos++;
        else
            break;
    }
}

/* ------------------------------------------------------------------ */
/* 节点构造                                                            */
/* ------------------------------------------------------------------ */

static struct json_node *node_new(struct parser *p, enum json_type type)
{
    struct json_node *n = arena_alloc(p->doc, sizeof(*n));

    if (!n) {
        fail(p, "内存不足（arena 分配失败）");
        return NULL;
    }
    memset(n, 0, sizeof(*n));
    n->type = type;
    return n;
}

/* 追加对象成员。保持插入顺序，便于报告按原序输出。 */
static int object_add(struct parser *p, struct json_node *obj, char *key,
                      struct json_node *value)
{
    struct json_member *m = arena_alloc(p->doc, sizeof(*m));

    if (!m) {
        fail(p, "内存不足（对象成员分配失败）");
        return -1;
    }
    m->key = key;
    m->value = value;
    m->next = NULL;

    if (obj->u.object.tail)
        obj->u.object.tail->next = m;
    else
        obj->u.object.head = m;
    obj->u.object.tail = m;
    obj->u.object.count++;
    return 0;
}

static int array_add(struct parser *p, struct json_node *arr,
                     struct json_node *value)
{
    struct json_element *e = arena_alloc(p->doc, sizeof(*e));

    if (!e) {
        fail(p, "内存不足（数组元素分配失败）");
        return -1;
    }
    e->value = value;
    e->next = NULL;

    if (arr->u.array.tail)
        arr->u.array.tail->next = e;
    else
        arr->u.array.head = e;
    arr->u.array.tail = e;
    arr->u.array.count++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* 值解析                                                              */
/* ------------------------------------------------------------------ */

static struct json_node *parse_value(struct parser *p);

/*
 * 解析字符串（p->pos 指向开引号）。
 *
 * 必须处理转义与 \uXXXX。UTF-16 代理对也要处理，
 * 否则 emoji 或非 BMP 字符会被错误截断——
 * 会话文件里可能包含用户自定义的路径或备注。
 */
static char *parse_string_raw(struct parser *p)
{
    size_t start;
    char *out;
    size_t written = 0;
    size_t cap;

    if (peek(p) != '"') {
        fail(p, "期望字符串起始的双引号");
        return NULL;
    }
    p->pos++;

    /*
     * 先扫描到闭合引号确定长度上限。
     * 用「输入长度」作上界是安全的：转义序列只会让输出更短。
     */
    start = p->pos;
    {
        size_t i = start;
        int closed = 0;

        while (i < p->len) {
            if (p->text[i] == '\\') {
                i += 2;
                continue;
            }
            if (p->text[i] == '"') {
                closed = 1;
                break;
            }
            if (p->text[i] == '\n') {
                /* JSON 不允许字符串内出现裸换行 */
                p->pos = i;
                fail(p, "字符串中出现未转义的换行");
                return NULL;
            }
            i++;
        }
        if (!closed) {
            p->pos = start;
            fail(p, "字符串未闭合");
            return NULL;
        }
        cap = i - start + 1;
    }

    out = arena_alloc(p->doc, cap);
    if (!out) {
        fail(p, "内存不足（字符串分配失败）");
        return NULL;
    }

    while (!at_end(p)) {
        char c = p->text[p->pos];

        if (c == '"') {
            p->pos++;
            out[written] = '\0';
            return out;
        }

        if (c != '\\') {
            out[written++] = c;
            p->pos++;
            continue;
        }

        /* 转义 */
        p->pos++;
        if (at_end(p)) {
            fail(p, "转义序列不完整");
            return NULL;
        }

        switch (p->text[p->pos]) {
        case '"':
            out[written++] = '"';
            p->pos++;
            break;
        case '\\':
            out[written++] = '\\';
            p->pos++;
            break;
        case '/':
            out[written++] = '/';
            p->pos++;
            break;
        case 'b':
            out[written++] = '\b';
            p->pos++;
            break;
        case 'f':
            out[written++] = '\f';
            p->pos++;
            break;
        case 'n':
            out[written++] = '\n';
            p->pos++;
            break;
        case 'r':
            out[written++] = '\r';
            p->pos++;
            break;
        case 't':
            out[written++] = '\t';
            p->pos++;
            break;
        case 'u': {
            /*
             * \uXXXX。需要处理 UTF-16 代理对：
             *   高位 D800-DBFF 必须后跟低位 DC00-DFFF，
             *   合成为 U+10000 以上的码点。
             */
            unsigned cp = 0;
            int k;

            p->pos++; /* 跳过 'u' */
            for (k = 0; k < 4; k++) {
                char h;

                if (at_end(p) || p->pos >= p->len) {
                    fail(p, "\\u 转义长度不足");
                    return NULL;
                }
                h = p->text[p->pos++];
                cp <<= 4;
                if (h >= '0' && h <= '9')
                    cp |= (unsigned)(h - '0');
                else if (h >= 'a' && h <= 'f')
                    cp |= (unsigned)(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F')
                    cp |= (unsigned)(h - 'A' + 10);
                else {
                    fail(p, "\\u 转义含非法十六进制字符");
                    return NULL;
                }
            }

            /* 代理对处理 */
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                unsigned lo = 0;

                if (p->pos + 1 < p->len && p->text[p->pos] == '\\' &&
                    p->text[p->pos + 1] == 'u') {
                    p->pos += 2;
                    for (k = 0; k < 4; k++) {
                        char h;

                        if (p->pos >= p->len) {
                            fail(p, "代理对低位不完整");
                            return NULL;
                        }
                        h = p->text[p->pos++];
                        lo <<= 4;
                        if (h >= '0' && h <= '9')
                            lo |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f')
                            lo |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F')
                            lo |= (unsigned)(h - 'A' + 10);
                        else {
                            fail(p, "代理对低位含非法字符");
                            return NULL;
                        }
                    }
                    if (lo < 0xDC00 || lo > 0xDFFF) {
                        fail(p, "代理对低位超出范围");
                        return NULL;
                    }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else {
                    fail(p, "代理对高位缺少低位");
                    return NULL;
                }
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                fail(p, "出现孤立的代理对低位");
                return NULL;
            }

            /* UTF-8 编码 */
            if (cp < 0x80) {
                out[written++] = (char)cp;
            } else if (cp < 0x800) {
                out[written++] = (char)(0xC0 | (cp >> 6));
                out[written++] = (char)(0x80 | (cp & 0x3F));
            } else if (cp < 0x10000) {
                out[written++] = (char)(0xE0 | (cp >> 12));
                out[written++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                out[written++] = (char)(0x80 | (cp & 0x3F));
            } else {
                out[written++] = (char)(0xF0 | (cp >> 18));
                out[written++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                out[written++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                out[written++] = (char)(0x80 | (cp & 0x3F));
            }
            break;
        }
        default:
            fail(p, "未知的转义字符");
            return NULL;
        }
    }

    fail(p, "字符串未闭合（到达输入末尾）");
    return NULL;
}

static struct json_node *parse_number(struct parser *p)
{
    size_t start = p->pos;
    struct json_node *n;
    char buf[64];
    size_t n_len;

    /* 按 RFC 8259 的 number 文法扫描 */
    if (peek(p) == '-')
        p->pos++;
    if (at_end(p)) {
        fail(p, "数字不完整（缺少整数部分）");
        return NULL;
    }
    /* 整数部分：0 或 [1-9][0-9]* */
    if (peek(p) == '0') {
        p->pos++;
    } else if (peek(p) >= '1' && peek(p) <= '9') {
        while (!at_end(p) && peek(p) >= '0' && peek(p) <= '9')
            p->pos++;
    } else {
        fail(p, "数字格式非法（整数部分）");
        return NULL;
    }
    /* 小数部分 */
    if (!at_end(p) && peek(p) == '.') {
        p->pos++;
        if (at_end(p) || peek(p) < '0' || peek(p) > '9') {
            fail(p, "数字格式非法（小数点后缺少数字）");
            return NULL;
        }
        while (!at_end(p) && peek(p) >= '0' && peek(p) <= '9')
            p->pos++;
    }
    /* 指数部分 */
    if (!at_end(p) && (peek(p) == 'e' || peek(p) == 'E')) {
        p->pos++;
        if (!at_end(p) && (peek(p) == '+' || peek(p) == '-'))
            p->pos++;
        if (at_end(p) || peek(p) < '0' || peek(p) > '9') {
            fail(p, "数字格式非法（指数缺少数字）");
            return NULL;
        }
        while (!at_end(p) && peek(p) >= '0' && peek(p) <= '9')
            p->pos++;
    }

    n_len = p->pos - start;
    if (n_len >= sizeof(buf)) {
        fail(p, "数字字面量过长");
        return NULL;
    }
    memcpy(buf, p->text + start, n_len);
    buf[n_len] = '\0';

    n = node_new(p, JSON_NUMBER);
    if (!n)
        return NULL;

    errno = 0;
    n->u.number = strtod(buf, NULL);
    if (errno == ERANGE) {
        fail(p, "数字超出 double 表示范围");
        return NULL;
    }

    /*
     * 拒绝 NaN / Inf：RFC 8259 不允许，且它们会污染后续计算
     * （NaN 参与任何比较都是 false，会导致阈值判断静默失效）。
     */
    if (!(n->u.number == n->u.number) ||
        n->u.number > 1e308 || n->u.number < -1e308) {
        fail(p, "数字不是有限值");
        return NULL;
    }

    return n;
}

static struct json_node *parse_literal(struct parser *p)
{
    static const struct {
        const char *word;
        int is_null;
        int bool_val;
    } lits[] = {
        { "true", 0, 1 },
        { "false", 0, 0 },
        { "null", 1, 0 },
    };
    size_t i;

    for (i = 0; i < sizeof(lits) / sizeof(lits[0]); i++) {
        size_t wl = strlen(lits[i].word);

        if (p->pos + wl <= p->len &&
            memcmp(p->text + p->pos, lits[i].word, wl) == 0) {
            struct json_node *n;

            p->pos += wl;
            if (lits[i].is_null)
                return node_new(p, JSON_NULL);

            n = node_new(p, JSON_BOOL);
            if (n)
                n->u.boolean = lits[i].bool_val;
            return n;
        }
    }

    /* 明确拒绝 NaN / Infinity（某些实现会接受） */
    if (p->pos + 3 <= p->len &&
        (memcmp(p->text + p->pos, "NaN", 3) == 0 ||
         memcmp(p->text + p->pos, "nan", 3) == 0)) {
        fail(p, "不接受 NaN（JSON 标准不允许）");
        return NULL;
    }
    if (p->pos + 8 <= p->len &&
        memcmp(p->text + p->pos, "Infinity", 8) == 0) {
        fail(p, "不接受 Infinity（JSON 标准不允许）");
        return NULL;
    }

    fail(p, "无法识别的字面量（期望 true/false/null/数字/字符串）");
    return NULL;
}

static struct json_node *parse_array(struct parser *p)
{
    struct json_node *arr;

    if (p->depth >= KM_JSON_MAX_DEPTH) {
        fail(p, "嵌套层数超过上限（可能是损坏的文件）");
        return NULL;
    }

    arr = node_new(p, JSON_ARRAY);
    if (!arr)
        return NULL;

    p->pos++; /* '[' */
    p->depth++;

    skip_ws(p);
    if (!at_end(p) && peek(p) == ']') {
        p->pos++;
        p->depth--;
        return arr;
    }

    for (;;) {
        struct json_node *v;

        skip_ws(p);
        v = parse_value(p);
        if (!v) {
            p->depth--;
            return NULL;
        }
        if (array_add(p, arr, v) != 0) {
            p->depth--;
            return NULL;
        }

        skip_ws(p);
        if (at_end(p)) {
            p->depth--;
            fail(p, "数组未闭合");
            return NULL;
        }
        if (peek(p) == ',') {
            p->pos++;
            continue;
        }
        if (peek(p) == ']') {
            p->pos++;
            p->depth--;
            return arr;
        }
        p->depth--;
        fail(p, "数组中出现意外字符（期望 , 或 ]）");
        return NULL;
    }
}

static struct json_node *parse_object(struct parser *p)
{
    struct json_node *obj;

    if (p->depth >= KM_JSON_MAX_DEPTH) {
        fail(p, "嵌套层数超过上限（可能是损坏的文件）");
        return NULL;
    }

    obj = node_new(p, JSON_OBJECT);
    if (!obj)
        return NULL;

    p->pos++; /* '{' */
    p->depth++;

    skip_ws(p);
    if (!at_end(p) && peek(p) == '}') {
        p->pos++;
        p->depth--;
        return obj;
    }

    for (;;) {
        char *key;
        struct json_node *v;

        skip_ws(p);
        if (at_end(p) || peek(p) != '"') {
            p->depth--;
            fail(p, "对象键必须是字符串");
            return NULL;
        }
        key = parse_string_raw(p);
        if (!key) {
            p->depth--;
            return NULL;
        }

        skip_ws(p);
        if (at_end(p) || peek(p) != ':') {
            p->depth--;
            fail(p, "对象键后缺少冒号");
            return NULL;
        }
        p->pos++;

        skip_ws(p);
        v = parse_value(p);
        if (!v) {
            p->depth--;
            return NULL;
        }
        if (object_add(p, obj, key, v) != 0) {
            p->depth--;
            return NULL;
        }

        skip_ws(p);
        if (at_end(p)) {
            p->depth--;
            fail(p, "对象未闭合");
            return NULL;
        }
        if (peek(p) == ',') {
            p->pos++;
            continue;
        }
        if (peek(p) == '}') {
            p->pos++;
            p->depth--;
            return obj;
        }
        p->depth--;
        fail(p, "对象中出现意外字符（期望 , 或 }）");
        return NULL;
    }
}

static struct json_node *parse_value(struct parser *p)
{
    char c;

    if (p->failed)
        return NULL;

    skip_ws(p);
    if (at_end(p)) {
        fail(p, "输入意外结束（期望一个值）");
        return NULL;
    }

    c = peek(p);

    switch (c) {
    case '{':
        return parse_object(p);
    case '[':
        return parse_array(p);
    case '"': {
        char *s = parse_string_raw(p);
        struct json_node *n;

        if (!s)
            return NULL;
        n = node_new(p, JSON_STRING);
        if (!n)
            return NULL;
        n->u.string = s;
        return n;
    }
    default:
        if (c == '-' || (c >= '0' && c <= '9'))
            return parse_number(p);
        return parse_literal(p);
    }
}

/* ------------------------------------------------------------------ */
/* 公开接口                                                            */
/* ------------------------------------------------------------------ */

int json_parse(struct json_doc *doc, const char *text, size_t len)
{
    struct parser p;

    if (!doc)
        return -1;

    memset(doc, 0, sizeof(*doc));

    if (!text) {
        doc->error = (char *)"输入为空";
        return -1;
    }

    memset(&p, 0, sizeof(p));
    p.text = text;
    p.len = len;
    p.doc = doc;

    doc->root = parse_value(&p);
    if (!doc->root)
        return -1;

    /* 根之后只允许空白 */
    skip_ws(&p);
    if (!at_end(&p)) {
        fail(&p, "JSON 根值之后存在多余内容");
        return -1;
    }

    return 0;
}

int json_parse_file(struct json_doc *doc, const char *path)
{
    char *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    FILE *fp;
    int rc;

    if (!doc || !path)
        return -1;

    memset(doc, 0, sizeof(*doc));

    fp = fopen(path, "rb");
    if (!fp) {
        /*
         * 错误信息放在 arena 里会让 doc 的释放路径变复杂，
         * 这里改用一个静态字符串——它只需要活到调用方报告错误为止。
         */
        doc->error = (char *)"无法打开文件";
        return -1;
    }

    /* 逐块读取，不预设文件大小 */
    for (;;) {
        size_t n;

        if (len + 4096 + 1 > cap) {
            size_t ncap = cap ? cap * 2 : 16384;
            char *nb;

            if (ncap < len + 4097)
                ncap = len + 4097;
            nb = realloc(buf, ncap);
            if (!nb) {
                free(buf);
                fclose(fp);
                doc->error = (char *)"内存不足（读取文件）";
                return -1;
            }
            buf = nb;
            cap = ncap;
        }

        n = fread(buf + len, 1, 4096, fp);
        len += n;
        if (n < 4096) {
            if (ferror(fp)) {
                free(buf);
                fclose(fp);
                doc->error = (char *)"读取文件失败";
                return -1;
            }
            break;
        }
    }
    fclose(fp);

    buf[len] = '\0';
    rc = json_parse(doc, buf, len);
    free(buf);
    return rc;
}

void json_destroy(struct json_doc *doc)
{
    struct arena_block *b;

    if (!doc)
        return;

    b = (struct arena_block *)doc->arena_blocks;
    while (b) {
        struct arena_block *next = b->next;

        free(b);
        b = next;
    }

    memset(doc, 0, sizeof(*doc));
}

const char *json_error(const struct json_doc *doc)
{
    return doc ? doc->error : NULL;
}

size_t json_error_pos(const struct json_doc *doc)
{
    return doc ? doc->error_pos : 0;
}

size_t json_error_line(const struct json_doc *doc)
{
    return doc ? doc->error_line : 0;
}

const struct json_node *json_root(const struct json_doc *doc)
{
    return doc ? doc->root : NULL;
}

enum json_type json_type_of(const struct json_node *n)
{
    return n ? n->type : JSON_NULL;
}

int json_is_null(const struct json_node *n)
{
    return !n || n->type == JSON_NULL;
}

int json_bool(const struct json_node *n, int def)
{
    if (!n || n->type != JSON_BOOL)
        return def;
    return n->u.boolean;
}

double json_number(const struct json_node *n, double def)
{
    if (!n || n->type != JSON_NUMBER)
        return def;
    return n->u.number;
}

const char *json_string(const struct json_node *n, const char *def)
{
    if (!n || n->type != JSON_STRING)
        return def;
    return n->u.string;
}

int64_t json_int(const struct json_node *n, int64_t def)
{
    double v;

    if (!n || n->type != JSON_NUMBER)
        return def;

    v = n->u.number;

    /*
     * double 只有 53 位整数精度。超出范围的整数无法精确表示，
     * 静默截断会得到错误数值——宁可返回默认值并让调用方走范围检查。
     */
    if (v >= 9007199254740992.0 || v <= -9007199254740992.0)
        return def;

    return (int64_t)v;
}

uint64_t json_uint(const struct json_node *n, uint64_t def)
{
    double v;

    if (!n || n->type != JSON_NUMBER)
        return def;

    v = n->u.number;
    if (v < 0.0 || v >= 9007199254740992.0)
        return def;

    return (uint64_t)v;
}

int json_bool_lenient(const struct json_node *n, int def)
{
    if (!n)
        return def;

    if (n->type == JSON_BOOL)
        return n->u.boolean;

    /*
     * 接受 0/1 数值：手写配置里常见。
     * 其他数值不猜，返回默认值。
     */
    if (n->type == JSON_NUMBER) {
        if (n->u.number == 0.0)
            return 0;
        if (n->u.number == 1.0)
            return 1;
    }

    return def;
}

const struct json_node *json_member(const struct json_node *obj,
                                    const char *key)
{
    const struct json_member *m;

    if (!obj || obj->type != JSON_OBJECT || !key)
        return NULL;

    for (m = obj->u.object.head; m; m = m->next) {
        if (m->key && strcmp(m->key, key) == 0)
            return m->value;
    }
    return NULL;
}

const struct json_node *json_get(const struct json_node *n, const char *path)
{
    const struct json_node *cur = n;

    if (!cur || !path || !*path)
        return cur;

    while (*path && cur) {
        const char *dot = strchr(path, '.');
        size_t seg = dot ? (size_t)(dot - path) : strlen(path);
        char keybuf[128];

        if (seg >= sizeof(keybuf))
            return NULL; /* 键过长，不可能存在于本项目的文件里 */
        memcpy(keybuf, path, seg);
        keybuf[seg] = '\0';

        cur = json_member(cur, keybuf);
        if (!cur)
            return NULL;

        path += seg;
        if (*path == '.')
            path++;
    }

    return cur;
}

size_t json_array_size(const struct json_node *arr)
{
    if (!arr || arr->type != JSON_ARRAY)
        return 0;
    return arr->u.array.count;
}

const struct json_node *json_array_at(const struct json_node *arr, size_t idx)
{
    const struct json_element *e;
    size_t i = 0;

    if (!arr || arr->type != JSON_ARRAY)
        return NULL;

    for (e = arr->u.array.head; e; e = e->next, i++) {
        if (i == idx)
            return e->value;
    }
    return NULL;
}

size_t json_object_size(const struct json_node *obj)
{
    if (!obj || obj->type != JSON_OBJECT)
        return 0;
    return obj->u.object.count;
}

const struct json_member *json_object_first(const struct json_node *obj)
{
    if (!obj || obj->type != JSON_OBJECT)
        return NULL;
    return obj->u.object.head;
}
