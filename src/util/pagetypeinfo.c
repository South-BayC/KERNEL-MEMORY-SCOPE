/*
 * pagetypeinfo.c - /proc/pagetypeinfo 解析实现
 *
 * 设计依据与格式说明见 include/pagetypeinfo.h。
 *
 * 解析策略
 * ========
 * 1. 先扫表头 "Free pages count per migrate type at order ..."，
 *    把其中的数字序列当作列 → Order 的映射表。
 *    这是本解析器最关键的一点：不假设 Order 从 0 连续到 N。
 * 2. 再逐行解析数据：
 *       Node <n>, zone <name>, type <type>, <v0> <v1> ...
 *    数值按列序号映射回 Order。
 * 3. 数值个数与表头列数不符的行计入 order_mismatch_count 并跳过——
 *    宁可少一条数据，也不把数值贴到错误的 Order 上。
 */
#include "pagetypeinfo.h"

#include "common.h"
#include "fsutil.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 表头最多记录的列数（与 KM_PTI_MAX_ORDERS 一致） */
#define PTI_MAX_COLUMNS KM_PTI_MAX_ORDERS

struct pti_header {
    int have;
    size_t column_count;      /* 实际解析出的列数（可能超过已记录数） */
    size_t stored_columns;    /* 实际存进 orders[] 的列数（≤ 上限） */
    uint32_t orders[PTI_MAX_COLUMNS];
    int truncated;            /* 列数超过上限，已截断 */
};

static void pti_reset(struct pagetypeinfo_snapshot *out)
{
    memset(out, 0, sizeof(*out));
}

/* 跳过行首空白 */
static const char *skip_ws(const char *p)
{
    while (*p && isspace((unsigned char)*p))
        p++;
    return p;
}

/*
 * 解析表头行：收集其中所有十进制整数作为列顺序。
 * 返回 1 表示是本行是表头，0 表示不是。
 */
static int parse_header_line(const char *line, struct pti_header *hdr)
{
    const char *p = line;
    size_t n = 0;

    /*
     * 识别特征：包含 "migrate type" 且含 "order"。
     * 不用完全相等匹配，因为内核对措辞有过调整，
     * 用两个关键词同时出现更稳。
     */
    if (!strstr(line, "migrate type") || !strstr(line, "order"))
        return 0;

    /* 从最后一个 "order" 之后开始取数字 */
    {
        const char *ord = NULL;
        const char *scan = line;

        while ((scan = strstr(scan, "order")) != NULL) {
            ord = scan;
            scan += 5;
        }
        if (!ord)
            return 0;
        p = ord + 5;
    }

    while (*p) {
        if (isdigit((unsigned char)*p)) {
            char *end = NULL;
            unsigned long v = strtoul(p, &end, 10);

            if (end == p)
                break;
            if (n < PTI_MAX_COLUMNS)
                hdr->orders[n++] = (uint32_t)v;
            else
                hdr->truncated = 1;
            /*
             * 即使超出记录上限也要继续往下数，
             * 否则 column_count 会小于数据行的实际列数，
             * 导致正确的数据行被误判为"列数不符"而全部丢弃。
             */
            hdr->column_count++;
            p = end;
        } else {
            p++;
        }
    }

    if (hdr->column_count == 0)
        return 0;

    hdr->have = 1;
    hdr->stored_columns = n;
    return 1;
}

/*
 * 解析数据行：
 *   Node <n>, zone <name>, type <type>, <v0> <v1> ...
 *
 * 成功返回 1 并填充 node/zone/type 与数值数组（按列顺序）。
 * 格式不符返回 0。
 */
static int parse_data_line(const char *line, char *node, size_t node_len,
                           char *zone, size_t zone_len, char *type,
                           size_t type_len, uint64_t *values,
                           size_t *value_count, size_t max_values)
{
    const char *p = skip_ws(line);
    const char *comma;
    size_t n = 0;

    if (strncmp(p, "Node", 4) != 0)
        return 0;
    p = skip_ws(p + 4);

    /* Node 编号到第一个逗号 */
    comma = strchr(p, ',');
    if (!comma)
        return 0;
    {
        size_t len = (size_t)(comma - p);

        while (len > 0 && isspace((unsigned char)p[len - 1]))
            len--;
        if (len == 0 || len >= node_len)
            return 0;
        memcpy(node, p, len);
        node[len] = '\0';
    }

    /* ", zone <name>" */
    p = skip_ws(comma + 1);
    if (strncmp(p, "zone", 4) != 0)
        return 0;
    p = skip_ws(p + 4);
    comma = strchr(p, ',');
    if (!comma)
        return 0;
    {
        size_t len = (size_t)(comma - p);

        while (len > 0 && isspace((unsigned char)p[len - 1]))
            len--;
        if (len == 0 || len >= zone_len)
            return 0;
        memcpy(zone, p, len);
        zone[len] = '\0';
    }

    /* ", type <name>" */
    p = skip_ws(comma + 1);
    if (strncmp(p, "type", 4) != 0)
        return 0;
    p = skip_ws(p + 4);
    /* 少数内核版本写作 "type, <name>"，跳过分隔逗号 */
    if (*p == ',')
        p = skip_ws(p + 1);

    /*
     * 类型名与数值的分界：从行尾反向找连续的纯数字 token。
     *
     * 为什么不能"遇到第一个数字就停"：
     *   迁移类型名可能含数字（如某些内核的 "TypeA" 变体、
     *   自定义命名）。那样会把名字截断、数字错当成第一个数值，
     *   导致整行数值错位——比丢一行更糟。
     *
     * 反向扫描的依据：数值段是行末连续的、以空白分隔的纯数字，
     * 且必然至少有一个。类型名在前面。
     */
    {
        const char *line_start = p;
        const char *last_num_start = NULL;
        const char *scan = p;

        /* 逐 token 前进，记录"最后一个纯数字 token"的起点 */
        while (*scan) {
            while (*scan && isspace((unsigned char)*scan))
                scan++;
            if (!*scan)
                break;

            {
                const char *tok = scan;
                const char *tok_end = scan;
                int all_digits = 1;

                while (*tok_end && !isspace((unsigned char)*tok_end))
                    tok_end++;
                {
                    const char *k;

                    for (k = tok; k < tok_end; k++) {
                        if (!isdigit((unsigned char)*k)) {
                            all_digits = 0;
                            break;
                        }
                    }
                }

                if (all_digits) {
                    if (!last_num_start)
                        last_num_start = tok; /* 数值段起点 */
                } else {
                    /* 非数字 token：说明还在名字区，重置数值段起点 */
                    last_num_start = NULL;
                }
                scan = tok_end;
            }
        }

        if (!last_num_start)
            return 0; /* 没有数值段，不是数据行 */

        {
            size_t len = (size_t)(last_num_start - line_start);

            /* 名字与数值之间可能有逗号 */
            while (len > 0 &&
                   (isspace((unsigned char)line_start[len - 1]) ||
                    line_start[len - 1] == ','))
                len--;
            if (len == 0 || len >= type_len)
                return 0;
            memcpy(type, line_start, len);
            type[len] = '\0';
        }

        p = last_num_start;
    }

    /* 剩余全部为数值 */
    while (*p) {
        char *end = NULL;
        unsigned long long v;

        p = skip_ws(p);
        if (!*p)
            break;
        if (!isdigit((unsigned char)*p))
            return 0;

        errno = 0;
        v = strtoull(p, &end, 10);
        if (end == p || errno == ERANGE)
            return 0;

        if (n >= max_values)
            return 0;
        values[n++] = (uint64_t)v;
        p = end;
    }

    *value_count = n;
    return 1;
}

/* 找到（或创建）指定 node/zone 的记录 */
static struct pti_zone *find_or_add_zone(struct pagetypeinfo_snapshot *out,
                                         const char *node, const char *zone)
{
    size_t i;

    for (i = 0; i < out->zone_count; i++) {
        if (strcmp(out->zones[i].node_name, node) == 0 &&
            strcmp(out->zones[i].zone_name, zone) == 0)
            return &out->zones[i];
    }

    if (out->zone_count >= KM_PTI_MAX_ZONES) {
        out->dropped_zone_count++;
        return NULL;
    }

    i = out->zone_count++;
    memset(&out->zones[i], 0, sizeof(out->zones[i]));
    snprintf(out->zones[i].node_name, sizeof(out->zones[i].node_name), "%s",
             node);
    snprintf(out->zones[i].zone_name, sizeof(out->zones[i].zone_name), "%s",
             zone);
    out->zones[i].all_zero = 1;
    return &out->zones[i];
}

/* 在 Zone 内找到（或创建）指定迁移类型 */
static struct pti_migrate_type *find_or_add_type(struct pti_zone *z,
                                                 const char *type_name,
                                                 size_t *dropped)
{
    size_t i;

    for (i = 0; i < z->type_count; i++) {
        if (strcmp(z->types[i].type_name, type_name) == 0)
            return &z->types[i];
    }

    if (z->type_count >= KM_PTI_MAX_TYPES) {
        (*dropped)++;
        return NULL;
    }

    i = z->type_count++;
    memset(&z->types[i], 0, sizeof(z->types[i]));
    snprintf(z->types[i].type_name, sizeof(z->types[i].type_name), "%s",
             type_name);
    return &z->types[i];
}

/*
 * 解析第二张表的数据行：
 *   Node    0, zone      DMA            1           18 ...
 *
 * 与第一张表的区别：zone 名后没有 ", type <name>"，直接是数字。
 * 我们只校验它是合法的"Node/zone + 纯数字"行并计数，不保存数值——
 * §12.1 的数据源口径是"空闲页按迁移类型分布"，已分配块数不在需求内。
 * 但必须识别它，否则会被当成格式错误，把第一张表的完整性误判为不完整。
 *
 * 成功返回 1（已识别为第二张表的数据行），否则 0。
 */
static int parse_block_count_line(const char *line, int *out_values)
{
    const char *p = skip_ws(line);
    const char *comma;
    const char *zone_start;
    int values = 0;

    if (strncmp(p, "Node", 4) != 0)
        return 0;
    p = skip_ws(p + 4);

    comma = strchr(p, ',');
    if (!comma)
        return 0;
    p = skip_ws(comma + 1);
    if (strncmp(p, "zone", 4) != 0)
        return 0;
    p = skip_ws(p + 4);

    /* zone 名：读到第一个空白为止（DMA / DMA32 / Normal 均无空格） */
    zone_start = p;
    while (*p && !isspace((unsigned char)*p))
        p++;
    if (p == zone_start)
        return 0;

    /* 其余必须全部是十进制数字 token */
    {
        int n = 0;

        while (*p) {
            char *end = NULL;

            p = skip_ws(p);
            if (!*p)
                break;
            if (!isdigit((unsigned char)*p))
                return 0;
            errno = 0;
            (void)strtoull(p, &end, 10);
            if (end == p || errno == ERANGE)
                return 0;
            p = end;
            n++;
        }
        if (n == 0)
            return 0;
        values = n;
    }

    if (out_values)
        *out_values = values;
    return 1;
}

int pagetypeinfo_parse_text(const char *text, struct pagetypeinfo_snapshot *out,
                            char *errbuf, size_t errlen)
{
    struct pti_header hdr;
    const char *p;
    char line[512];

    if (!text || !out) {
        if (errbuf)
            snprintf(errbuf, errlen, "参数为空");
        return -KM_ERR_INVALID_ARG;
    }

    pti_reset(out);
    memset(&hdr, 0, sizeof(hdr));

    p = text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);

        if (len >= sizeof(line))
            len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        /* 去掉行尾 \r（CRLF 文本） */
        while (len > 0 && (line[len - 1] == '\r'))
            line[--len] = '\0';

        out->line_count++;

        /* 表头 */
        if (!hdr.have && parse_header_line(line, &hdr)) {
            out->have_header = 1;

            p = eol ? eol + 1 : p + strlen(p);
            continue;
        }

        /* Page block order / Pages per block（仅记录，不参与计算） */
        if (strncmp(skip_ws(line), "Page block order:", 17) == 0) {
            const char *v = skip_ws(skip_ws(line) + 17);

            out->page_block_order = (uint32_t)strtoul(v, NULL, 10);
            p = eol ? eol + 1 : p + strlen(p);
            continue;
        }
        if (strncmp(skip_ws(line), "Pages per block:", 16) == 0) {
            const char *v = skip_ws(skip_ws(line) + 16);

            out->pages_per_block = strtoull(v, NULL, 10);
            p = eol ? eol + 1 : p + strlen(p);
            continue;
        }

        /* 空白行：跳过，不计入 bad */
        if (*skip_ws(line) == '\0') {
            p = eol ? eol + 1 : p + strlen(p);
            continue;
        }

        /*
         * 第二张表：Number of blocks type ...
         *
         * 内核在同一个文件里，除"空闲页按迁移类型分布"外，还输出一张
         * "已分配块数"统计表（zone 名后直接跟数字，没有 ", type <name>"）。
         * 那是合法内容，不是格式错误。必须识别它，否则这些行会被计入
         * bad_line_count，把第一张表的"完整"误判为"不完整"，
         * 并让能力探测错误降级。
         */
        if (!out->have_block_count_section &&
            strncmp(skip_ws(line), "Number of blocks type", 21) == 0) {
            out->have_block_count_section = 1;
            p = eol ? eol + 1 : p + strlen(p);
            continue;
        }

        if (out->have_block_count_section) {
            int bc_values = 0;

            if (parse_block_count_line(line, &bc_values)) {
                out->block_count_line_count++;
                p = eol ? eol + 1 : p + strlen(p);
                continue;
            }
            /*
             * 第二张表模式下仍无法识别的行，不静默吞掉：
             * 落到下面按"格式错误"处理，避免把真正损坏的数据
             * 当成合法的第二张表。
             */
        }

        /* 数据行（第一张表：空闲页分布） */
        {
            char node[KM_PTI_NAME_LEN];
            char zone[KM_PTI_NAME_LEN];
            char type[KM_PTI_NAME_LEN];
            /*
             * 缓冲必须大于 KM_PTI_MAX_ORDERS：内核的列数可能超过我们的
             * 记录上限，此时应报"截断"（dropped_order），
             * 而不是因为缓冲不足把整行判成格式错误（bad_line）。
             */
            uint64_t values[KM_PTI_MAX_ORDERS * 4];
            size_t vcount = 0;

            if (!parse_data_line(line, node, sizeof(node), zone,
                                 sizeof(zone), type, sizeof(type), values,
                                 &vcount,
                                 sizeof(values) / sizeof(values[0]))) {
                out->bad_line_count++;
                p = eol ? eol + 1 : p + strlen(p);
                continue;
            }

            /*
             * 表头缺失时不能猜列顺序，必须整体失败。
             *
             * data_line_count 只在真正接受该行之后才递增：
             * 早期实现在这里就 +1，导致"无表头"的输入虽然所有行都被拒绝，
             * data_line_count 仍非零，最终返回成功但 zone_count=0——
             * 上层会拿到一个"解析成功但没有数据"的空结果，无法区分
             * "文件为空"与"格式不认识"。
             */
            if (!hdr.have) {
                out->bad_line_count++;
                p = eol ? eol + 1 : p + strlen(p);
                continue;
            }
            if (vcount != hdr.column_count) {
                out->order_mismatch_count++;
                p = eol ? eol + 1 : p + strlen(p);
                continue;
            }

            /*
             * 到这里才算真正接受一行数据。
             * 只有它递增 data_line_count，末尾的"无数据即失败"判断才准确。
             */
            out->data_line_count++;

            {
                struct pti_zone *z = find_or_add_zone(out, node, zone);

                if (z) {
                    struct pti_migrate_type *t =
                        find_or_add_type(z, type, &out->dropped_type_count);

                    if (t) {
                        size_t i;
                        int nonzero = 0;

                        t->order_count = 0;
                        for (i = 0; i < vcount; i++) {
                            /*
                             * 超出记录上限的列不能再取：
                             * hdr.orders[] 只存了 stored_columns 个，
                             * 越界读会拿到未初始化值，把数值贴到错误的
                             * Order 上——比丢数据更糟。
                             */
                            if (i >= hdr.stored_columns ||
                                t->order_count >= KM_PTI_MAX_ORDERS) {
                                out->dropped_order_count++;
                                break;
                            }
                            t->orders[t->order_count].order = hdr.orders[i];
                            t->orders[t->order_count].free_blocks =
                                values[i];
                            t->order_count++;
                            if (values[i] != 0)
                                nonzero = 1;
                        }
                        if (nonzero)
                            z->all_zero = 0;
                    }
                }
            }
        }

        p = eol ? eol + 1 : p + strlen(p);
    }

    if (out->data_line_count == 0) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "没有可解析的数据行（共 %zu 行，可疑行 %zu）",
                     out->line_count, out->bad_line_count);
        return -KM_ERR_PARSE;
    }

    out->complete = (out->bad_line_count == 0 &&
                     out->order_mismatch_count == 0 &&
                     out->dropped_zone_count == 0 &&
                     out->dropped_type_count == 0 &&
                     out->dropped_order_count == 0)
                        ? 1
                        : 0;

    return KM_OK;
}

int pagetypeinfo_parse_file(const char *path, struct pagetypeinfo_snapshot *out,
                            char *errbuf, size_t errlen)
{
    FILE *fp;
    char *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    int rc;

    if (!path || !out) {
        if (errbuf)
            snprintf(errbuf, errlen, "参数为空");
        return -KM_ERR_INVALID_ARG;
    }

    fp = fopen(path, "rb");
    if (!fp) {
        /*
         * 权限错误单独翻译：/proc/pagetypeinfo 默认仅 root 可读，
         * 普通用户看到裸 errno 并不知道该怎么处理。
         * 判定复用 km_is_permission_error()，与能力探测保持一致；
         * 其它错误仍保留 errno 便于诊断。
         */
        if (errbuf) {
            int e = errno;

            if (km_is_permission_error(e))
                snprintf(errbuf, errlen,
                         "无读权限（errno=%d）；该文件可能仅 root 可读，"
                         "可尝试 sudo",
                         e);
            else
                snprintf(errbuf, errlen, "无法打开 %s（errno=%d）", path, e);
        }
        return -KM_ERR_IO;
    }

    /*
     * 逐块读取而非 fseek 求大小：/proc 文件的 st_size 恒为 0，
     * 用 fseek/ftell 会得到 0 字节，导致"文件为空"的误判。
     */
    for (;;) {
        size_t got;

        if (len + 4096 + 1 > cap) {
            size_t newcap = cap ? cap * 2 : 8192;
            char *nb;

            if (newcap < len + 4096 + 1)
                newcap = len + 4096 + 1;
            nb = realloc(buf, newcap);
            if (!nb) {
                free(buf);
                fclose(fp);
                if (errbuf)
                    snprintf(errbuf, errlen, "内存不足（读取 %s）", path);
                return -KM_ERR_NOMEM;
            }
            buf = nb;
            cap = newcap;
        }

        got = fread(buf + len, 1, cap - len - 1, fp);
        len += got;
        if (got == 0)
            break;
    }

    if (ferror(fp)) {
        free(buf);
        fclose(fp);
        if (errbuf)
            snprintf(errbuf, errlen, "读取 %s 失败", path);
        return -KM_ERR_IO;
    }

    fclose(fp);
    buf[len] = '\0';

    rc = pagetypeinfo_parse_text(buf, out, errbuf, errlen);
    free(buf);
    return rc;
}

uint64_t pagetypeinfo_blocks_of_type(const struct pti_zone *zone,
                                     const char *type_name,
                                     uint32_t min_order, int *found)
{
    size_t i;

    if (found)
        *found = 0;
    if (!zone || !type_name)
        return 0;

    for (i = 0; i < zone->type_count; i++) {
        const struct pti_migrate_type *t = &zone->types[i];
        size_t k;
        uint64_t sum = 0;

        if (strcmp(t->type_name, type_name) != 0)
            continue;

        if (found)
            *found = 1;
        for (k = 0; k < t->order_count; k++) {
            if (t->orders[k].order >= min_order)
                sum += t->orders[k].free_blocks;
        }
        return sum;
    }

    return 0;
}

uint64_t pagetypeinfo_pages_of_type(const struct pti_zone *zone,
                                    const char *type_name,
                                    uint32_t min_order, int *found)
{
    size_t i;

    if (found)
        *found = 0;
    if (!zone || !type_name)
        return 0;

    for (i = 0; i < zone->type_count; i++) {
        const struct pti_migrate_type *t = &zone->types[i];
        size_t k;
        uint64_t sum = 0;

        if (strcmp(t->type_name, type_name) != 0)
            continue;

        if (found)
            *found = 1;
        for (k = 0; k < t->order_count; k++) {
            /* 防御：order >= 63 时移位未定义 */
            if (t->orders[k].order >= min_order && t->orders[k].order < 63)
                sum += t->orders[k].free_blocks << t->orders[k].order;
        }
        return sum;
    }

    return 0;
}

int pagetypeinfo_summarize(const struct pagetypeinfo_snapshot *snap,
                           uint32_t min_order, struct pti_ge4_summary *out)
{
    size_t z;

    if (!snap || !out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));
    out->valid = 1;
    out->min_order = min_order;
    out->complete = snap->complete;

    for (z = 0; z < snap->zone_count && z < KM_PTI_MAX_ZONES; z++) {
        const struct pti_zone *src = &snap->zones[z];
        struct pti_ge4_zone *dst = &out->zones[out->zone_count];
        size_t t;

        km_strlcpy(dst->node_name, src->node_name, sizeof(dst->node_name));
        km_strlcpy(dst->zone_name, src->zone_name, sizeof(dst->zone_name));

        for (t = 0; t < src->type_count && t < KM_PTI_MAX_TYPES; t++) {
            const struct pti_migrate_type *st = &src->types[t];
            struct pti_ge4_type *dt = &dst->types[dst->type_count];

            km_strlcpy(dt->type_name, st->type_name,
                       sizeof(dt->type_name));
            /*
             * 复用快照渲染的同一组口径函数，避免趋势表与
             * snapshot 表出现两套算法。
             */
            dt->free_blocks = pagetypeinfo_blocks_of_type(
                src, st->type_name, min_order, NULL);
            dt->free_pages = pagetypeinfo_pages_of_type(
                src, st->type_name, min_order, NULL);
            dst->type_count++;
        }

        out->zone_count++;
    }

    return KM_OK;
}
