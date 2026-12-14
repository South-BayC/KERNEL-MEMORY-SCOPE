/*
 * procfs.c - /proc 数据源解析实现
 *
 * 解析策略：
 *   - 逐行读取，空行跳过并计入 line_count
 *   - buddyinfo 行格式：Node <n>, zone   <name>  <c0> <c1> ... <cK>
 *   - 无法解析的行计入 bad_line_count，不静默丢弃
 */
#include "procfs.h"

#include "common.h"
#include "fsutil.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KM_MAX_BUDDY_ORDERS 64

static int buddy_snapshot_grow(struct buddy_snapshot *snap)
{
    size_t newcap;
    struct buddy_zone_snapshot *p;

    if (snap->zone_count < snap->zone_capacity)
        return KM_OK;

    newcap = snap->zone_capacity ? snap->zone_capacity * 2 : 4;
    p = realloc(snap->zones, newcap * sizeof(*p));
    if (!p)
        return -KM_ERR_NOMEM;

    snap->zones = p;
    snap->zone_capacity = newcap;
    return KM_OK;
}

/*
 * 解析一行 buddyinfo。
 * 支持以 "Node" 开头（标准格式）以及缺少前缀的简化格式。
 */
static int buddy_parse_line(const char *line, struct buddy_zone_snapshot *zone)
{
    const char *p = line;
    char node_buf[32] = "Node?";
    char zone_buf[32] = "Zone?";
    struct buddy_order_stat orders[KM_MAX_BUDDY_ORDERS];
    size_t n = 0;

    while (*p && isspace((unsigned char)*p))
        p++;

    if (strncmp(p, "Node", 4) == 0) {
        const char *comma = strchr(p, ',');
        size_t nlen;

        p += 4;
        while (*p && isspace((unsigned char)*p))
            p++;

        nlen = comma ? (size_t)(comma - p) : strlen(p);
        if (nlen >= sizeof(node_buf))
            nlen = sizeof(node_buf) - 1;
        memcpy(node_buf, p, nlen);
        node_buf[nlen] = '\0';
        km_trim(node_buf);

        if (!comma)
            return -KM_ERR_PARSE;
        p = comma + 1;
    }

    while (*p && isspace((unsigned char)*p))
        p++;

    /* 期望出现 zone 关键字 */
    if (strncmp(p, "zone", 4) != 0)
        return -KM_ERR_PARSE;
    p += 4;

    while (*p && isspace((unsigned char)*p))
        p++;

    /* zone 名称：到下一个空白为止 */
    {
        size_t zlen = 0;

        while (*p && !isspace((unsigned char)*p) && zlen < sizeof(zone_buf) - 1)
            zone_buf[zlen++] = *p++;
        zone_buf[zlen] = '\0';
        if (zlen == 0)
            return -KM_ERR_PARSE;
    }

    /* 剩余字段全部是计数 */
    while (*p) {
        char *end = NULL;
        unsigned long long v;

        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;

        if (!isdigit((unsigned char)*p))
            return -KM_ERR_PARSE;

        errno = 0;
        v = strtoull(p, &end, 10);
        if (end == p || errno == ERANGE)
            return -KM_ERR_PARSE;

        if (n >= KM_MAX_BUDDY_ORDERS)
            return -KM_ERR_PARSE;

        orders[n].order = (uint32_t)n;
        orders[n].free_blocks = (uint64_t)v;
        n++;
        p = end;
    }

    if (n == 0)
        return -KM_ERR_PARSE;

    zone->order_count = n;
    zone->orders = malloc(n * sizeof(*zone->orders));
    if (!zone->orders) {
        zone->order_count = 0;
        return -KM_ERR_NOMEM;
    }
    memcpy(zone->orders, orders, n * sizeof(*zone->orders));

    km_strlcpy(zone->node_name, node_buf, sizeof(zone->node_name));
    km_strlcpy(zone->zone_name, zone_buf, sizeof(zone->zone_name));
    zone->timestamp_ns = 0;

    return KM_OK;
}

int buddy_snapshot_parse_file(const char *path, struct buddy_snapshot *out,
                             char *errbuf, size_t errlen)
{
    FILE *fp;
    char line[4096];
    int rc = KM_OK;

    if (!out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));
    out->timestamp_ns = km_monotonic_ns();

    if (!path)
        path = KM_BUDDYINFO_PATH;
    fp = fopen(path, "r");
    if (!fp) {
        if (errbuf)
            snprintf(errbuf, errlen, "打开 %s 失败: %s", path,
                     km_errno_text(errno));
        return -KM_ERR_IO;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        struct buddy_zone_snapshot zone;

        out->line_count++;
        km_trim(line);
        if (line[0] == '\0')
            continue;

        memset(&zone, 0, sizeof(zone));
        if (buddy_parse_line(line, &zone) != KM_OK) {
            out->bad_line_count++;
            continue;
        }

        if (buddy_snapshot_grow(out) != KM_OK) {
            free(zone.orders);
            rc = -KM_ERR_NOMEM;
            break;
        }
        out->zones[out->zone_count++] = zone;
    }

    if (rc == KM_OK && ferror(fp))
        rc = -KM_ERR_IO;

    fclose(fp);

    if (rc == KM_OK && out->zone_count == 0)
        rc = -KM_ERR_PARSE;

    if (rc != KM_OK) {
        if (errbuf) {
            snprintf(errbuf, errlen, "%s 解析失败: %s（行数=%zu，异常行=%zu）",
                     path, km_error_name(rc), out->line_count,
                     out->bad_line_count);
        }
        /* 失败时不向调用方交出半成品，避免调用方漏掉释放 */
        buddy_snapshot_free(out);
    }

    return rc;
}

void buddy_snapshot_free(struct buddy_snapshot *snap)
{
    size_t i;

    if (!snap)
        return;
    for (i = 0; i < snap->zone_count; i++)
        free(snap->zones[i].orders);
    free(snap->zones);
    memset(snap, 0, sizeof(*snap));
}

uint64_t buddy_snapshot_blocks_from_order(const struct buddy_zone_snapshot *zone,
                                          uint32_t min_order)
{
    uint64_t total = 0;
    size_t i;

    if (!zone)
        return 0;

    for (i = 0; i < zone->order_count; i++) {
        if (zone->orders[i].order >= min_order)
            total += zone->orders[i].free_blocks;
    }
    return total;
}

uint64_t buddy_snapshot_free_bytes(const struct buddy_zone_snapshot *zone,
                                   uint64_t page_size)
{
    uint64_t total = 0;
    size_t i;

    if (!zone || page_size == 0)
        return 0;

    for (i = 0; i < zone->order_count; i++) {
        uint32_t order = zone->orders[i].order;
        /* 防御：异常超大 order 会导致移位未定义行为 */
        if (order >= 63)
            continue;
        total += zone->orders[i].free_blocks * ((uint64_t)1 << order) *
                 page_size;
    }
    return total;
}

int meminfo_lookup_kb(const char *text, const char *key, uint64_t *out_kb)
{
    const char *p;
    size_t keylen;

    if (!text || !key || !out_kb)
        return 0;

    keylen = strlen(key);
    if (keylen == 0)
        return 0;

    for (p = text; (p = strstr(p, key)) != NULL; p += keylen) {
        const char *q = p + keylen;
        char *end = NULL;
        unsigned long long v;

        /* 要求 key 后紧跟冒号，避免匹配到前缀相同的其他字段 */
        if (*q != ':')
            continue;
        q++;
        while (*q && isspace((unsigned char)*q))
            q++;
        if (!isdigit((unsigned char)*q))
            continue;

        errno = 0;
        v = strtoull(q, &end, 10);
        if (end == q || errno == ERANGE)
            continue;

        *out_kb = (uint64_t)v;
        return 1;
    }
    return 0;
}

enum cma_data_state meminfo_cma_state(const struct meminfo_probe *mi)
{
    if (!mi || !mi->has_cma_total)
        return CMA_DATA_ABSENT;
    if (mi->cma_total_kb == 0)
        return CMA_DATA_ZERO_TOTAL;
    if (mi->has_cma_free && mi->cma_free_kb > mi->cma_total_kb)
        return CMA_DATA_INCONSISTENT;
    if (!mi->has_cma_free)
        return CMA_DATA_PARTIAL;
    return CMA_DATA_USABLE;
}

int meminfo_probe_read(const char *path, struct meminfo_probe *out){
    char *buf;
    size_t len = 0;
    int truncated = 0;
    int rc;

    if (!out)
        return -KM_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));
    if (!path)
        path = KM_MEMINFO_PATH;

    /* meminfo 在大型机器上也可能超过 64 KiB，留足余量 */
    buf = malloc(256 * 1024);
    if (!buf)
        return -KM_ERR_NOMEM;

    rc = km_read_small_file(path, buf, 256 * 1024, &len, &truncated);
    if (rc != KM_OK) {
        free(buf);
        return rc;
    }

    out->parse_ok = 1;
    out->has_cma_total = meminfo_lookup_kb(buf, "CmaTotal", &out->cma_total_kb);
    out->has_cma_free = meminfo_lookup_kb(buf, "CmaFree", &out->cma_free_kb);
    out->has_mem_total = meminfo_lookup_kb(buf, "MemTotal", &out->mem_total_kb);
    out->has_mem_free = meminfo_lookup_kb(buf, "MemFree", &out->mem_free_kb);

    free(buf);
    return KM_OK;
}
