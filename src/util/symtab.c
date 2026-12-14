/*
 * symtab.c - 内核符号表加载与栈解析实现
 *
 * 设计依据：设计文档 V1.1 §11、§11.3
 *
 * 实现要点
 * ========
 * 1. 名称存字符串池偏移，避免 20 万个符号各带 96 字节名字（§19.1）
 * 2. 符号表按地址升序排序后二分查找
 * 3. 容量固定，超出部分计数丢弃而非无界增长
 * 4. kptr_restrict 导致地址全为 0 时明确标记
 * 5. 无法解析的帧保留原地址，不丢弃（§11.3 要求）
 */
#include "symtab.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "fsutil.h"

/* 字符串池初始容量。按需增长，上限由符号数决定。 */
#define KM_STRPOOL_INIT (1u << 20)   /* 1 MiB */
#define KM_STRPOOL_MAX (64u << 20)   /* 64 MiB，防御性上限 */

/* 排序比较函数：按地址升序 */
static int ksym_cmp(const void *a, const void *b)
{
    const struct ksym *x = a;
    const struct ksym *y = b;

    if (x->addr < y->addr)
        return -1;
    if (x->addr > y->addr)
        return 1;
    return 0;
}

/*
 * 把字符串追加到池，返回偏移。
 * 偏移 0 保留为空串（表示"无"），因此池的初始内容是一个 '\0'。
 */
static int strpool_add(struct ksymtab *tab, const char *s)
{
    size_t len;
    size_t off;

    if (!s || s[0] == '\0')
        return 0; /* 空串统一用偏移 0 */

    len = strlen(s) + 1;
    off = tab->strpool_len;

    if (off + len > tab->strpool_cap) {
        size_t newcap = tab->strpool_cap ? tab->strpool_cap : KM_STRPOOL_INIT;
        char *p;

        while (newcap < off + len) {
            if (newcap > KM_STRPOOL_MAX / 2)
                return 0; /* 超过上限，放弃该名称 */
            newcap *= 2;
        }
        if (newcap > KM_STRPOOL_MAX)
            newcap = KM_STRPOOL_MAX;

        p = realloc(tab->strpool, newcap);
        if (!p)
            return 0;

        tab->strpool = p;
        tab->strpool_cap = newcap;
    }

    memcpy(tab->strpool + off, s, len);
    tab->strpool_len += len;

    return (int)off;
}

static const char *strpool_get(const struct ksymtab *tab, uint32_t off)
{
    if (!tab || !tab->strpool || off == 0 || off >= tab->strpool_len)
        return "";
    return tab->strpool + off;
}

/* 解析一行 kallsyms：<addr> <type> <name> [<module>] */
static int parse_kallsyms_line(char *line, uint64_t *addr, char *name,
                               size_t namelen, char *module, size_t modlen)
{
    unsigned long long a = 0;
    char type = 0;
    char nm[128] = "";
    char mod[64] = "";
    int n;

    /*
     * 格式示例：
     *   ffffffff81234567 T seq_read
     *   ffffffffc0123456 t my_func  [my_module]
     */
    n = sscanf(line, "%llx %c %127s %63s", &a, &type, nm, mod);
    if (n < 3)
        return -1;

    /* 只保留代码符号（t/T），数据符号对栈解析无用 */
    if (type != 't' && type != 'T')
        return -1;

    *addr = (uint64_t)a;
    km_strlcpy(name, nm, namelen);

    /* module 形如 "[xxx]"，去掉方括号 */
    module[0] = '\0';
    if (mod[0] == '[') {
        size_t len = strlen(mod);

        if (len >= 2 && mod[len - 1] == ']') {
            mod[len - 1] = '\0';
            km_strlcpy(module, mod + 1, modlen);
        }
    }

    return 0;
}

struct load_ctx {
    struct ksymtab *tab;
    uint64_t nonzero_count;
    uint64_t total_lines;
};

static int kallsyms_line_cb(char *line, void *ctx)
{
    struct load_ctx *lc = ctx;
    uint64_t addr = 0;
    char name[128];
    char module[64];
    int name_off;
    int mod_off;

    if (!line || line[0] == '\0')
        return 0;

    lc->total_lines++;

    if (parse_kallsyms_line(line, &addr, name, sizeof(name), module,
                            sizeof(module)) != 0)
        return 0;

    if (addr != 0)
        lc->nonzero_count++;

    if (lc->tab->count >= lc->tab->capacity) {
        lc->tab->dropped++;
        return 0;
    }

    /*
     * 名称入池。若池满导致返回 0，符号仍会保留（名称为空），
     * 因为地址本身仍有解析价值——至少能报告"某地址有分配"。
     */
    name_off = strpool_add(lc->tab, name);
    mod_off = (module[0] != '\0') ? strpool_add(lc->tab, module) : 0;

    {
        struct ksym *s = &lc->tab->syms[lc->tab->count++];

        s->addr = addr;
        s->name_off = (uint32_t)name_off;
        s->module_off = (uint32_t)mod_off;
    }

    return 0;
}

int ksymtab_load(struct ksymtab *tab, const char *path, char *errbuf,
                 size_t errlen)
{
    struct load_ctx lc;
    int rc;

    if (!tab)
        return -1;

    memset(tab, 0, sizeof(*tab));

    if (!path)
        path = "/proc/kallsyms";

    tab->syms = calloc(KM_SYMTAB_MAX, sizeof(*tab->syms));
    if (!tab->syms) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "符号索引分配失败（需要约 %zu MB）",
                     (size_t)(KM_SYMTAB_MAX * sizeof(struct ksym) /
                              (1024 * 1024)));
        return -1;
    }
    tab->capacity = KM_SYMTAB_MAX;

    /*
     * 字符串池第 0 字节是 '\0'，作为"无名称"的哨兵。
     * 这样任何 name_off == 0 都能安全返回空串。
     */
    tab->strpool = calloc(1, KM_STRPOOL_INIT);
    if (!tab->strpool) {
        if (errbuf)
            snprintf(errbuf, errlen, "字符串池分配失败");
        ksymtab_free(tab);
        return -1;
    }
    tab->strpool_cap = KM_STRPOOL_INIT;
    tab->strpool_len = 1; /* 保留首字节 */

    lc.tab = tab;
    lc.nonzero_count = 0;
    lc.total_lines = 0;

    rc = km_foreach_line(path, kallsyms_line_cb, &lc);
    if (rc < 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "读取 %s 失败（errno=%d）", path, -rc);
        ksymtab_free(tab);
        return -1;
    }

    tab->loaded = 1;

    /*
     * 判断地址是否被隐藏（kptr_restrict）。
     *
     * 依据：读到了符号行，但没有非零地址。
     * 这时必须标记出来——否则使用者会误以为"内核没有符号"，
     * 而实际是权限策略导致地址被替换成 0。
     */
    if (lc.total_lines > 0 && lc.nonzero_count == 0)
        tab->addresses_are_zeroed = 1;

    /* 按地址排序，供二分查找 */
    if (tab->count > 0)
        qsort(tab->syms, tab->count, sizeof(*tab->syms), ksym_cmp);

    if (tab->addresses_are_zeroed) {
        if (errbuf)
            snprintf(errbuf, errlen,
                     "%s 中所有地址均为 0：kptr_restrict 可能已启用，"
                     "非 root 无法解析调用栈",
                     path);
        /* 仍然返回成功：符号名已加载，只是地址不可用 */
        return 0;
    }

    if (tab->count == 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "%s 中未找到任何代码符号", path);
        return -1;
    }

    return 0;
}

void ksymtab_free(struct ksymtab *tab)
{
    if (!tab)
        return;

    free(tab->syms);
    free(tab->strpool);
    memset(tab, 0, sizeof(*tab));
}

int ksymtab_resolve(const struct ksymtab *tab, uint64_t addr, char *name,
                    size_t namelen, uint64_t *offset, char *module,
                    size_t modlen)
{
    size_t lo, hi;
    const struct ksym *best = NULL;

    if (!tab || !tab->loaded || tab->count == 0 || addr == 0)
        return -1;

    /*
     * 二分查找"地址 <= addr 的最后一个符号"。
     * 该符号就是包含 addr 的函数（内核函数地址连续排布）。
     */
    lo = 0;
    hi = tab->count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;

        if (tab->syms[mid].addr <= addr) {
            best = &tab->syms[mid];
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    if (!best)
        return -1;

    if (name && namelen > 0)
        km_strlcpy(name, strpool_get(tab, best->name_off), namelen);
    if (offset)
        *offset = addr - best->addr;
    if (module && modlen > 0)
        km_strlcpy(module, strpool_get(tab, best->module_off), modlen);

    return 0;
}

int ksymtab_render_stack_ex(const struct ksymtab *tab, const uint64_t *frames,
                            size_t count, char *out, size_t outlen,
                            struct ksym_resolve_stat *stat)
{
    size_t i;
    size_t used = 0;

    if (stat)
        memset(stat, 0, sizeof(*stat));

    if (!out || outlen == 0)
        return 0;

    out[0] = '\0';

    if (!frames || count == 0) {
        snprintf(out, outlen, "(无栈帧)");
        return (int)strlen(out);
    }

    for (i = 0; i < count; i++) {
        char name[64] = "";
        char module[32] = "";
        uint64_t offset = 0;
        char piece[192];
        int n;
        int resolved;

        if (frames[i] == 0)
            break; /* 栈以 0 结尾 */

        resolved = (ksymtab_resolve(tab, frames[i], name, sizeof(name),
                                    &offset, module, sizeof(module)) == 0);

        if (resolved) {
            if (module[0] != '\0') {
                n = snprintf(piece, sizeof(piece), "%s+0x%llx [%s]", name,
                             (unsigned long long)offset, module);
            } else {
                n = snprintf(piece, sizeof(piece), "%s+0x%llx", name,
                             (unsigned long long)offset);
            }
        } else {
            /*
             * §11.3：无法解析的帧必须保留。
             * 丢弃会让不同的未知栈被错误合并成同一路径。
             */
            n = snprintf(piece, sizeof(piece), "0x%llx[未知]",
                         (unsigned long long)frames[i]);
        }

        if (n < 0)
            break;

        {
            const char *sep = (used == 0) ? "" : " <- ";
            size_t need = strlen(sep) + strlen(piece);

            /*
             * 缓冲区放不下就停止。注意：此时该帧既没被渲染，
             * 也不计入 total_frames——否则"解析率"会被未渲染的帧稀释。
             */
            if (used + need + 1 >= outlen)
                break;

            snprintf(out + used, outlen - used, "%s%s", sep, piece);
            used += need;

            if (stat) {
                stat->total_frames++;
                if (resolved)
                    stat->resolved_frames++;
                else
                    stat->unknown_frames++;
            }
        }
    }

    return (int)used;
}

int ksymtab_render_stack(const struct ksymtab *tab, const uint64_t *frames,
                         size_t count, char *out, size_t outlen)
{
    return ksymtab_render_stack_ex(tab, frames, count, out, outlen, NULL);
}
