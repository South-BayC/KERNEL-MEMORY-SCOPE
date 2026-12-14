/*
 * cli_tui.c - 终端交互界面（板端/运行时，纯 C 实现）
 *
 * 设计依据：设计文档 V1.1 §18.1（CLI）、§26.2（演示材料）。
 *
 * 为什么用 C 而不是脚本：
 *   本界面运行在**目标板**上。嵌入式环境通常没有 Python，
 *   而 kmscope 本身就是 C 程序，界面必须随同一个二进制交付。
 *   主机侧的 profile/vmlinux.h 生成属于构建工具，才使用脚本。
 *
 * 界面能力：
 *   1. 能力自检（复用 capability_probe_all，不重新实现）
 *   2. 启动采集并实时显示（子进程 + --live-status 文件）
 *   3. 查看最近会话报告
 *   4. 停止采集 / 一次性 Buddy 快照
 *
 * 实现要点：
 *   - 子进程通过 fork + exec 自身完成，不复制业务逻辑；
 *   - 子进程输出重定向到日志文件，避免与实时界面互相覆盖；
 *   - 父进程捕获 SIGINT 但不退出，等子进程完成有序停止。
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "capability.h"
#include "common.h"
#include "json.h"
#include "session.h"
#include "strbuf.h"

#define KM_TUI_MAX_SESSIONS 64

static volatile sig_atomic_t g_interrupted;

static void on_sigint(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

static void screen_clear(void)
{
    fputs("\033[2J\033[H", stdout);
    fflush(stdout);
}

#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
#define KM_TUI_TRANSPORT "perf_event_array"
#else
#define KM_TUI_TRANSPORT "ring buffer"
#endif

#define KM_TUI_WIDTH 78
#define KM_TUI_INNER (KM_TUI_WIDTH - 4)

static size_t utf8_decode(const char *s, unsigned int *cp)
{
    const unsigned char *p = (const unsigned char *)s;

    if (p[0] < 0x80) {
        *cp = p[0];
        return 1;
    }
    if ((p[0] & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
        *cp = ((unsigned)(p[0] & 0x1F) << 6) | (p[1] & 0x3F);
        return 2;
    }
    if ((p[0] & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80) {
        *cp = ((unsigned)(p[0] & 0x0F) << 12) |
              ((unsigned)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
        return 3;
    }
    if ((p[0] & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
        *cp = ((unsigned)(p[0] & 0x07) << 18) |
              ((unsigned)(p[1] & 0x3F) << 12) |
              ((unsigned)(p[2] & 0x3F) << 6) | (p[3] & 0x3F);
        return 4;
    }
    *cp = '?';
    return 1;
}

static int cp_width(unsigned int cp)
{
    if (cp == 0)
        return 0;
    if ((cp >= 0x1100 && cp <= 0x115F) ||
        (cp >= 0x2E80 && cp <= 0xA4CF) ||
        (cp >= 0xAC00 && cp <= 0xD7A3) ||
        (cp >= 0xF900 && cp <= 0xFAFF) ||
        (cp >= 0xFE30 && cp <= 0xFE4F) ||
        (cp >= 0xFF00 && cp <= 0xFF60) ||
        (cp >= 0xFFE0 && cp <= 0xFFE6) ||
        cp >= 0x20000)
        return 2;
    return 1;
}

static int text_width(const char *s)
{
    int w = 0;
    const char *p = s;

    while (*p) {
        unsigned int cp;
        size_t n;

        if (*p == '\033' && p[1] == '[') {
            p += 2;
            while (*p && *p != 'm')
                p++;
            if (*p)
                p++;
            continue;
        }
        n = utf8_decode(p, &cp);
        w += cp_width(cp);
        p += n;
    }
    return w;
}

static void fit_text(const char *src, char *dst, size_t dstlen, int max_width)
{
    size_t di = 0;
    int w = 0;
    const char *p = src;

    while (*p && di + 8 < dstlen) {
        unsigned int cp;
        size_t n;
        int cw;

        if (*p == '\033' && p[1] == '[') {
            while (*p && di + 1 < dstlen)
                dst[di++] = *p++;
            while (*p && *p != 'm' && di + 1 < dstlen)
                dst[di++] = *p++;
            if (*p && di + 1 < dstlen)
                dst[di++] = *p++;
            continue;
        }
        n = utf8_decode(p, &cp);
        cw = cp_width(cp);
        if (w + cw > max_width)
            break;
        if (di + n >= dstlen)
            break;
        memcpy(dst + di, p, n);
        di += n;
        p += n;
        w += cw;
    }
    dst[di] = '\0';
}

static void ui_top(const char *title_text)
{
    char line[512];
    int w;

    snprintf(line, sizeof(line), "╭─ %s ", title_text);
    w = text_width(line);
    fputs("\033[1;36m", stdout);
    fputs(line, stdout);
    while (w++ < KM_TUI_WIDTH - 1)
        fputs("─", stdout);
    fputs("╮\033[0m\n", stdout);
}

static void ui_bottom(void)
{
    int i;

    fputs("\033[1;36m╰", stdout);
    for (i = 0; i < KM_TUI_WIDTH - 2; i++)
        fputs("─", stdout);
    fputs("╯\033[0m\n", stdout);
}

static void ui_sep(void)
{
    int i;

    fputs("\033[1;36m├", stdout);
    for (i = 0; i < KM_TUI_WIDTH - 2; i++)
        fputs("─", stdout);
    fputs("┤\033[0m\n", stdout);
}

static void ui_hint(const char *text)
{
    printf("\033[2m%s\033[0m\n", text);
}

/* 外部长文本（能力矩阵、report）用普通标题，不加边框，避免破坏列对齐 */
static void plain_header(const char *text)
{
    int i;

    printf("\033[1;36m%s\033[0m\n", text);
    fputs("\033[1;36m", stdout);
    for (i = 0; i < KM_TUI_WIDTH; i++)
        fputs("─", stdout);
    fputs("\033[0m\n", stdout);
}

static void ui_line(const char *text)
{
    char fit[1024];
    int w;
    int i;

    fit_text(text, fit, sizeof(fit), KM_TUI_INNER);
    w = text_width(fit);
    printf("│ %s", fit);
    for (i = w; i < KM_TUI_INNER; i++)
        putchar(' ');
    printf(" │\n");
}

/*
 * 自动折行：长句（限制说明、结论）按显示宽度换行，
 * 避免被 ui_line 截断丢信息。中文按 2 列计算。
 *
 * 折行优先落在空格或中文标点之后：否则会出现“泄漏”被拆成
 * “泄 / 漏”、“不完整”被拆成“不完 / 整”这类断词，读起来很别扭。
 * 找不到可断位置时才按宽度硬切。
 */
static int is_break_cp(unsigned int cp)
{
    switch (cp) {
    case ' ':
    case '\t':
    case 0x3001: /* 、 */
    case 0x3002: /* 。 */
    case 0x300B: /* 》 */
    case 0x3011: /* 】 */
    case 0xFF01: /* ！ */
    case 0xFF09: /* ） */
    case 0xFF0C: /* ， */
    case 0xFF1A: /* ： */
    case 0xFF1B: /* ； */
    case 0xFF1F: /* ？ */
        return 1;
    default:
        return 0;
    }
}

static void ui_wrap(const char *text)
{
    char line[1024];
    size_t li = 0;
    int w = 0;
    size_t brk = 0;   /* 最近一个可断行位置（字节下标，含断字符） */
    int brk_w = 0;
    const char *p = text;

    while (*p) {
        unsigned int cp;
        size_t n = utf8_decode(p, &cp);
        int cw = cp_width(cp);

        if (w + cw > KM_TUI_INNER && li > 0) {
            if (brk > 0 && brk < li) {
                char rest[1024];
                size_t rlen = li - brk;

                memcpy(rest, line + brk, rlen);
                line[brk] = '\0';
                ui_line(line);
                memcpy(line, rest, rlen);
                li = rlen;
                w -= brk_w;
            } else {
                line[li] = '\0';
                ui_line(line);
                li = 0;
                w = 0;
            }
            brk = 0;
            brk_w = 0;
            /* 断点后的剩余部分本身仍可能超宽（极长无标点文本） */
            if (w + cw > KM_TUI_INNER && li > 0) {
                line[li] = '\0';
                ui_line(line);
                li = 0;
                w = 0;
            }
        }
        if (li + n + 1 < sizeof(line)) {
            memcpy(line + li, p, n);
            li += n;
        }
        p += n;
        w += cw;
        if (is_break_cp(cp)) {
            brk = li;
            brk_w = w;
        }
    }
    if (li > 0) {
        line[li] = '\0';
        ui_line(line);
    }
}

static void pause_enter(void)
{
    char line[32];

    printf("\n\033[2m按回车返回...\033[0m");
    fflush(stdout);
    if (!fgets(line, sizeof(line), stdin))
        clearerr(stdin);
    /* 输出被重定向/清除序列不生效时，也要保证下一屏从新行开始 */
    putchar('\n');
}

static const char *ask_line(const char *prompt, const char *def)
{
    static char buf[64];

    printf("%s [%s]: ", prompt, def);
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin))
        return def;
    buf[strcspn(buf, "\r\n")] = '\0';
    return buf[0] ? buf : def;
}

static int ask_int(const char *prompt, int def)
{
    char line[64];
    long v;

    printf("%s [%d]: ", prompt, def);
    fflush(stdout);
    if (!fgets(line, sizeof(line), stdin))
        return def;
    if (line[0] == '\n' || line[0] == '\0')
        return def;
    v = strtol(line, NULL, 10);
    if (v <= 0 || v > 86400)
        return def;
    return (int)v;
}

static int self_path(char *buf, size_t len)
{
    ssize_t n = readlink("/proc/self/exe", buf, len - 1);

    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return 0;
}

/* 把 root 创建的会话目录交还给 sudo 调用者，便于之后普通用户查看 */
static void give_to_sudo_user(const char *path)
{
    const char *user = getenv("SUDO_USER");
    pid_t pid;

    if (geteuid() != 0 || !user || !user[0])
        return;
    pid = fork();
    if (pid == 0) {
        execlp("chown", "chown", "-R", user, path, (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int status;
        (void)waitpid(pid, &status, 0);
    }
}

/* 读取整个文件到 malloc 缓冲；失败返回 NULL */
static char *read_file(const char *path, size_t *out_len)
{
    FILE *fp;
    char *buf;
    long sz;

    fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz < 0 || sz > (1 << 20)) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(fp);
    if (out_len)
        *out_len = (size_t)sz;
    return buf;
}

struct capture_opts {
    int duration;
    int stacks;
    int bulk_free;
    int cache_free;
    int page_fail;
    int diag;
    unsigned ring_mb;
    unsigned queue;
    char exclude[256];
    int quick_result; /* 快速体检：结束后直接进结论页 */
};

static void show_tail(const char *path, int max_lines);
static size_t collect_sessions(const char *session_dir,
                               char names[][KM_SESSION_ID_LEN], size_t max);
static void show_conclusion(const char *session_dir, const char *id);

struct sys_info {
    char host[128];
    char kernel[128];
    char arch[64];
    long cpus;
    long page_size;
    unsigned long long mem_total_kb;
    unsigned long long mem_avail_kb;
    double load1;
    double uptime_sec;
};

static unsigned long long meminfo_kb(const char *key)
{
    FILE *fp = fopen("/proc/meminfo", "r");
    char line[256];
    unsigned long long v = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, key, strlen(key)) == 0) {
            if (sscanf(line + strlen(key), ": %llu", &v) == 1)
                break;
        }
    }
    fclose(fp);
    return v;
}

static void read_sys_info(struct sys_info *si)
{
    struct utsname un;
    FILE *fp;

    memset(si, 0, sizeof(*si));
    if (uname(&un) == 0) {
        km_strlcpy(si->host, un.nodename, sizeof(si->host));
        km_strlcpy(si->kernel, un.release, sizeof(si->kernel));
        km_strlcpy(si->arch, un.machine, sizeof(si->arch));
    }
    si->cpus = sysconf(_SC_NPROCESSORS_ONLN);
    si->page_size = sysconf(_SC_PAGESIZE);
    si->mem_total_kb = meminfo_kb("MemTotal");
    si->mem_avail_kb = meminfo_kb("MemAvailable");

    fp = fopen("/proc/loadavg", "r");
    if (fp) {
        double a, b, c;

        if (fscanf(fp, "%lf %lf %lf", &a, &b, &c) == 3)
            si->load1 = a;
        fclose(fp);
    }
    fp = fopen("/proc/uptime", "r");
    if (fp) {
        double up;
        if (fscanf(fp, "%lf", &up) == 1)
            si->uptime_sec = up;
        fclose(fp);
    }
}

struct buddy_live {
    unsigned long long ge4_blocks;
    unsigned long long total_pages;
    int zones;
};

static int read_buddy_live(struct buddy_live *out)
{
    FILE *fp = fopen("/proc/buddyinfo", "r");
    char line[512];
    int zones = 0;
    unsigned long long ge4 = 0, pages = 0;

    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp)) {
        char *save = NULL;
        char *tok;
        int order = 0;
        int seen_zone = 0;

        tok = strtok_r(line, " \t\n", &save);
        while (tok) {
            if (strcmp(tok, "zone") == 0) {
                seen_zone = 1;
                tok = strtok_r(NULL, " \t\n", &save);
                break;
            }
            tok = strtok_r(NULL, " \t\n", &save);
        }
        if (!seen_zone)
            continue;
        zones++;
        while ((tok = strtok_r(NULL, " \t\n", &save)) != NULL) {
            unsigned long long blocks = strtoull(tok, NULL, 10);

            if (order >= 4) {
                ge4 += blocks;
                pages += blocks << order;
            } else {
                pages += blocks << order;
            }
            order++;
        }
    }
    fclose(fp);
    out->ge4_blocks = ge4;
    out->total_pages = pages;
    out->zones = zones;
    return zones > 0 ? 0 : -1;
}

/*
 * 迷你趋势线。
 *
 * 按 [最小值, 最大值] 归一化，而不是按 0..max：活动对象这类缓慢变化的
 * 指标若除以 max，所有点都会顶到满格，趋势完全看不出来。
 */
static void sparkline(char *out, size_t len, const unsigned long long *v,
                      size_t n, unsigned long long *out_min,
                      unsigned long long *out_max)
{
    static const char *bars[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
    unsigned long long lo = 0;
    unsigned long long hi = 0;
    size_t i;
    size_t used = 0;

    out[0] = '\0';
    if (n == 0) {
        if (out_min)
            *out_min = 0;
        if (out_max)
            *out_max = 0;
        return;
    }
    lo = hi = v[0];
    for (i = 1; i < n; i++) {
        if (v[i] < lo)
            lo = v[i];
        if (v[i] > hi)
            hi = v[i];
    }
    for (i = 0; i < n && used + 3 < len; i++) {
        size_t idx;

        if (hi > lo)
            idx = (size_t)((v[i] - lo) * 7ULL / (hi - lo));
        else
            idx = 3;
        if (idx > 7)
            idx = 7;
        strcat(out, bars[idx]);
        used += 3;
    }
    if (out_min)
        *out_min = lo;
    if (out_max)
        *out_max = hi;
}

/* 从 live 数据推导“当前线索”，措辞保持风险信号级别，不做因果结论 */
static int live_advisories(uint64_t alloc, uint64_t fre, uint64_t dup,
                           uint64_t unm, uint64_t active_now,
                           unsigned long long prev_active, int bulk_free,
                           int stacks, char out[][256], int max)
{
    int n = 0;

    if (alloc < 50) {
        snprintf(out[n++], 256, "数据量太少（alloc=%llu），结论意义有限",
                 (unsigned long long)alloc);
        return n;
    }
    if (dup > 0) {
        double pct = (double)dup * 100.0 / (double)alloc;
        snprintf(out[n++], 256,
                 "重复分配 %llu（占 alloc %.2f%%）：多为延迟释放漏采或地址复用，"
                 "不能据此判定泄漏", (unsigned long long)dup, pct);
    }
    if (unm > 0 && fre > 0) {
        double pct = (double)unm * 100.0 / (double)fre;
        snprintf(out[n++], 256,
                 "未匹配释放 %llu（占 free %.1f%%）：存在 alloc 漏采或会话外分配，"
                 "账本覆盖不完整", (unsigned long long)unm, pct);
    }
    if (active_now > prev_active && prev_active > 0) {
        snprintf(out[n++], 256,
                 "活动对象在增长（+%llu）：这是账面增长线索，需更长观测 + "
                 "--stacks 才能定位路径",
                 (unsigned long long)(active_now - prev_active));
    }
    if (!bulk_free && dup > 0 && n < max)
        snprintf(out[n++], 256,
                 "未启用 --bulk-free：kfree_rcu 延迟释放未补采，重复分配会偏高");
    if (!stacks && n < max)
        snprintf(out[n++], 256,
                 "未启用 --stacks：只能看到总量，无法回答“哪条分配路径在涨”");
    return n;
}

static void render_live(const char *live_path, int duration)
{
    size_t len = 0;
    char *text = read_file(live_path, &len);
    struct json_doc doc;
    const struct json_node *root;
    uint64_t elapsed_ms, consumed, transport_consumed, alloc, fre;
    uint64_t active_objs, active_bytes, peak, dup, unm, reuse, dedup, windows;
    uint64_t rate, rss_kb;
    const char *transport;
    char buf[512];
    char bar[128];
    double secs, pct, mib;
    int bulk, stacks;
    int fill;
    int i;

    screen_clear();
    plain_header("KERNEL-MEMORY-SCOPE · 实时采集");

    if (!text) {
        ui_top("状态");
        ui_line("等待第一条统计数据（每秒刷新）…");
        ui_bottom();
        return;
    }

    memset(&doc, 0, sizeof(doc));
    if (json_parse(&doc, text, len) != 0) {
        snprintf(buf, sizeof(buf), "实时状态解析失败：%s", json_error(&doc));
        ui_top("状态");
        ui_wrap(buf);
        ui_bottom();
        json_destroy(&doc);
        free(text);
        return;
    }
    root = json_root(&doc);
    transport = json_string(json_member(root, "transport"),
                            KM_TUI_TRANSPORT);
    elapsed_ms = json_uint(json_member(root, "elapsed_ms"), 0);
    rate = json_uint(json_member(root, "rate"), 0);
    consumed = json_uint(json_member(root, "consumed"), 0);
    transport_consumed =
        json_uint(json_member(root, "transport_consumed"), 0);
    rss_kb = json_uint(json_member(root, "rss_kb"), 0);
    alloc = json_uint(json_member(root, "alloc"), 0);
    fre = json_uint(json_member(root, "free"), 0);
    active_objs = json_uint(json_member(root, "active_objects"), 0);
    active_bytes = json_uint(json_member(root, "active_bytes"), 0);
    peak = json_uint(json_member(root, "peak_objects"), 0);
    dup = json_uint(json_member(root, "duplicate"), 0);
    unm = json_uint(json_member(root, "unmatched"), 0);
    reuse = json_uint(json_member(root, "reuse"), 0);
    dedup = json_uint(json_member(root, "dedup"), 0);
    windows = json_uint(json_member(root, "windows"), 0);
    bulk = json_bool_lenient(json_member(root, "bulk_free"), 0);
    stacks = json_bool_lenient(json_member(root, "stacks"), 0);

    {
        static unsigned long long prev_active;
        static unsigned long long ge4_base;
        static int have_ge4_base;
        static unsigned long long hist[44];
        static size_t hist_n;
        static unsigned long long last_elapsed;
        static unsigned long long last_append;
        struct sys_info si;
        struct buddy_live buddy;
        char spark[256];
        unsigned long long spark_lo = 0;
        unsigned long long spark_hi = 0;
        unsigned long long transport_rate = 0;
        char lines[6][256];
        int nlines;
        int k;

        /* 新一次采集：epoch 回到 0，清空上一轮的趋势与基线 */
        if (elapsed_ms < last_elapsed) {
            hist_n = 0;
            prev_active = 0;
            have_ge4_base = 0;
            last_append = 0;
        }
        last_elapsed = elapsed_ms;

        read_sys_info(&si);
        if (read_buddy_live(&buddy) != 0)
            memset(&buddy, 0, sizeof(buddy));
        if (elapsed_ms > 0)
            transport_rate = transport_consumed * 1000ULL / elapsed_ms;

        if (elapsed_ms != last_append) {
            if (hist_n < sizeof(hist) / sizeof(hist[0])) {
                hist[hist_n++] = active_objs;
            } else {
                memmove(hist, hist + 1, sizeof(hist[0]) * (hist_n - 1));
                hist[hist_n - 1] = active_objs;
            }
            last_append = elapsed_ms;
        }
        sparkline(spark, sizeof(spark), hist, hist_n, &spark_lo, &spark_hi);

        secs = (double)elapsed_ms / 1000.0;
        mib = (double)active_bytes / (1024.0 * 1024.0);
        pct = (duration > 0) ? secs * 100.0 / (double)duration : 0.0;
        if (pct > 100.0)
            pct = 100.0;
        if (pct < 0.0)
            pct = 0.0;
        fill = (int)(pct / 100.0 * 20.0);
        bar[0] = '\0';
        for (i = 0; i < 20; i++)
            strcat(bar, i < fill ? "█" : "░");

        ui_top("设备");
        snprintf(buf, sizeof(buf), "%s · %s", si.host, si.kernel);
        ui_wrap(buf);
        snprintf(buf, sizeof(buf), "%s · %ld CPU · %ld 字节页",
                 si.arch, si.cpus, si.page_size);
        ui_line(buf);
        snprintf(buf, sizeof(buf),
                 "内存 %.1f / %.1f GiB 可用   负载 %.2f   运行 %.0f 小时",
                 (double)si.mem_avail_kb / (1024.0 * 1024.0),
                 (double)si.mem_total_kb / (1024.0 * 1024.0), si.load1,
                 si.uptime_sec / 3600.0);
        ui_line(buf);
        ui_bottom();

        ui_top("采集");
        snprintf(buf, sizeof(buf),
                 "传输 %s   窗口 %llu   取出 %llu 条/秒   入账 %llu 条/秒",
                 transport, (unsigned long long)windows,
                 (unsigned long long)transport_rate,
                 (unsigned long long)rate);
        ui_line(buf);
        snprintf(buf, sizeof(buf),
                 "传输取出 %llu → 入账 %llu（过滤/丢弃 %llu）",
                 (unsigned long long)transport_consumed,
                 (unsigned long long)consumed,
                 (unsigned long long)(transport_consumed > consumed
                                          ? transport_consumed - consumed
                                          : 0));
        ui_line(buf);
        if (rss_kb > 0)
            snprintf(buf, sizeof(buf),
                     "采集 %.1f / %d 秒  [%s] %4.1f%%   采集进程 RSS %llu MiB",
                     secs, duration, bar, pct,
                     (unsigned long long)(rss_kb / 1024));
        else
            snprintf(buf, sizeof(buf),
                     "采集 %.1f / %d 秒  [%s] %4.1f%%   RSS 不可用",
                     secs, duration, bar, pct);
        ui_line(buf);
        ui_bottom();

        ui_top("对象账本");
        snprintf(buf, sizeof(buf),
                 "alloc %llu   free %llu   活动 %llu (%.1f MiB)   峰值 %llu",
                 (unsigned long long)alloc, (unsigned long long)fre,
                 (unsigned long long)active_objs, mib,
                 (unsigned long long)peak);
        ui_line(buf);
        snprintf(buf, sizeof(buf),
                 "重复 %llu   未匹配 %llu   复用 %llu   去重 %llu",
                 (unsigned long long)dup, (unsigned long long)unm,
                 (unsigned long long)reuse, (unsigned long long)dedup);
        ui_line(buf);
        snprintf(buf, sizeof(buf), "活动对象趋势 %llu→%llu %s",
                 spark_lo, spark_hi, spark);
        ui_line(buf);
        ui_bottom();

        ui_top("页面状态（Buddy）");
        if (!have_ge4_base) {
            ge4_base = buddy.ge4_blocks;
            have_ge4_base = 1;
        }
        {
            long long delta = (long long)buddy.ge4_blocks - (long long)ge4_base;

            snprintf(buf, sizeof(buf),
                     "Order>=4 空闲块 %llu   较首帧 %+lld   总空闲 %llu 等效页（%d Zone）",
                     (unsigned long long)buddy.ge4_blocks, delta,
                     (unsigned long long)buddy.total_pages, buddy.zones);
        }
        ui_line(buf);
        ui_wrap("说明：Order>=4 是高阶连续页；它的变化只是风险信号，需失败证据才能归因");
        ui_bottom();

        ui_top("当前判读");
        nlines = live_advisories(alloc, fre, dup, unm, active_objs,
                                 prev_active, bulk, stacks, lines, 5);
        if (nlines == 0)
            ui_line("暂无异常线索；继续观察更长时间再判断");
        for (k = 0; k < nlines; k++)
            ui_wrap(lines[k]);
        ui_bottom();

        printf("\n\033[2m  活动对象 ≠ 泄漏；重复/未匹配说明采集覆盖不完整。\033[0m\n");
        printf("\033[2m  Ctrl-C：有序停止并打印完整摘要。\n\033[0m");

        prev_active = active_objs;
    }

    json_destroy(&doc);
    free(text);
}

static int run_self(char *argv[], const char *log_path, int show_log)
{
    char exe[512];
    pid_t pid;
    int status = 0;
    int logfd = -1;

    if (self_path(exe, sizeof(exe)) != 0) {
        fprintf(stderr, "无法定位自身可执行文件\n");
        return -1;
    }

    if (log_path)
        logfd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    pid = fork();
    if (pid < 0) {
        if (logfd >= 0)
            close(logfd);
        return -1;
    }

    if (pid == 0) {
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            close(logfd);
        }
        argv[0] = exe;
        execv(exe, argv);
        _exit(127);
    }

    if (logfd >= 0)
        close(logfd);

    if (waitpid(pid, &status, 0) < 0)
        return -1;

    if (show_log && log_path) {
        size_t len = 0;
        char *text = read_file(log_path, &len);

        if (text) {
            fputs(text, stdout);
            free(text);
        }
    }

    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return -1;
}

static void do_caps(void)
{
    struct capability_report cap;
    struct strbuf sb;

    screen_clear();
    plain_header("能力与环境（当前机器）");

    memset(&cap, 0, sizeof(cap));
    if (capability_probe_all(&cap) != 0) {
        printf("探测失败\n");
        pause_enter();
        return;
    }
    strbuf_init(&sb);
    if (capability_report_render_text(&cap, &sb) == KM_OK)
        fputs(strbuf_cstr(&sb), stdout);
    else
        printf("能力矩阵渲染失败\n");
    strbuf_free(&sb);
    capability_report_free(&cap);
    pause_enter();
}

static void start_capture(const char *session_dir,
                          const struct capture_opts *o)
{
    char live[256];
    char log[256];
    char duration_buf[32];
    char ring_buf[32];
    char queue_buf[32];
    char exbuf[256];
    char *argv[24];
    int argc_argv = 0;
    int duration = o->duration;
    pid_t pid = -1;
    int status = 0;
    char exe[512];
    int logfd;
    uint64_t t0;

    if (duration <= 0)
        duration = 30;

    screen_clear();
    plain_header(o->quick_result ? "快速体检（10 秒 + 延迟释放补采）" : "采集");

    snprintf(live, sizeof(live), "/tmp/kmscope-tui-live-%d.json", (int)getpid());
    snprintf(log, sizeof(log), "/tmp/kmscope-tui-run-%d.log", (int)getpid());
    snprintf(duration_buf, sizeof(duration_buf), "%d", duration);

    unlink(live);

    argv[argc_argv++] = "kmscope";
    argv[argc_argv++] = "start";
    argv[argc_argv++] = "--duration";
    argv[argc_argv++] = duration_buf;
    argv[argc_argv++] = "--live-status";
    argv[argc_argv++] = live;
    argv[argc_argv++] = "--session-dir";
    argv[argc_argv++] = (char *)session_dir;

    if (o->stacks)
        argv[argc_argv++] = "--stacks";
    if (o->bulk_free)
        argv[argc_argv++] = "--bulk-free";
    if (o->cache_free)
        argv[argc_argv++] = "--cache-free";
    if (o->page_fail)
        argv[argc_argv++] = "--page-fail";
    if (o->diag)
        argv[argc_argv++] = "--diag-duplicate";

    if (o->ring_mb > 0) {
        snprintf(ring_buf, sizeof(ring_buf), "%u",
                 (unsigned)(o->ring_mb * 1024u * 1024u));
        argv[argc_argv++] = "--ring-buffer";
        argv[argc_argv++] = ring_buf;
    }
    if (o->queue > 0) {
        snprintf(queue_buf, sizeof(queue_buf), "%u", o->queue);
        argv[argc_argv++] = "--queue";
        argv[argc_argv++] = queue_buf;
    }
    if (o->exclude[0]) {
        char *save = NULL;
        char *tok;

        km_strlcpy(exbuf, o->exclude, sizeof(exbuf));
        tok = strtok_r(exbuf, ", ", &save);
        while (tok && argc_argv + 2 < (int)(sizeof(argv) / sizeof(argv[0]))) {
            argv[argc_argv++] = "--exclude";
            argv[argc_argv++] = tok;
            tok = strtok_r(NULL, ", ", &save);
        }
    }
    argv[argc_argv] = NULL;

    if (self_path(exe, sizeof(exe)) != 0) {
        printf("无法定位自身可执行文件\n");
        pause_enter();
        return;
    }

    logfd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    t0 = km_monotonic_ns();

    pid = fork();
    if (pid < 0) {
        if (logfd >= 0)
            close(logfd);
        printf("fork 失败: %s\n", strerror(errno));
        pause_enter();
        return;
    }

    if (pid == 0) {
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            close(logfd);
        }
        argv[0] = exe;
        execv(exe, argv);
        _exit(127);
    }

    if (logfd >= 0)
        close(logfd);

    /*
     * 父进程捕获 SIGINT 但不退出：终端把 SIGINT 同时发给进程组，
     * 子进程（kmscope start）会走自己的有序停止流程。
     */
    signal(SIGINT, on_sigint);

    for (;;) {
        pid_t rc = waitpid(pid, &status, WNOHANG);

        if (rc == pid)
            break;
        if (rc < 0 && errno != EINTR)
            break;
        render_live(live, duration);
        usleep(500 * 1000);
    }

    signal(SIGINT, SIG_DFL);
    unlink(live);
    give_to_sudo_user(session_dir);

    if (o->quick_result && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        char names[KM_TUI_MAX_SESSIONS][KM_SESSION_ID_LEN];
        size_t n = collect_sessions(session_dir, names, KM_TUI_MAX_SESSIONS);

        if (n > 0)
            show_conclusion(session_dir, names[0]);
        else
            printf("本次采集没有生成会话。\n");
    } else {
        char timebuf[128];

        screen_clear();
        plain_header("采集结束 · 摘要（末尾 60 行）");
        snprintf(timebuf, sizeof(timebuf),
                 "实测进程时长 %.1f 秒（请求采集 %d 秒）",
                 (double)(km_monotonic_ns() - t0) / 1e9, duration);
        printf("%s\n", timebuf);
        {
            const char *su = getenv("SUDO_USER");

            if (geteuid() == 0 && su && su[0])
                printf("会话目录已移交: %s（下面日志里的“普通用户无法读取”已不适用）\n",
                       su);
        }
        printf("\n");
        show_tail(log, 60);
    }
    unlink(log);

    if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
        printf("\n采集进程退出码: %d\n", WEXITSTATUS(status));
    pause_enter();
}

#define TUI_KEY_UP 1001
#define TUI_KEY_DOWN 1002

static struct termios g_raw_saved;
static int g_raw_active;

static void raw_leave(void)
{
    if (!g_raw_active)
        return;
    tcsetattr(STDIN_FILENO, TCSANOW, &g_raw_saved);
    g_raw_active = 0;
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
}

static void raw_signal(int sig)
{
    raw_leave();
    signal(sig, SIG_DFL);
    raise(sig);
}

static void raw_enter(void)
{
    struct termios t;

    if (g_raw_active)
        return;
    if (tcgetattr(STDIN_FILENO, &g_raw_saved) != 0)
        return;
    t = g_raw_saved;
    t.c_lflag &= ~(ICANON | ECHO);
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &t) == 0) {
        g_raw_active = 1;
        signal(SIGINT, raw_signal);
        signal(SIGTERM, raw_signal);
    }
}

/* 读一个键：方向键转成 TUI_KEY_*，其余返回原字符 */
static int read_key(void)
{
    unsigned char c;

    if (read(STDIN_FILENO, &c, 1) != 1)
        return -1;
    if (c == 27) {
        unsigned char s[2];

        if (read(STDIN_FILENO, &s[0], 1) != 1)
            return 27;
        if (s[0] == '[') {
            if (read(STDIN_FILENO, &s[1], 1) != 1)
                return 27;
            if (s[1] == 'A')
                return TUI_KEY_UP;
            if (s[1] == 'B')
                return TUI_KEY_DOWN;
        }
        return 27;
    }
    if (c == 'k')
        return TUI_KEY_UP;
    if (c == 'j')
        return TUI_KEY_DOWN;
    return c;
}

static void do_capture_opts(const char *session_dir)
{
    struct capture_opts o;
    char row[512];
    int sel = 0;
    int done = 0;

    memset(&o, 0, sizeof(o));
    o.duration = 30;
    o.ring_mb = 8;
    o.queue = 65536;

    raw_enter();
    while (!done) {
        const char *m;

        screen_clear();
        ui_top("采集选项（↑/↓ 选择 · 空格/回车 切换）");

        m = sel == 0 ? "▶" : " ";
        snprintf(row, sizeof(row), "%s 1) 采集时长                 %d 秒",
                 m, o.duration);
        ui_line(row);
        m = sel == 1 ? "▶" : " ";
        snprintf(row, sizeof(row), "%s 2) 调用栈 --stacks           %s",
                 m, o.stacks ? "[开]" : "[关]");
        ui_line(row);
        m = sel == 2 ? "▶" : " ";
        snprintf(row, sizeof(row),
                 "%s 3) 延迟释放 --bulk-free      %s  补采 kfree_rcu",
                 m, o.bulk_free ? "[开]" : "[关]");
        ui_line(row);
        m = sel == 3 ? "▶" : " ";
        snprintf(row, sizeof(row),
                 "%s 4) cache_free 补采           %s  补采 kmem_cache_free",
                 m, o.cache_free ? "[开]" : "[关]");
        ui_line(row);
        m = sel == 4 ? "▶" : " ";
        snprintf(row, sizeof(row),
                 "%s 5) 页面失败 --page-fail      %s  kprobe 采集分配失败",
                 m, o.page_fail ? "[开]" : "[关]");
        ui_line(row);
        m = sel == 5 ? "▶" : " ";
        snprintf(row, sizeof(row),
                 "%s 6) 重复诊断 --diag-duplicate %s  记录重复分配上下文",
                 m, o.diag ? "[开]" : "[关]");
        ui_line(row);
        m = sel == 6 ? "▶" : " ";
        snprintf(row, sizeof(row), "%s 7) Ring Buffer               %u MiB",
                 m, o.ring_mb);
        ui_line(row);
        m = sel == 7 ? "▶" : " ";
        snprintf(row, sizeof(row), "%s 8) 用户态队列容量             %u",
                 m, o.queue);
        ui_line(row);
        m = sel == 8 ? "▶" : " ";
        snprintf(row, sizeof(row), "%s 9) 排除的分配路径             %s",
                 m, o.exclude[0] ? o.exclude : "（无）");
        ui_line(row);

        ui_sep();
        ui_line("说明：stacks 开销较大；bulk-free/page-fail 只在需要证据时开启。");
        ui_bottom();
        ui_hint("操作：↑/↓ 选择 · 空格/回车 切换/修改 · s 开始 · q 返回");

        {
            int k = read_key();

            if (k < 0) {
                done = 1;
                break;
            }
            if (k == 'q' || k == 'Q' || k == 27) {
                done = 1;
                break;
            }
            if (k == 's' || k == 'S') {
                raw_leave();
                start_capture(session_dir, &o);
                return;
            }
            if (k == TUI_KEY_UP) {
                sel = (sel + 8) % 9;
                continue;
            }
            if (k == TUI_KEY_DOWN) {
                sel = (sel + 1) % 9;
                continue;
            }
            if (k >= '1' && k <= '9') {
                sel = k - '1';
                k = ' ';
            }
            if (k != ' ' && k != '\n' && k != '\r')
                continue;

            switch (sel) {
            case 0: {
                int v;

                raw_leave();
                v = ask_int("采集秒数", o.duration);
                raw_enter();
                if (v > 0 && v <= 86400)
                    o.duration = v;
                break;
            }
            case 1:
                o.stacks = !o.stacks;
                break;
            case 2:
                o.bulk_free = !o.bulk_free;
                break;
            case 3:
                o.cache_free = !o.cache_free;
                break;
            case 4:
                o.page_fail = !o.page_fail;
                break;
            case 5:
                o.diag = !o.diag;
                break;
            case 6: {
                int v;

                raw_leave();
                v = ask_int("Ring Buffer MiB（1-1024）", (int)o.ring_mb);
                raw_enter();
                if (v >= 1 && v <= 1024)
                    o.ring_mb = (unsigned)v;
                break;
            }
            case 7: {
                int v;

                raw_leave();
                v = ask_int("队列容量（1024-4194304）", (int)o.queue);
                raw_enter();
                if (v >= 1024 && v <= 4194304)
                    o.queue = (unsigned)v;
                break;
            }
            case 8:
                raw_leave();
                km_strlcpy(o.exclude,
                           ask_line("排除子串（逗号分隔，空=清空）", ""),
                           sizeof(o.exclude));
                raw_enter();
                break;
            default:
                break;
            }
        }
    }
    raw_leave();
}

static int session_name_cmp(const void *a, const void *b)
{
    return strcmp((const char *)b, (const char *)a); /* 新的在前 */
}

static size_t collect_sessions(const char *session_dir,
                               char names[][KM_SESSION_ID_LEN], size_t max)
{
    DIR *dir;
    struct dirent *ent;
    size_t count = 0;

    dir = opendir(session_dir);
    if (!dir)
        return 0;
    while ((ent = readdir(dir)) != NULL && count < max) {
        struct stat st;
        char full[KM_SESSION_PATH_LEN];

        if (ent->d_name[0] == '.')
            continue;
        snprintf(full, sizeof(full), "%s/%s", session_dir, ent->d_name);
        if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        km_strlcpy(names[count], ent->d_name, KM_SESSION_ID_LEN);
        count++;
    }
    closedir(dir);
    qsort(names, count, sizeof(names[0]), session_name_cmp);
    return count;
}

static const char *json_member_str(const struct json_node *obj, const char *key,
                                   const char *def)
{
    return json_string(json_member(obj, key), def);
}

static void show_conclusion(const char *session_dir, const char *id)
{
    char path[KM_SESSION_PATH_LEN];
    char file[KM_SESSION_PATH_LEN + 32];
    struct json_doc doc;
    const struct json_node *root;
    const struct json_node *findings;
    uint64_t alloc = 0, fre = 0, active = 0, dup = 0, unm = 0, reuse = 0;
    uint32_t bits = 0;
    double wall = 0.0, collect = 0.0, span = 0.0;
    char state[32] = "UNKNOWN";
    char level[32] = "none";
    char lines[6][256];
    int nlines = 0;
    int bulk, stacks, cache, suggest_cache = 0;
    size_t i;

    snprintf(path, sizeof(path), "%s/%s", session_dir, id);

    screen_clear();
    ui_top("会话概览");
    {
        char idbuf[128];

        snprintf(idbuf, sizeof(idbuf), "会话 %s", id);
        ui_line(idbuf);
    }

    /* 元数据：三个时长与数据源 */
    snprintf(file, sizeof(file), "%s/meta.json", path);
    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, file) == 0) {
        root = json_root(&doc);
        bits = (uint32_t)json_uint(json_member(root, "data_sources_bits"), 0);
        wall = json_number(json_member(root, "wall_seconds"), 0.0);
        collect = json_number(json_member(root, "collect_seconds"), 0.0);
        span = json_number(json_member(root, "event_span_seconds"), 0.0);
        if (wall <= 0.0 || collect <= 0.0 || span <= 0.0) {
            double dur = json_number(json_member(root, "duration_seconds"),
                                     0.0);

            if (wall <= 0.0)
                wall = dur;
            if (collect <= 0.0)
                collect = dur;
            if (span <= 0.0)
                span = dur;
        }
        {
            char buf[192];

            snprintf(buf, sizeof(buf),
                     "运行 %.1f 秒 / 采集 %.1f 秒 / 事件跨度 %.1f 秒",
                     wall, collect, span);
            ui_line(buf);
        }
        json_destroy(&doc);
    } else {
        json_destroy(&doc);
        ui_line("（meta.json 不可用）");
    }

    /* 质量 */
    snprintf(file, sizeof(file), "%s/quality.json", path);
    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, file) == 0) {
        char buf[192];
        double loss = 0.0;

        root = json_root(&doc);
        km_strlcpy(state, json_member_str(json_get(root, "quality"), "state",
                                          "UNKNOWN"),
                   sizeof(state));
        loss = json_number(json_get(root, "quality.loss_ratio"), 0.0);
        snprintf(buf, sizeof(buf),
                 "数据质量: %s   事件丢失率: %.2f%%（原因见下方证据）",
                 state, loss * 100.0);
        ui_line(buf);
        json_destroy(&doc);
    } else {
        json_destroy(&doc);
    }
    ui_bottom();

    /* 账本 */
    snprintf(file, sizeof(file), "%s/ledger.json", path);
    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, file) == 0) {
        char buf[192];

        root = json_root(&doc);
        alloc = json_uint(json_get(root, "ledger.counters.alloc_events"), 0);
        fre = json_uint(json_get(root, "ledger.counters.free_events"), 0);
        active = json_uint(json_get(root, "ledger.counters.active_objects"), 0);
        dup = json_uint(json_get(root,
                                 "ledger.anomalies.duplicate_alloc"), 0);
        unm = json_uint(json_get(root,
                                 "ledger.anomalies.unmatched_free"), 0);
        reuse = json_uint(json_get(root,
                                   "ledger.anomalies.address_reuse"), 0);
        ui_top("对象账本");
        snprintf(buf, sizeof(buf),
                 "alloc %llu   free %llu   活动 %llu   重复 %llu   未匹配 %llu   复用 %llu",
                 (unsigned long long)alloc, (unsigned long long)fre,
                 (unsigned long long)active, (unsigned long long)dup,
                 (unsigned long long)unm, (unsigned long long)reuse);
        ui_wrap(buf);
        ui_bottom();
        json_destroy(&doc);
    } else {
        json_destroy(&doc);
    }

    /* 页面风险 */
    snprintf(file, sizeof(file), "%s/buddy.json", path);
    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, file) == 0) {
        char buf[300];

        root = json_root(&doc);
        km_strlcpy(level,
                   json_string(json_get(root, "buddy.risk.level"), "none"),
                   sizeof(level));
        snprintf(buf, sizeof(buf), "高阶页风险: %s", level);
        ui_top("页面状态");
        ui_line(buf);
        {
            const char *lim = json_string(
                json_get(root, "buddy.risk.limitation"), "");
            if (lim[0]) {
                snprintf(buf, sizeof(buf), "  限制: %.240s", lim);
                ui_wrap(buf);
            }
        }
        ui_bottom();
        json_destroy(&doc);
    } else {
        json_destroy(&doc);
    }

    /* 规则证据/限制/建议 */
    snprintf(file, sizeof(file), "%s/rules.json", path);
    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, file) == 0) {
        root = json_root(&doc);
        findings = json_get(root, "rules.findings");
        ui_top("规则与限制");
        if (json_array_size(findings) == 0)
            ui_line("无规则结论（数据不足或未触发）");
        for (i = 0; i < json_array_size(findings) && i < 4; i++) {
            const struct json_node *f = json_array_at(findings, i);
            const struct json_node *lm;
            const struct json_node *sg;
            char buf[300];

            snprintf(buf, sizeof(buf), "[%s] %.180s",
                     json_member_str(f, "rule_id", "?"),
                     json_member_str(f, "summary", ""));
            ui_wrap(buf);
            lm = json_member(f, "limitations");
            if (json_array_size(lm) > 0) {
                snprintf(buf, sizeof(buf), "  限制: %.220s",
                         json_string(json_array_at(lm, 0), ""));
                ui_wrap(buf);
            }
            sg = json_member(f, "suggested_checks");
            if (json_array_size(sg) > 0) {
                snprintf(buf, sizeof(buf), "  建议: %.220s",
                         json_string(json_array_at(sg, 0), ""));
                ui_wrap(buf);
            }
        }
        ui_bottom();
        json_destroy(&doc);
    } else {
        json_destroy(&doc);
    }

    /* 结论与下一步（确定性建议，不做因果推断） */
    bulk = (bits & KM_SESSION_SRC_BULK_FREE) ? 1 : 0;
    stacks = (bits & KM_SESSION_SRC_STACKS) ? 1 : 0;
    cache = (bits & KM_SESSION_SRC_CACHE_FREE) ? 1 : 0;
    /* 未匹配释放占比偏高且未补采 cache_free 时，下一步命令带上该开关 */
    if (!cache && fre > 0 && (double)unm * 100.0 / (double)fre >= 1.0)
        suggest_cache = 1;
    nlines = live_advisories(alloc, fre, dup, unm, active, 0, bulk, stacks,
                             lines, 6);
    ui_top("结论与建议");
    if (strcmp(state, "INCOMPLETE") == 0) {
        ui_line("本轮数据不完整：不能据此判定泄漏或增长趋势，先修采集条件");
    } else if (nlines == 0 && strcmp(level, "none") == 0) {
        ui_line("未发现明显异常线索；如需确认趋势，建议延长观测并开启 --stacks");
    }
    for (i = 0; i < (size_t)nlines; i++)
        ui_wrap(lines[i]);
    if (suggest_cache)
        ui_wrap("未匹配释放占比偏高：下一次加 --cache-free 补采 kmem_cache_free，"
                "可确认这些释放是否只是路径未采集");
    if (strcmp(level, "none") != 0) {
        char buf[200];

        snprintf(buf, sizeof(buf),
                 "页面侧存在风险信号（%s）：需要分配失败证据才能进一步归因", level);
        ui_wrap(buf);
    }
    {
        char cmd[1536];
        char exe[512];
        const char *bin = "kmscope";

        if (self_path(exe, sizeof(exe)) == 0)
            bin = exe;
        snprintf(cmd, sizeof(cmd),
                 "下一步: sudo %s start --duration 60%s%s%s --session-dir %s",
                 bin, stacks ? "" : " --stacks", bulk ? "" : " --bulk-free",
                 suggest_cache ? " --cache-free" : "", session_dir);
        ui_wrap(cmd);
    }
    ui_bottom();
}

static void do_conclusion(const char *session_dir)
{
    char names[KM_TUI_MAX_SESSIONS][KM_SESSION_ID_LEN];
    size_t count;
    size_t i;
    int pick;
    char path[KM_SESSION_PATH_LEN];
    char *argv[6];
    char buf[256];

    screen_clear();
    ui_top("最近会话");
    count = collect_sessions(session_dir, names, KM_TUI_MAX_SESSIONS);
    if (count == 0) {
        ui_line("会话目录为空。先运行一次采集。");
        ui_bottom();
        pause_enter();
        return;
    }
    for (i = 0; i < count && i < 10; i++) {
        snprintf(buf, sizeof(buf), "%zu) %s", i + 1, names[i]);
        ui_line(buf);
    }
    ui_bottom();
    ui_hint("操作：输入序号选择（回车=1）");

    pick = ask_int("选择序号", 1);
    if (pick < 1 || (size_t)pick > count || pick > 10) {
        pause_enter();
        return;
    }

    show_conclusion(session_dir, names[pick - 1]);
    if (ask_line("\n查看完整报告? (y/n)", "n")[0] == 'y') {
        snprintf(path, sizeof(path), "%s/%s", session_dir, names[pick - 1]);
        argv[0] = "kmscope";
        argv[1] = "report";
        argv[2] = "--session";
        argv[3] = path;
        argv[4] = NULL;
        screen_clear();
        plain_header("会话报告（完整输出）");
        (void)run_self(argv, NULL, 0);
    }
    pause_enter();
}

static void do_stop(void)
{
    char *argv[4];

    argv[0] = "kmscope";
    argv[1] = "stop";
    argv[2] = NULL;

    screen_clear();
    plain_header("停止采集");
    (void)run_self(argv, NULL, 0);
    pause_enter();
}

static void do_snapshot(void)
{
    char *argv[5];

    argv[0] = "kmscope";
    argv[1] = "snapshot";
    argv[2] = "--once";
    argv[3] = NULL;

    screen_clear();
    plain_header("Buddy 一次性快照");
    (void)run_self(argv, NULL, 0);
    pause_enter();
}

static void show_tail(const char *path, int max_lines)
{
    size_t len = 0;
    char *text = read_file(path, &len);
    long start;
    int lines = 0;

    if (!text) {
        printf("（没有采集日志）\n");
        return;
    }
    start = (long)len;
    while (start > 0 && lines <= max_lines) {
        start--;
        if (text[start] == '\n')
            lines++;
    }
    fputs(text + (start > 0 ? start + 1 : 0), stdout);
    free(text);
}

static void do_help(void)
{
    screen_clear();
    ui_top("指标说明");
    ui_line("");
    ui_wrap("传输取出/入账: 取出 = 从 Ring Buffer / perf 读到的记录数；"
            "入账 = 通过过滤后交给对象账本的记录数。两者之差是补采事件里"
            "地址不在账本中的记录（kfree(NULL)、其他 slab 的释放等）。");
    ui_line("");
    ui_wrap("alloc/free: 观测到的分配 / 释放事件数。kfree 不携带大小，"
            "释放字节数使用分配时记录的大小。");
    ui_line("");
    ui_wrap("活动对象: 已分配、但会话内尚未观察到配对释放的对象。"
            "≠ 泄漏：只能说明“没看到释放”，需多窗口增长 + 质量足够。");
    ui_line("");
    ui_wrap("重复分配: 同一地址在旧记录仍活动时再次 alloc。"
            "常见原因：延迟释放漏采、地址复用、事件乱序。");
    ui_wrap("未匹配释放: free 找不到活动记录；说明 alloc 漏采或对象在会话外分配。");
    ui_wrap("地址复用: 释放后同址再次分配，属于正常生命周期。");
    ui_wrap("大对象去重: 内核对 >2*页大小 的 kmalloc 触发两次 tracepoint，"
            "第二次是同一次分配的重投递，已单独计数并从账本剔除。");
    ui_line("");
    ui_wrap("事件速率: 每秒取出/入账的记录数；窗口数按 analysis_window_ms 聚合。");
    ui_wrap("趋势线: 按历史最小/最大归一化，标注区间；变化幅度小的指标也能看出走向。");
    ui_wrap("较首帧: Order>=4 空闲块相对采集第一帧的变化，避免每秒抖动干扰判断。");
    ui_wrap("质量等级: DEGRADED/INCOMPLETE 会抑制强结论（采集结束后的摘要给出依据）。");
    ui_bottom();
    pause_enter();
}

static void do_target_menu(void)
{
    for (;;) {
        char line[32];
        char name[KM_SESSION_ID_LEN] = "vm-native";
        char profile[KM_SESSION_PATH_LEN];
        char *argv[10];

        screen_clear();
        ui_top("目标配置与构建");
        ui_line("1) 新建 / 修改 profile（交互问答）");
        ui_line("2) 探测当前机（target probe，需要 root）");
        ui_line("3) 生成构建输入（target gen，需要 root 读 BTF）");
        ui_line("4) 构建目标版本（target build）");
        ui_line("0) 返回");
        ui_bottom();
        ui_hint("操作：输入数字选择 · 0 返回");
        printf("\n选择 [0]: ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin))
            return;

        if (line[0] == '0' || line[0] == '\n')
            return;

        if (line[0] == '1') {
            km_strlcpy(name, ask_line("目标名称", "vm-native"),
                       sizeof(name));
            argv[0] = "kmscope";
            argv[1] = "target";
            argv[2] = "config";
            argv[3] = "--name";
            argv[4] = name;
            argv[5] = NULL;
            (void)run_self(argv, NULL, 0);
            pause_enter();
            continue;
        }

        if (line[0] < '2' || line[0] > '4')
            continue;

        if (geteuid() != 0 && line[0] != '4') {
            printf("\n需要 root：请用 sudo 运行 kmscope tui\n");
            pause_enter();
            continue;
        }

        km_strlcpy(name, ask_line("profile 名称", "vm-native"),
                   sizeof(name));
        snprintf(profile, sizeof(profile), "profiles/%s.json", name);

        argv[0] = "kmscope";
        argv[1] = "target";
        argv[2] = (char *)(line[0] == '2'
                               ? "probe"
                               : (line[0] == '3' ? "gen" : "build"));
        argv[3] = "--profile";
        argv[4] = profile;
        argv[5] = NULL;

        if (line[0] == '3' &&
            ask_line("强制 perf 通道? (y/n)", "n")[0] == 'y') {
            argv[5] = "--transport";
            argv[6] = "perf";
            argv[7] = NULL;
        }

        (void)run_self(argv, NULL, 0);
        give_to_sudo_user("profiles");
        give_to_sudo_user("build/targets");
        pause_enter();
    }
}

int cli_tui(int argc, char **argv)
{
    const char *session_dir = KM_SESSION_DEFAULT_DIR;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--session-dir") == 0 && i + 1 < argc) {
            session_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            printf("用法: kmscope tui [--session-dir <目录>]\n");
            return 0;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            return 2;
        }
    }

    for (;;) {
        char line[32];

        screen_clear();
        ui_top("KERNEL-MEMORY-SCOPE · 终端界面");
        {
            char buf[256];

            snprintf(buf, sizeof(buf), "会话目录  %s", session_dir);
            ui_line(buf);
            snprintf(buf, sizeof(buf), "身份      uid=%d%s   传输 %s",
                     (int)geteuid(),
                     geteuid() == 0 ? "（root）" : "（普通用户）",
                     KM_TUI_TRANSPORT);
            ui_line(buf);
        }
        ui_bottom();

        ui_top("主菜单");
        ui_line("1) 快速体检（10 秒采集 + 补采，结束后直接给结论）");
        ui_line("2) 自定义采集（先选采集选项，再进实时仪表盘）");
        ui_line("3) 最近会话：结论与建议");
        ui_line("4) 目标配置与构建（profile / probe / gen / build）");
        ui_line("5) 停止采集");
        ui_line("6) Buddy 一次性快照");
        ui_line("7) 能力与环境（内核/BTF/tracefs/权限）");
        ui_line("8) 指标与结论说明");
        ui_line("0) 退出");
        ui_bottom();
        ui_hint("操作：输入数字 1-8 选择 · 0 退出");
        printf("\n选择 [0]: ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin))
            break;

        switch (line[0]) {
        case '1': {
            struct capture_opts o;

            memset(&o, 0, sizeof(o));
            o.duration = 10;
            o.bulk_free = 1;
            o.ring_mb = 8;
            o.queue = 65536;
            o.quick_result = 1;
            start_capture(session_dir, &o);
            break;
        }
        case '2':
            do_capture_opts(session_dir);
            break;
        case '3':
            do_conclusion(session_dir);
            break;
        case '4':
            do_target_menu();
            break;
        case '5':
            do_stop();
            break;
        case '6':
            do_snapshot();
            break;
        case '7':
            do_caps();
            break;
        case '8':
            do_help();
            break;
        case '0':
        case '\n':
            return 0;
        default:
            break;
        }
    }
    return 0;
}
