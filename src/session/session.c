/*
 * session.c - 会话持久化实现
 *
 * 设计依据与文件布局见 include/session.h
 *
 * 实现要点
 * ========
 * 1. 所有写入走「临时文件 + rename」：避免写到一半被中断留下半截 JSON。
 *    这对会话文件的完整性很重要——report 会解析这些文件，半截 JSON 会被拒绝。
 * 2. 写入失败不中断采集：记录计数，结束时报错。
 * 3. 不用递归删除：本模块从不删除用户数据。
 */
#include "session.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"

/* 会话目录下允许写入的文件名白名单长度上限（防御超长名字） */
#define KM_SESSION_NAME_MAX 64

struct km_session {
    char id[KM_SESSION_ID_LEN];
    char dir[KM_SESSION_PATH_LEN];
    struct session_meta meta;
    uint64_t write_failures;
    int meta_dirty; /* meta 是否需要重新落盘 */
};

struct km_session_reader {
    char dir[KM_SESSION_PATH_LEN];
    struct session_meta meta;
};

/* ------------------------------------------------------------------ */
/* 目录与路径                                                          */
/* ------------------------------------------------------------------ */

int km_mkdir_p(const char *path)
{
    char tmp[KM_SESSION_PATH_LEN];
    size_t len;
    size_t i;

    if (!path || !*path)
        return -1;

    len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);

    /* 去掉末尾斜杠（根目录除外） */
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';

    for (i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];

            tmp[i] = '\0';
            if (tmp[0] != '\0') {
                if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
                    return -1;
            }
            tmp[i] = saved;
        }
    }

    return 0;
}

/*
 * 进程内会话序号。
 *
 * 为什么需要它：单靠时钟无法保证唯一。
 *   - 本机实测 CLOCK_REALTIME 的粒度可能粗于 1 微秒（某些虚拟化平台更差），
 *     同一纳秒值被两次调用读到是完全可能的；
 *   - NTP 校时可能让时钟回拨，纳秒值不再单调。
 *
 * 序号用 __sync_fetch_and_add 保证多线程下也不重复。
 * 它只在进程内保证唯一；跨进程由 pid 区分，跨重启由时间戳区分。
 */
static unsigned long g_session_seq = 0;

/*
 * 会话 ID 格式：
 *   YYYYMMDD-HHMMSS-<纳秒9位>-<pid>-<序号>
 * 例：20261125-131502-123456789-4567-3
 *
 * 长度上限核算（64 字节足够）：
 *   15 + 1 + 9 + 1 + 7(pid 上限) + 1 + 6(序号) = 40
 */
int session_generate_id(char *out, size_t outlen)
{
    struct timespec ts;
    struct tm tm_utc;
    time_t now;
    unsigned long seq;

    /*
     * 48 是上面格式的最坏情况长度（不含序号极端位数）。
     * 设得比实际略宽，避免调用方传 40 字节缓冲时被静默截断。
     */
    if (!out || outlen < 48)
        return -1;

    now = time(NULL);
    if (!gmtime_r(&now, &tm_utc))
        return -1;

    /*
     * 用 UTC 而非本地时间：会话文件可能被拷贝到不同时区的机器上分析，
     * UTC 避免歧义。设计书 §17.1 要求时间戳标明基准。
     */
    if (strftime(out, outlen, "%Y%m%d-%H%M%S", &tm_utc) == 0)
        return -1;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return -1;

    seq = __sync_fetch_and_add(&g_session_seq, 1);

    {
        size_t used = strlen(out);
        int n = snprintf(out + used, outlen - used, "-%09ld-%d-%lu",
                         (long)ts.tv_nsec, (int)getpid(), seq);

        /*
         * snprintf 返回"本应写入的长度"。>= 剩余容量说明被截断，
         * 此时必须失败——截断的 ID 可能丢掉序号，重新变得不唯一。
         */
        if (n < 0 || (size_t)n >= outlen - used)
            return -1;
    }

    return 0;
}

void session_sources_text(uint32_t sources, char *out, size_t outlen)
{
    size_t used = 0;
    int first = 1;

    if (!out || outlen == 0)
        return;
    out[0] = '\0';

    {
        static const struct {
            uint32_t bit;
            const char *name;
        } items[] = {
            { KM_SESSION_SRC_HEAP, "heap" },
            { KM_SESSION_SRC_BUDDY, "buddy" },
            { KM_SESSION_SRC_STACKS, "stacks" },
            { KM_SESSION_SRC_CACHE_FREE, "cache_free" },
            { KM_SESSION_SRC_BULK_FREE, "bulk_free" },
            { KM_SESSION_SRC_PAGE_FAIL, "page_fail" },
        };
        size_t i;

        for (i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
            int n;

            if (!(sources & items[i].bit))
                continue;

            n = snprintf(out + used, outlen - used, "%s%s",
                         first ? "" : "+", items[i].name);
            if (n < 0 || (size_t)n >= outlen - used)
                return;
            used += (size_t)n;
            first = 0;
        }
    }

    if (first) {
        /* 一个都没有：明确写 none，不写空串 */
        km_strlcpy(out, "none", outlen);
    }
}

/* ------------------------------------------------------------------ */
/* 元数据渲染                                                          */
/* ------------------------------------------------------------------ */

static void render_meta_json(const struct session_meta *m, char *out,
                             size_t outlen)
{
    char sources[128];
    double collect = (m->collect_seconds > 0.0) ? m->collect_seconds
                                                : m->duration_seconds;
    double wall = (m->wall_seconds > 0.0) ? m->wall_seconds : collect;
    double span = (m->event_span_seconds > 0.0) ? m->event_span_seconds
                                                : collect;

    session_sources_text(m->data_sources, sources, sizeof(sources));

    snprintf(out, outlen,
             "{\n"
             "  \"schema_version\": %d,\n"
             "  \"session_id\": \"%s\",\n"
             "  \"tool\": \"kmscope\",\n"
             "  \"tool_version\": \"%s\",\n"
             "  \"created_at_utc\": \"%s\",\n"
             "  \"finished_at_utc\": \"%s\",\n"
             "  \"clock_source\": \"CLOCK_MONOTONIC (all durations)\",\n"
             "  \"target\": {\n"
             "    \"kernel_release\": \"%s\",\n"
             "    \"arch\": \"%s\",\n"
             "    \"hostname\": \"%s\",\n"
             "    \"cpu_count\": %llu,\n"
             "    \"page_size\": %llu\n"
             "  },\n"
             "  \"duration_seconds\": %.3f,\n"
             "  \"collect_seconds\": %.3f,\n"
             "  \"wall_seconds\": %.3f,\n"
             "  \"event_span_seconds\": %.3f,\n"
             "  \"data_sources\": \"%s\",\n"
             "  \"data_sources_bits\": %u,\n"
             "  \"fingerprint\": {\n"
             "    \"algorithm\": \"%s\",\n"
             "    \"algorithm_version\": %d,\n"
             "    \"stack_max_depth\": %d,\n"
             "    \"symbol_source\": \"%s\"\n"
             "  }\n"
             "}\n",
             m->schema_version, m->session_id, m->tool_version,
             m->created_at_utc,
             m->finished_at_utc[0] ? m->finished_at_utc : "",
             m->kernel_release, m->arch, m->hostname,
             (unsigned long long)m->cpu_count,
             (unsigned long long)m->page_size, m->duration_seconds,
             collect, wall, span,
             sources,
             (unsigned)m->data_sources,
             m->fingerprint_algorithm[0] ? m->fingerprint_algorithm
                                         : "（未启用指纹）",
             m->fingerprint_algorithm_version, m->stack_max_depth,
             m->symbol_source[0] ? m->symbol_source : "（未加载）");
}

/* ------------------------------------------------------------------ */
/* 写入（原子化）                                                      */
/* ------------------------------------------------------------------ */

/*
 * 原子写文件：先写 <path>.tmp，成功后 rename 到 <path>。
 *
 * 为什么必须原子：
 *   如果写到一半被 Ctrl-C 或磁盘满打断，留下的是半截 JSON。
 *   之后 report 解析这个文件会失败，而使用者看到的是"会话损坏"，
 *   很难判断是采集问题还是保存问题。原子写让文件要么完整要么不存在。
 */
static int write_atomic(const char *path, const char *content, size_t len)
{
    char tmp[KM_SESSION_PATH_LEN + 8];
    FILE *fp;
    int n;

    n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -1;

    fp = fopen(tmp, "wb");
    if (!fp)
        return -1;

    /*
     * 会话文件含 PID、内核地址与调用栈（§19.3 安全要求）。
     * fopen 受 umask 影响，可能落到 0644；这里显式收紧到 0600，
     * 不依赖进程启动环境。
     *
     * 失败不阻断写入：部分文件系统（如虚拟机共享目录 vboxsf/hgfs）
     * 不支持 chmod，此时硬失败会让整个会话保存不了——
     * 数据完整性优先。权限是否真正生效由调用方/测试自行核对。
     */
    (void)fchmod(fileno(fp), 0600);

    if (len > 0 && fwrite(content, 1, len, fp) != len) {
        fclose(fp);
        unlink(tmp);
        return -1;
    }

    /*
     * fclose 必须检查：磁盘满（ENOSPC）常在 flush 阶段暴露。
     * 只检查 fwrite 会得到"写成功"的假象，而文件是截断的。
     */
    if (fclose(fp) != 0) {
        unlink(tmp);
        return -1;
    }

    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }

    return 0;
}

/* 校验文件名：只允许安全字符，防止路径穿越 */
static int valid_name(const char *name)
{
    size_t i;
    size_t len;

    if (!name || !*name)
        return 0;

    len = strlen(name);
    if (len > KM_SESSION_NAME_MAX)
        return 0;

    for (i = 0; i < len; i++) {
        char c = name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return 0;
    }

    /* 不允许以 . 开头（避免 . / .. / 隐藏文件） */
    if (name[0] == '.')
        return 0;

    return 1;
}

/* ------------------------------------------------------------------ */
/* 生命周期                                                            */
/* ------------------------------------------------------------------ */

/*
 * 创建本次会话的叶子目录。
 *
 * 为什么不用 km_mkdir_p(s->dir)：
 *   它对 EEXIST 返回成功，无法区分「目录是我刚建的」与「目录已存在」。
 *   若两次会话拿到同名（跨进程 pid 复用 + 同纳秒，概率极低但非零；
 *   或上一次运行留下同名目录），后一个会写进前一个的目录，
 *   两边数据混在一起——而且 report 会照常解析，看不出异常。
 *
 * 所以这里对叶子目录用 mkdir() 并检查 EEXIST，冲突时追加 -1/-2 重试。
 * 会话 ID 必须与实际目录名保持一致，否则 meta.json 里的 session_id
 * 会指向一个不存在的目录名。
 */
static int create_session_dir(struct km_session *s, const char *base)
{
    char candidate[KM_SESSION_ID_LEN];
    int attempt;

    km_strlcpy(candidate, s->id, sizeof(candidate));

    for (attempt = 0; attempt < 100; attempt++) {
        int n;

        if (attempt == 0)
            n = snprintf(s->dir, sizeof(s->dir), "%s/%s", base, candidate);
        else
            n = snprintf(s->dir, sizeof(s->dir), "%s/%s-%d", base, candidate,
                         attempt);

        if (n < 0 || (size_t)n >= sizeof(s->dir))
            return -1;

        if (mkdir(s->dir, 0700) == 0) {
            const char *base_name = strrchr(s->dir, '/');

            base_name = base_name ? base_name + 1 : s->dir;

            /*
             * 目录名带后缀时可能超出 ID 容量。宁可失败也不截断：
             * 截断会让 session_id 与实际目录名对不上。
             * 这里已经建出目录，失败前必须删掉，否则留下空目录。
             */
            if (strlen(base_name) >= sizeof(s->id)) {
                rmdir(s->dir);
                return -1;
            }

            km_strlcpy(s->id, base_name, sizeof(s->id));
            return 0;
        }

        if (errno != EEXIST)
            return -1;
    }

    /* 连试 100 次都撞名，说明环境异常，交回给调用方报错 */
    return -1;
}

int session_create(const char *base_dir, struct km_session **out,
                   char *errbuf, size_t errlen)
{
    struct km_session *s;
    const char *base = base_dir ? base_dir : KM_SESSION_DEFAULT_DIR;
    struct tm tm_utc;
    time_t now;

    if (!out)
        return -1;
    *out = NULL;

    s = calloc(1, sizeof(*s));
    if (!s) {
        if (errbuf)
            snprintf(errbuf, errlen, "内存不足（会话句柄）");
        return -1;
    }

    if (session_generate_id(s->id, sizeof(s->id)) != 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "生成会话 ID 失败");
        free(s);
        return -1;
    }

    /* 先确保根目录存在（语义同 mkdir -p），再建叶子目录 */
    if (km_mkdir_p(base) != 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "无法创建会话根目录 %s（errno=%d）", base,
                     errno);
        free(s);
        return -1;
    }

    if (create_session_dir(s, base) != 0) {
        if (errbuf)
            snprintf(errbuf, errlen, "无法创建会话目录 %s/%s（errno=%d）",
                     base, s->id, errno);
        free(s);
        return -1;
    }

    /* 初始化元数据 */
    s->meta.schema_version = KMSCOPE_SCHEMA_VERSION;
    km_strlcpy(s->meta.session_id, s->id, sizeof(s->meta.session_id));
    km_strlcpy(s->meta.tool_version, KMSCOPE_VERSION,
               sizeof(s->meta.tool_version));

    now = time(NULL);
    if (gmtime_r(&now, &tm_utc)) {
        if (strftime(s->meta.created_at_utc, sizeof(s->meta.created_at_utc),
                     "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0)
            s->meta.created_at_utc[0] = '\0';
    }

    /* 立即落盘 meta，让会话在采集期间就已可见 */
    s->meta_dirty = 1;
    {
        char buf[2048];
        char path[KM_SESSION_PATH_LEN + 32];

        render_meta_json(&s->meta, buf, sizeof(buf));
        snprintf(path, sizeof(path), "%s/meta.json", s->dir);
        if (write_atomic(path, buf, strlen(buf)) != 0) {
            if (errbuf)
                snprintf(errbuf, errlen, "无法写入 meta.json（errno=%d）",
                         errno);
            free(s);
            return -1;
        }
        s->meta_dirty = 0;
    }

    *out = s;
    return 0;
}

const char *session_id(const struct km_session *s)
{
    return s ? s->id : "";
}

const char *session_path(const struct km_session *s)
{
    return s ? s->dir : "";
}

void session_set_meta(struct km_session *s, const struct session_meta *meta)
{
    if (!s || !meta)
        return;

    /* 保留 create 时生成的 ID 与创建时间（调用方可能没有填写） */
    s->meta = *meta;
    if (s->meta.session_id[0] == '\0')
        km_strlcpy(s->meta.session_id, s->id, sizeof(s->meta.session_id));
    s->meta_dirty = 1;
}

struct session_meta *session_meta_mutable(struct km_session *s)
{
    if (!s)
        return NULL;
    s->meta_dirty = 1;
    return &s->meta;
}

int session_write_json(struct km_session *s, const char *name,
                       const char *content)
{
    char path[KM_SESSION_PATH_LEN + KM_SESSION_NAME_MAX + 8];
    int n;

    if (!s || !content)
        return -1;

    if (!valid_name(name)) {
        s->write_failures++;
        return -1;
    }

    n = snprintf(path, sizeof(path), "%s/%s", s->dir, name);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        s->write_failures++;
        return -1;
    }

    if (write_atomic(path, content, strlen(content)) != 0) {
        s->write_failures++;
        return -1;
    }

    return 0;
}

int session_finish(struct km_session *s)
{
    char buf[2048];
    char path[KM_SESSION_PATH_LEN + 32];
    struct timespec ts;
    struct tm tm_utc;

    if (!s)
        return -1;

    if (clock_gettime(CLOCK_REALTIME, &ts) == 0 &&
        gmtime_r(&ts.tv_sec, &tm_utc)) {
        if (strftime(s->meta.finished_at_utc,
                     sizeof(s->meta.finished_at_utc),
                     "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0)
            s->meta.finished_at_utc[0] = '\0';
    }

    render_meta_json(&s->meta, buf, sizeof(buf));
    snprintf(path, sizeof(path), "%s/meta.json", s->dir);

    if (write_atomic(path, buf, strlen(buf)) != 0) {
        s->write_failures++;
        return -1;
    }

    return s->write_failures == 0 ? 0 : -1;
}

uint64_t session_write_failures(const struct km_session *s)
{
    return s ? s->write_failures : 0;
}

void session_close(struct km_session *s)
{
    free(s);
}

/* ------------------------------------------------------------------ */
/* 读取                                                                */
/* ------------------------------------------------------------------ */

/* 从 meta.json 里粗暴提取字符串字段。够用且不引入解析依赖。 */
static int extract_str(const char *json, const char *key, char *out,
                       size_t outlen)
{
    char pat[96];
    const char *p;

    if (!json || !key || !out || outlen == 0)
        return -1;

    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p)
        return -1;

    p = strchr(p + strlen(pat), ':');
    if (!p)
        return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != '"')
        return -1;
    p++;

    {
        size_t i = 0;

        while (*p && *p != '"' && i + 1 < outlen) {
            if (*p == '\\' && p[1]) {
                p++;
                switch (*p) {
                case 'n':
                    out[i++] = '\n';
                    break;
                case 't':
                    out[i++] = '\t';
                    break;
                default:
                    out[i++] = *p;
                    break;
                }
                p++;
                continue;
            }
            out[i++] = *p++;
        }
        out[i] = '\0';
    }

    return 0;
}

static int extract_u64(const char *json, const char *key, uint64_t *out)
{
    char pat[96];
    const char *p;
    char *end = NULL;

    if (!json || !key || !out)
        return -1;

    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p)
        return -1;

    p = strchr(p + strlen(pat), ':');
    if (!p)
        return -1;

    p++;
    while (*p == ' ' || *p == '\t')
        p++;

    errno = 0;
    {
        unsigned long long v = strtoull(p, &end, 10);

        if (end == p || errno == ERANGE)
            return -1;
        *out = (uint64_t)v;
    }
    return 0;
}

/*
 * 取浮点字段（duration_seconds）。
 *
 * 单独实现而不是复用 extract_u64：秒数是小数，
 * 用整数解析会把 12.5 读成 12，报告里的观测时长会静默少一截。
 */
static int extract_double(const char *json, const char *key, double *out)
{
    char pat[96];
    const char *p;
    char *end = NULL;

    if (!json || !key || !out)
        return -1;

    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p)
        return -1;

    p = strchr(p + strlen(pat), ':');
    if (!p)
        return -1;

    p++;
    while (*p == ' ' || *p == '\t')
        p++;

    errno = 0;
    {
        double v = strtod(p, &end);

        if (end == p || errno == ERANGE)
            return -1;
        *out = v;
    }
    return 0;
}

int session_reader_open(const char *session_dir, struct km_session_reader **out,
                        char *errbuf, size_t errlen)
{
    struct km_session_reader *r;
    char path[KM_SESSION_PATH_LEN + 32];
    FILE *fp;
    char *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    int rc = 0;

    if (!out || !session_dir)
        return -1;
    *out = NULL;

    if (!km_path_is_dir(session_dir)) {
        if (errbuf)
            snprintf(errbuf, errlen, "会话目录不存在或不是目录: %s",
                     session_dir);
        return -1;
    }

    r = calloc(1, sizeof(*r));
    if (!r) {
        if (errbuf)
            snprintf(errbuf, errlen, "内存不足（会话读取句柄）");
        return -1;
    }
    km_strlcpy(r->dir, session_dir, sizeof(r->dir));

    snprintf(path, sizeof(path), "%s/meta.json", session_dir);
    fp = fopen(path, "rb");
    if (!fp) {
        if (errbuf)
            snprintf(errbuf, errlen, "无法打开 %s（errno=%d）", path, errno);
        free(r);
        return -2;
    }

    /* 读入整个 meta.json（不可避免地要读完） */
    for (;;) {
        size_t n;

        if (len + 4096 + 1 > cap) {
            size_t ncap = cap ? cap * 2 : 8192;
            char *nb = realloc(buf, ncap);

            if (!nb) {
                free(buf);
                fclose(fp);
                free(r);
                if (errbuf)
                    snprintf(errbuf, errlen, "内存不足（读取 meta.json）");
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
                free(r);
                if (errbuf)
                    snprintf(errbuf, errlen, "读取 meta.json 失败");
                return -1;
            }
            break;
        }
    }
    fclose(fp);
    buf[len] = '\0';

    /* 提取字段。缺失不算错误，后续按空值处理。 */
    extract_str(buf, "session_id", r->meta.session_id,
                sizeof(r->meta.session_id));
    extract_str(buf, "tool_version", r->meta.tool_version,
                sizeof(r->meta.tool_version));
    extract_str(buf, "created_at_utc", r->meta.created_at_utc,
                sizeof(r->meta.created_at_utc));
    extract_str(buf, "finished_at_utc", r->meta.finished_at_utc,
                sizeof(r->meta.finished_at_utc));
    extract_str(buf, "kernel_release", r->meta.kernel_release,
                sizeof(r->meta.kernel_release));
    extract_str(buf, "arch", r->meta.arch, sizeof(r->meta.arch));
    extract_str(buf, "hostname", r->meta.hostname, sizeof(r->meta.hostname));
    extract_u64(buf, "cpu_count", &r->meta.cpu_count);
    extract_u64(buf, "page_size", &r->meta.page_size);

    /*
     * 观测时长与数据源位标志必须一起读回。
     *
     * 少了这两项，report 会显示"观测时长 0.00 秒"和
     * "没有任何数据源被启用"——对一份完全正常的会话给出错误结论。
     * 这正是"报告必须可复核"要求下不能容忍的静默错误。
     */
    extract_double(buf, "duration_seconds", &r->meta.duration_seconds);
    /*
     * 旧会话没有这三个字段：缺省时回退到 duration_seconds，
     * 保证 report 对历史会话仍能显示一个合理的时长。
     */
    r->meta.collect_seconds = r->meta.duration_seconds;
    r->meta.wall_seconds = r->meta.duration_seconds;
    r->meta.event_span_seconds = r->meta.duration_seconds;
    extract_double(buf, "collect_seconds", &r->meta.collect_seconds);
    extract_double(buf, "wall_seconds", &r->meta.wall_seconds);
    extract_double(buf, "event_span_seconds", &r->meta.event_span_seconds);

    {
        uint64_t bits = 0;

        if (extract_u64(buf, "data_sources_bits", &bits) == 0)
            r->meta.data_sources = (uint32_t)bits;
    }

    {
        uint64_t sv = 0;

        if (extract_u64(buf, "schema_version", &sv) == 0)
            r->meta.schema_version = (int)sv;
        else
            r->meta.schema_version = -1;
    }

    /*
     * 指纹算法与版本（§11.3）。
     *
     * 缺这两个字段时不能默认成某个值——旧会话确实没记录过，
     * 默认为"当前算法"会谎报"两者可比"。保持空串/0，
     * 由 diff 等消费者判断"不可比较"。
     */
    extract_str(buf, "algorithm", r->meta.fingerprint_algorithm,
                sizeof(r->meta.fingerprint_algorithm));
    extract_str(buf, "symbol_source", r->meta.symbol_source,
                sizeof(r->meta.symbol_source));
    {
        uint64_t v = 0;

        if (extract_u64(buf, "algorithm_version", &v) == 0)
            r->meta.fingerprint_algorithm_version = (int)v;
        if (extract_u64(buf, "stack_max_depth", &v) == 0)
            r->meta.stack_max_depth = (int)v;
    }

    if (r->meta.session_id[0] == '\0') {
        /* 没有 session_id 说明这不是本工具写的 meta.json */
        rc = -2;
        if (errbuf)
            snprintf(errbuf, errlen,
                     "%s 不是有效的会话文件（缺少 session_id）", path);
    } else if (r->meta.schema_version > KMSCOPE_SCHEMA_VERSION) {
        rc = -3;
        if (errbuf)
            snprintf(errbuf, errlen,
                     "会话 schema_version=%d 高于本工具支持的 %d，"
                     "请升级工具",
                     r->meta.schema_version, KMSCOPE_SCHEMA_VERSION);
    }

    free(buf);

    if (rc != 0) {
        free(r);
        return rc;
    }

    *out = r;
    return 0;
}

const struct session_meta *session_reader_meta(const struct km_session_reader *r)
{
    return r ? &r->meta : NULL;
}

char *session_reader_read_file(const struct km_session_reader *r,
                               const char *name, size_t *out_len)
{
    char path[KM_SESSION_PATH_LEN + KM_SESSION_NAME_MAX + 8];
    FILE *fp;
    char *buf;
    long size;
    size_t got;

    if (out_len)
        *out_len = 0;

    if (!r || !valid_name(name))
        return NULL;

    snprintf(path, sizeof(path), "%s/%s", r->dir, name);

    fp = fopen(path, "rb");
    if (!fp)
        return NULL;

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0 || size > (long)(64 * 1024 * 1024)) {
        /* 单文件超过 64 MB 视为异常（防御损坏或非本工具的文件） */
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    buf = malloc((size_t)size + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }

    got = fread(buf, 1, (size_t)size, fp);
    fclose(fp);

    if (got != (size_t)size) {
        free(buf);
        return NULL;
    }

    buf[got] = '\0';
    if (out_len)
        *out_len = got;
    return buf;
}

void session_reader_close(struct km_session_reader *r)
{
    free(r);
}
