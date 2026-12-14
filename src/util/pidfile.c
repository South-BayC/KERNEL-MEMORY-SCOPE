/*
 * pidfile.c - 采集进程登记文件实现
 *
 * 设计说明见 include/pidfile.h。
 *
 * 实现上刻意只依赖 POSIX 基础接口（open/write/rename/kill），
 * 不使用 flock 或文件锁：
 *   - 锁的持有者被 SIGKILL 后锁会自动释放，但文件内容仍会残留，
 *     反而让"进程是否存活"更难判断；
 *   - pid 文件本身已经携带 pid，用 kill(pid, 0) 判断存活更直接。
 */
#include "pidfile.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"

/* 读取上限：正常内容不到 1 KB，4 KB 足够并能在异常时快速失败 */
#define KM_PIDFILE_READ_CAP 4096

static void set_err(char *errbuf, size_t errlen, const char *fmt, ...)
{
    va_list ap;

    if (!errbuf || errlen == 0)
        return;

    va_start(ap, fmt);
    vsnprintf(errbuf, errlen, fmt, ap);
    va_end(ap);
}

/*
 * 选择默认 pid 文件路径。
 *
 * 为什么不能固定 /run：路线 B（Buddy-only）要求普通用户也能启动，
 * 而 /run 归 root 所有。回退顺序里优先 $XDG_RUNTIME_DIR（每位用户
 * 独立的 tmpfs，权限最干净），最后才用 /tmp 并带上 uid 前缀，
 * 避免不同用户互相覆盖同一个登记文件。
 */
int km_pidfile_default_path(char *buf, size_t len)
{
    const char *xdg;
    int n;

    if (!buf || len == 0)
        return -1;

    buf[0] = '\0';

    if (access("/run", W_OK) == 0) {
        n = snprintf(buf, len, "%s", KM_PIDFILE_DEFAULT);
    } else {
        xdg = getenv("XDG_RUNTIME_DIR");
        if (xdg && xdg[0] != '\0' && access(xdg, W_OK) == 0)
            n = snprintf(buf, len, "%s/kmscope.pid", xdg);
        else
            n = snprintf(buf, len, "/tmp/kmscope-%u.pid",
                         (unsigned)getuid());
    }

    if (n < 0 || (size_t)n >= len) {
        buf[0] = '\0';
        return -1;
    }

    return 0;
}

/*
 * 校验字段中不含换行。
 *
 * 格式是逐行 key=value：值里出现换行会把一行拆成两行，
 * 轻则解析失败，重则伪造出另一个字段（例如 session_dir 里塞 "pid=1"）。
 * 会话目录来自命令行，必须拒绝这种输入。
 */
static int info_is_valid(const struct km_pidfile_info *info)
{
    if (!info || info->pid <= 0)
        return 0;
    if (strchr(info->session_dir, '\n') || strchr(info->session_dir, '\r'))
        return 0;
    if (strchr(info->started_at, '\n') || strchr(info->started_at, '\r'))
        return 0;
    if (strchr(info->state, '\n') || strchr(info->state, '\r'))
        return 0;
    return 1;
}

static int format_info(const struct km_pidfile_info *info, char *buf,
                       size_t cap)
{
    int n;

    n = snprintf(buf, cap,
                 "pid=%d\n"
                 "started_epoch=%lld\n"
                 "started_at=%s\n"
                 "session_dir=%s\n"
                 "state=%s\n",
                 (int)info->pid, info->started_epoch, info->started_at,
                 info->session_dir, info->state);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/*
 * 把记录写入已打开的 fd。
 * 用于 acquire 的独占创建路径：文件一建立就写入完整内容，
 * 避免出现"文件已存在但内容为空"的窗口。
 */
static int write_fd(int fd, const struct km_pidfile_info *info)
{
    char text[KM_PIDFILE_SESSION_LEN + 256];

    if (!info_is_valid(info)) {
        errno = EINVAL;
        return -1;
    }
    if (format_info(info, text, sizeof(text)) != 0) {
        errno = EOVERFLOW;
        return -1;
    }
    if (write_all(fd, text, strlen(text)) != 0)
        return -1;
    return 0;
}

/*
 * 原子替换：写临时文件 -> fsync -> rename。
 *
 * 为什么必须原子：status 可能在采集进程更新会话目录的同时读取，
 * 直接 O_TRUNC 会让它读到半截内容，从而误报"pid 文件损坏"。
 */
static int write_atomic(const char *path, const struct km_pidfile_info *info)
{
    char tmp[KM_PIDFILE_PATH_LEN + 32];
    char text[KM_PIDFILE_SESSION_LEN + 256];
    int fd;
    int saved;
    int n;

    if (!path || !info_is_valid(info)) {
        errno = EINVAL;
        return -1;
    }
    if (format_info(info, text, sizeof(text)) != 0) {
        errno = EOVERFLOW;
        return -1;
    }

    n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;

    if (write_all(fd, text, strlen(text)) != 0) {
        saved = errno;
        close(fd);
        unlink(tmp);
        errno = saved;
        return -1;
    }

    /* fsync：/run 是 tmpfs，这里主要是为了统一语义，代价可忽略 */
    if (fsync(fd) != 0) {
        saved = errno;
        close(fd);
        unlink(tmp);
        errno = saved;
        return -1;
    }

    if (close(fd) != 0) {
        saved = errno;
        unlink(tmp);
        errno = saved;
        return -1;
    }

    if (rename(tmp, path) != 0) {
        saved = errno;
        unlink(tmp);
        errno = saved;
        return -1;
    }
    return 0;
}

static int parse_text(const char *text, struct km_pidfile_info *out,
                      char *errbuf, size_t errlen)
{
    char buf[KM_PIDFILE_READ_CAP];
    char *save = NULL;
    char *line;
    int have_pid = 0;

    if (!text || !out)
        return KM_PIDFILE_ERR;

    memset(out, 0, sizeof(*out));
    km_strlcpy(out->started_at, "unknown", sizeof(out->started_at));
    km_strlcpy(out->state, "running", sizeof(out->state));

    if (strlen(text) >= sizeof(buf)) {
        set_err(errbuf, errlen, "pid 文件内容异常过长");
        return KM_PIDFILE_ERR;
    }
    km_strlcpy(buf, text, sizeof(buf));

    for (line = strtok_r(buf, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq;
        char *key;
        char *val;

        km_trim(line);
        if (line[0] == '\0' || line[0] == '#')
            continue;

        eq = strchr(line, '=');
        if (!eq) {
            set_err(errbuf, errlen, "pid 文件格式错误：缺少 '='（%s）", line);
            return KM_PIDFILE_ERR;
        }
        *eq = '\0';
        key = line;
        val = eq + 1;
        km_trim(key);
        km_trim(val);

        if (strcmp(key, "pid") == 0) {
            char *end = NULL;
            long v;

            errno = 0;
            v = strtol(val, &end, 10);
            if (errno != 0 || end == val || *end != '\0' || v <= 0 ||
                v > INT_MAX) {
                set_err(errbuf, errlen, "pid 文件中的 pid 无效：'%s'", val);
                return KM_PIDFILE_ERR;
            }
            out->pid = (pid_t)v;
            have_pid = 1;
        } else if (strcmp(key, "started_epoch") == 0) {
            char *end = NULL;
            long long v;

            errno = 0;
            v = strtoll(val, &end, 10);
            if (errno != 0 || end == val || *end != '\0') {
                set_err(errbuf, errlen, "started_epoch 无效：'%s'", val);
                return KM_PIDFILE_ERR;
            }
            out->started_epoch = v;
        } else if (strcmp(key, "started_at") == 0) {
            if (strlen(val) >= sizeof(out->started_at)) {
                set_err(errbuf, errlen, "started_at 过长");
                return KM_PIDFILE_ERR;
            }
            km_strlcpy(out->started_at, val, sizeof(out->started_at));
        } else if (strcmp(key, "session_dir") == 0) {
            if (strlen(val) >= sizeof(out->session_dir)) {
                set_err(errbuf, errlen, "session_dir 过长");
                return KM_PIDFILE_ERR;
            }
            km_strlcpy(out->session_dir, val, sizeof(out->session_dir));
        } else if (strcmp(key, "state") == 0) {
            if (strlen(val) >= sizeof(out->state)) {
                set_err(errbuf, errlen, "state 过长");
                return KM_PIDFILE_ERR;
            }
            km_strlcpy(out->state, val, sizeof(out->state));
        }
        /* 未知字段忽略：为后续版本增加字段留出兼容空间 */
    }

    if (!have_pid) {
        set_err(errbuf, errlen, "pid 文件缺少 pid 字段");
        return KM_PIDFILE_ERR;
    }
    return KM_PIDFILE_OK;
}

int km_pidfile_read(const char *path, struct km_pidfile_info *out,
                    char *errbuf, size_t errlen)
{
    char text[KM_PIDFILE_READ_CAP];
    size_t len = 0;
    int truncated = 0;
    int rc;

    if (!path || !out) {
        set_err(errbuf, errlen, "参数无效");
        return KM_PIDFILE_ERR;
    }

    rc = km_read_small_file(path, text, sizeof(text), &len, &truncated);
    if (rc != 0) {
        if (rc == -ENOENT)
            return KM_PIDFILE_MISSING;
        set_err(errbuf, errlen, "读取 %s 失败：%s", path,
                km_errno_text(-rc));
        return KM_PIDFILE_ERR;
    }
    (void)len;

    if (truncated) {
        set_err(errbuf, errlen, "pid 文件内容异常过长：%s", path);
        return KM_PIDFILE_ERR;
    }
    return parse_text(text, out, errbuf, errlen);
}

int km_pidfile_write(const char *path, const struct km_pidfile_info *info)
{
    return (write_atomic(path, info) == 0) ? KM_PIDFILE_OK : KM_PIDFILE_ERR;
}

int km_pidfile_acquire(const char *path, struct km_pidfile_info *out,
                       char *errbuf, size_t errlen)
{
    struct km_pidfile_info info;
    int attempt;

    if (!path || !out) {
        set_err(errbuf, errlen, "参数无效");
        return KM_PIDFILE_ERR;
    }

    /*
     * 最多两轮：
     *   第 1 轮正常尝试；
     *   若发现残留（进程已死）则改名核对后进入第 2 轮重新独占创建。
     * 第 2 轮仍失败说明有并发实例抢先，按 BUSY 处理。
     */
    for (attempt = 0; attempt < 2; attempt++) {
        int fd;
        int rc;

        fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd >= 0) {
            int saved;

            memset(&info, 0, sizeof(info));
            info.pid = getpid();
            info.started_epoch = (long long)time(NULL);
            km_utc_now_iso8601(info.started_at, sizeof(info.started_at));
            km_strlcpy(info.state, "running", sizeof(info.state));

            if (write_fd(fd, &info) != 0 || fsync(fd) != 0) {
                saved = errno;
                close(fd);
                unlink(path);
                set_err(errbuf, errlen, "写入 %s 失败：%s", path,
                        km_errno_text(saved));
                return KM_PIDFILE_ERR;
            }
            if (close(fd) != 0) {
                saved = errno;
                unlink(path);
                set_err(errbuf, errlen, "关闭 %s 失败：%s", path,
                        km_errno_text(saved));
                return KM_PIDFILE_ERR;
            }
            *out = info;
            return KM_PIDFILE_OK;
        }

        if (errno != EEXIST) {
            set_err(errbuf, errlen, "创建 %s 失败：%s", path,
                    km_errno_text(errno));
            return KM_PIDFILE_ERR;
        }

        rc = km_pidfile_read(path, &info, errbuf, errlen);
        if (rc == KM_PIDFILE_MISSING)
            continue; /* 竞态：刚被删除，重试 */
        if (rc != KM_PIDFILE_OK) {
            /*
             * 内容损坏时绝不覆盖：里面可能记录着一个仍在运行的实例，
             * 覆盖会让它失去登记，stop 再也找不到它。
             */
            if (errbuf && errlen > 0 && errbuf[0] == '\0')
                set_err(errbuf, errlen, "pid 文件损坏，请人工检查后删除：%s",
                        path);
            return KM_PIDFILE_ERR;
        }

        /*
         * km_pid_alive 返回 -1（无法判断）时按存活处理：
         * 宁可拒绝启动并让使用者确认，也不要误杀或重复采集。
         */
        if (km_pid_alive(info.pid) != 0) {
            *out = info;
            return KM_PIDFILE_BUSY;
        }

        /*
         * 接管残留前先把文件原子改名，再核对内容。
         *
         * 直接 unlink 存在 TOCTOU：另一个实例可能已经删掉残留并建了新文件，
         * 我们的 unlink 就会删掉它刚写好的登记，导致 stop 找不到它。
         * rename 之后核对 pid，能区分"还是刚才那个残留"与"已被别人接管"。
         */
        {
            char stale_tmp[KM_PIDFILE_PATH_LEN + 32];
            struct km_pidfile_info moved;
            char merr[256];
            int n;

            n = snprintf(stale_tmp, sizeof(stale_tmp), "%s.stale.%d", path,
                         (int)getpid());
            if (n < 0 || (size_t)n >= sizeof(stale_tmp)) {
                set_err(errbuf, errlen, "pid 文件路径过长：%s", path);
                return KM_PIDFILE_ERR;
            }

            if (rename(path, stale_tmp) != 0) {
                if (errno == ENOENT)
                    continue; /* 竞态：刚被删除，重试 */
                set_err(errbuf, errlen, "接管残留 %s 失败：%s", path,
                        km_errno_text(errno));
                return KM_PIDFILE_ERR;
            }

            merr[0] = '\0';
            if (km_pidfile_read(stale_tmp, &moved, merr, sizeof(merr)) !=
                    KM_PIDFILE_OK ||
                moved.pid != info.pid || km_pid_alive(moved.pid) != 0) {
                /*
                 * 内容已不是刚才判定的残留：说明有并发实例抢先接管。
                 * 尽力放回；放不回也不能删除——那可能是别人唯一的登记。
                 */
                if (rename(stale_tmp, path) != 0) {
                    set_err(errbuf, errlen,
                            "检测到并发接管，残留副本保留在 %s，请人工检查",
                            stale_tmp);
                    return KM_PIDFILE_ERR;
                }
                if (km_pidfile_read(path, out, errbuf, errlen) ==
                    KM_PIDFILE_OK)
                    return KM_PIDFILE_BUSY;
                set_err(errbuf, errlen, "并发接管 %s 时状态不一致", path);
                return KM_PIDFILE_ERR;
            }

            /* 确认是同一个残留，删除临时副本后重新独占创建 */
            unlink(stale_tmp);
        }
    }

    if (km_pidfile_read(path, out, errbuf, errlen) == KM_PIDFILE_OK)
        return KM_PIDFILE_BUSY;
    set_err(errbuf, errlen, "无法创建 %s：并发争用或文件系统异常", path);
    return KM_PIDFILE_ERR;
}

int km_pidfile_update(const char *path, const char *session_dir)
{
    struct km_pidfile_info info;
    char errbuf[256];

    if (!path || !session_dir)
        return KM_PIDFILE_ERR;

    errbuf[0] = '\0';
    if (km_pidfile_read(path, &info, errbuf, sizeof(errbuf)) != KM_PIDFILE_OK)
        return KM_PIDFILE_ERR;

    if (info.pid != getpid())
        return KM_PIDFILE_ERR;

    if (strlen(session_dir) >= sizeof(info.session_dir))
        return KM_PIDFILE_ERR;
    km_strlcpy(info.session_dir, session_dir, sizeof(info.session_dir));

    return (write_atomic(path, &info) == 0) ? KM_PIDFILE_OK : KM_PIDFILE_ERR;
}

int km_pidfile_release(const char *path)
{
    struct km_pidfile_info info;
    char errbuf[256];
    int rc;

    if (!path)
        return KM_PIDFILE_ERR;

    errbuf[0] = '\0';
    rc = km_pidfile_read(path, &info, errbuf, sizeof(errbuf));
    if (rc == KM_PIDFILE_MISSING)
        return KM_PIDFILE_OK;
    if (rc != KM_PIDFILE_OK)
        return KM_PIDFILE_ERR;

    /* 不是自己的登记：不动它 */
    if (info.pid != getpid())
        return KM_PIDFILE_OK;

    if (unlink(path) != 0 && errno != ENOENT)
        return KM_PIDFILE_ERR;
    return KM_PIDFILE_OK;
}

int km_pidfile_remove_stale(const char *path, pid_t expect_pid)
{
    struct km_pidfile_info info;
    char errbuf[256];
    int rc;

    if (!path || expect_pid <= 0)
        return KM_PIDFILE_ERR;

    errbuf[0] = '\0';
    rc = km_pidfile_read(path, &info, errbuf, sizeof(errbuf));
    if (rc == KM_PIDFILE_MISSING)
        return KM_PIDFILE_OK;
    if (rc != KM_PIDFILE_OK)
        return KM_PIDFILE_ERR;

    if (info.pid != expect_pid)
        return KM_PIDFILE_OK;
    if (km_pid_alive(info.pid) != 0)
        return KM_PIDFILE_OK;

    if (unlink(path) != 0 && errno != ENOENT)
        return KM_PIDFILE_ERR;
    return KM_PIDFILE_OK;
}

int km_pid_alive(pid_t pid)
{
    if (pid <= 0)
        return 0;

    if (kill(pid, 0) == 0)
        return 1;
    if (errno == EPERM)
        return 1; /* 进程存在，只是无权向它发信号 */
    if (errno == ESRCH)
        return 0;
    return -1;
}

int km_pid_comm(pid_t pid, char *out, size_t outlen)
{
    char path[64];
    FILE *fp;
    size_t len;

    if (!out || outlen == 0 || pid <= 0)
        return -1;

    out[0] = '\0';
    if (snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid) >=
        (int)sizeof(path))
        return -1;

    fp = fopen(path, "r");
    if (!fp)
        return -1;

    if (fgets(out, (int)outlen, fp) == NULL) {
        fclose(fp);
        out[0] = '\0';
        return -1;
    }
    fclose(fp);

    km_trim(out);
    len = strlen(out);
    return len > 0 ? 0 : -1;
}
