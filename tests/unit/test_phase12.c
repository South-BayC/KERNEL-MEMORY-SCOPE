/*
 * test_phase12.c - 阶段 12 单元测试：pid 文件与 status/stop 的基础设施
 *
 * 设计依据：设计文档 V1.1 §18.1（status / stop）、§17.3（错误处理）
 *
 * 为什么必须测
 * ==========
 * pid 文件是 stop 的唯一输入。它出错的两个后果都很严重：
 *   1. 误判"没在运行" -> 使用者以为已停止，实际采集还在写盘；
 *   2. pid 被复用后仍发信号 -> 杀掉一个无关进程。
 *
 * 因此重点验证：
 *   - 独占创建（第二个实例必须被拒绝）
 *   - 残留接管（进程已死时不能永久拒绝启动）
 *   - 损坏文件不覆盖（避免抹掉仍在运行的实例登记）
 *   - 归属校验（release / update 不能操作别人的文件）
 *   - 发信号前的进程名核对（stop 的防误杀依据）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"
#include "pidfile.h"
#include "session.h"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        g_checks++;                                                   \
        if (!(cond)) {                                                \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s (%s:%d)\n", msg, __FILE__,    \
                    __LINE__);                                        \
        }                                                             \
    } while (0)

#define CHECK_EQ_INT(a, b, msg)                                       \
    do {                                                              \
        int _a = (int)(a);                                            \
        int _b = (int)(b);                                            \
        g_checks++;                                                   \
        if (_a != _b) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %d，实际 %d (%s:%d)\n", \
                    msg, _b, _a, __FILE__, __LINE__);                 \
        }                                                             \
    } while (0)

/* 测试用临时根目录（每个测试进程独立） */
static void make_temp_root(char *out, size_t outlen)
{
    snprintf(out, outlen, "/tmp/kmscope_pidfile_%d", (int)getpid());
}

/* 递归删除测试目录（仅测试用，路径固定可控） */
static void remove_tree(const char *path)
{
    char cmd[600];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) {
        /* 清理失败不影响结论 */
    }
}

/*
 * 制造一个确定已死亡的 pid。
 *
 * 为什么不用固定数字（如 999999）：该 pid 可能恰好被系统分配出去，
 * 导致 km_pid_alive 返回 1，测试变成"时好时坏"。
 * fork 一个立即退出的子进程并 waitpid，才能保证它已被回收。
 */
static pid_t make_dead_pid(void)
{
    pid_t pid = fork();

    if (pid < 0)
        return -1;
    if (pid == 0)
        _exit(0);
    if (waitpid(pid, NULL, 0) != pid)
        return -1;
    return pid;
}

/* ------------------------------------------------------------------ */

static void test_acquire_update_release(const char *root)
{
    char path[512];
    struct km_pidfile_info info;
    char err[256];
    int rc;

    printf("pid 文件：创建 -> 更新会话目录 -> 读取 -> 释放\n");

    snprintf(path, sizeof(path), "%s/kmscope.pid", root);

    err[0] = '\0';
    rc = km_pidfile_acquire(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "首次 acquire 应成功");
    CHECK_EQ_INT(info.pid, (int)getpid(), "记录的 pid 应为当前进程");
    CHECK(info.started_epoch > 0, "应记录启动时刻");
    CHECK(strstr(info.started_at, "T") != NULL, "启动时间应为 ISO8601");
    CHECK_EQ_INT((int)km_path_exists(path), (int)KM_PATH_EXISTS,
                 "pid 文件应已存在");

    /* 会话目录尚未创建时为空串，之后补写 */
    CHECK_EQ_INT(info.session_dir[0], '\0', "初始会话目录应为空");

    rc = km_pidfile_update(path, "/tmp/session-abc");
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "更新会话目录应成功");

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "读回应成功");
    CHECK(strcmp(info.session_dir, "/tmp/session-abc") == 0,
          "会话目录应往返一致");

    rc = km_pidfile_release(path);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "release 应成功");
    CHECK_EQ_INT((int)km_path_exists(path), (int)KM_PATH_MISSING,
                 "release 后文件应被删除");
}

static void test_second_acquire_busy(const char *root)
{
    char path[512];
    struct km_pidfile_info first;
    struct km_pidfile_info second;
    char err[256];
    int rc;

    printf("pid 文件：第二个实例必须被拒绝\n");

    snprintf(path, sizeof(path), "%s/busy.pid", root);

    rc = km_pidfile_acquire(path, &first, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "第一个实例应成功");

    err[0] = '\0';
    rc = km_pidfile_acquire(path, &second, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_BUSY, "第二个实例应返回 BUSY");
    CHECK_EQ_INT(second.pid, (int)getpid(), "BUSY 时应带回占用者信息");
    CHECK(strcmp(second.started_at, first.started_at) == 0,
          "BUSY 时应带回原实例的启动时间");

    km_pidfile_release(path);
    CHECK_EQ_INT((int)km_path_exists(path), (int)KM_PATH_MISSING,
                 "清理后文件应消失");
}

static void test_missing_and_stale(const char *root)
{
    char path[512];
    struct km_pidfile_info info;
    char err[256];
    pid_t dead;
    int rc;

    printf("pid 文件：不存在与残留接管\n");

    snprintf(path, sizeof(path), "%s/stale.pid", root);

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_MISSING, "不存在的文件应返回 MISSING");

    rc = km_pidfile_release(path);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "释放不存在的文件应为无操作");

    rc = km_pidfile_remove_stale(path, 1234);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "清理不存在的残留应为无操作");

    dead = make_dead_pid();
    CHECK(dead > 0, "应能制造一个已死亡的 pid");
    if (dead <= 0)
        return;

    memset(&info, 0, sizeof(info));
    info.pid = dead;
    info.started_epoch = 1700000000;
    km_strlcpy(info.started_at, "2026-01-01T00:00:00Z",
               sizeof(info.started_at));
    km_strlcpy(info.session_dir, "/tmp/old-session",
               sizeof(info.session_dir));
    km_strlcpy(info.state, "running", sizeof(info.state));

    rc = km_pidfile_write(path, &info);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "应能写入残留记录");

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "残留记录应可读");
    CHECK_EQ_INT(info.pid, (int)dead, "读回的 pid 应为死亡进程");

    /* 进程已死 -> acquire 应接管，而不是永久拒绝 */
    err[0] = '\0';
    rc = km_pidfile_acquire(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "残留应被接管");
    CHECK_EQ_INT(info.pid, (int)getpid(), "接管后 pid 应为当前进程");

    km_pidfile_release(path);
}

static void test_corrupt_not_overwritten(const char *root)
{
    char path[512];
    struct km_pidfile_info info;
    char err[256];
    char buf[64];
    size_t len = 0;
    int truncated = 0;
    FILE *fp;
    int rc;

    printf("pid 文件：内容损坏时不得覆盖\n");

    snprintf(path, sizeof(path), "%s/corrupt.pid", root);

    fp = fopen(path, "w");
    CHECK(fp != NULL, "应能创建测试文件");
    if (!fp)
        return;
    fputs("this is not a pid file\n", fp);
    fclose(fp);

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "损坏文件应返回 ERR");
    CHECK(err[0] != '\0', "应给出可读的错误原因");

    err[0] = '\0';
    rc = km_pidfile_acquire(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "acquire 不得静默覆盖损坏文件");
    CHECK(err[0] != '\0', "应提示人工检查");

    /* 内容必须原样保留，否则可能抹掉仍在运行的实例登记 */
    rc = km_read_small_file(path, buf, sizeof(buf), &len, &truncated);
    CHECK_EQ_INT(rc, 0, "损坏文件应仍可读");
    CHECK(strcmp(buf, "this is not a pid file\n") == 0,
          "损坏文件内容应保持不变");

    unlink(path);
}

static void test_owner_checks(const char *root)
{
    char path[512];
    struct km_pidfile_info info;
    pid_t dead;
    int rc;

    printf("pid 文件：release / update 必须核对归属\n");

    snprintf(path, sizeof(path), "%s/owner.pid", root);

    dead = make_dead_pid();
    CHECK(dead > 0, "应能制造一个已死亡的 pid");
    if (dead <= 0)
        return;

    memset(&info, 0, sizeof(info));
    info.pid = dead;
    info.started_epoch = 1700000000;
    km_strlcpy(info.started_at, "2026-01-01T00:00:00Z",
               sizeof(info.started_at));
    km_strlcpy(info.session_dir, "/tmp/other", sizeof(info.session_dir));
    km_strlcpy(info.state, "running", sizeof(info.state));
    CHECK_EQ_INT(km_pidfile_write(path, &info), KM_PIDFILE_OK,
                 "应能写入他人记录");

    /* 不是自己的文件：release 不能删除 */
    rc = km_pidfile_release(path);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "release 他人文件应返回无操作");
    CHECK_EQ_INT((int)km_path_exists(path), (int)KM_PATH_EXISTS,
                 "release 不得删除他人登记");

    /* 不是自己的文件：update 不能改写 */
    rc = km_pidfile_update(path, "/tmp/evil");
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "update 他人文件应失败");
    CHECK_EQ_INT(km_pidfile_read(path, &info, NULL, 0), KM_PIDFILE_OK,
                 "文件应仍可读");
    CHECK(strcmp(info.session_dir, "/tmp/other") == 0,
          "会话目录不得被改写");

    /* remove_stale 的 pid 不匹配时也不能删 */
    rc = km_pidfile_remove_stale(path, 1);
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "pid 不匹配时应为无操作");
    CHECK_EQ_INT((int)km_path_exists(path), (int)KM_PATH_EXISTS,
                 "pid 不匹配时不得删除");

    unlink(path);
}

static void test_pid_alive_and_comm(void)
{
    char comm[64];
    pid_t dead;

    printf("进程探测：存活判断与 comm 读取\n");

    CHECK_EQ_INT(km_pid_alive((pid_t)getpid()), 1, "当前进程应存活");
    CHECK_EQ_INT(km_pid_alive(0), 0, "pid 0 应视为不存在");
    CHECK_EQ_INT(km_pid_alive(-1), 0, "负 pid 应视为不存在");

    dead = make_dead_pid();
    CHECK(dead > 0, "应能制造一个已死亡的 pid");
    if (dead > 0)
        CHECK_EQ_INT(km_pid_alive(dead), 0, "已回收的子进程应判为不存在");

    comm[0] = '\0';
    CHECK_EQ_INT(km_pid_comm((pid_t)getpid(), comm, sizeof(comm)), 0,
                 "应能读取自身 comm");
    CHECK(comm[0] != '\0', "comm 不应为空");
    /* 测试二进制的 comm 为 test_phase12（内核截断到 15 字节，足够） */
    CHECK(strncmp(comm, "test_phase12", 12) == 0,
          "comm 应为测试进程名");

    CHECK_EQ_INT(km_pid_comm((pid_t)999999999, comm, sizeof(comm)), -1,
                 "不存在的进程读取 comm 应失败");
}

static void test_parse_robustness(const char *root)
{
    char path[512];
    struct km_pidfile_info info;
    char err[256];
    FILE *fp;
    int rc;

    printf("pid 文件：CRLF、注释、未知字段与含 '=' 的值\n");

    snprintf(path, sizeof(path), "%s/parse.pid", root);

    fp = fopen(path, "w");
    CHECK(fp != NULL, "应能创建测试文件");
    if (!fp)
        return;
    fputs("# kmscope pid file\r\n"
          "pid=12345\r\n"
          "started_epoch=1700000000\r\n"
          "started_at=2026-01-02T03:04:05Z\r\n"
          "session_dir=/tmp/a=b/c\r\n"
          "state=running\r\n"
          "future_key=whatever\r\n",
          fp);
    fclose(fp);

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "应能解析带 CRLF 的文件");
    CHECK_EQ_INT(info.pid, 12345, "pid 应正确");
    CHECK(info.started_epoch == 1700000000LL, "started_epoch 应正确");
    CHECK(strcmp(info.session_dir, "/tmp/a=b/c") == 0,
          "值中的 '=' 应保留（只按第一个 '=' 分割）");
    CHECK(strcmp(info.state, "running") == 0, "state 应正确");

    unlink(path);

    /* 缺少 pid 必须报错，不能返回一个 pid=0 的"有效"记录 */
    fp = fopen(path, "w");
    CHECK(fp != NULL, "应能创建测试文件");
    if (!fp)
        return;
    fputs("session_dir=/tmp/x\n", fp);
    fclose(fp);

    err[0] = '\0';
    rc = km_pidfile_read(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "缺少 pid 应返回 ERR");
    CHECK(err[0] != '\0', "应说明缺少 pid");

    unlink(path);
}

static void test_input_limits(const char *root)
{
    char path[512];
    char long_dir[600];
    struct km_pidfile_info info;
    char err[256];
    int rc;

    printf("pid 文件：拒绝换行注入与超长字段\n");

    snprintf(path, sizeof(path), "%s/limits.pid", root);

    rc = km_pidfile_acquire(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_OK, "首次 acquire 应成功");
    if (rc != KM_PIDFILE_OK)
        return;

    /*
     * 会话目录来自命令行。若允许换行，攻击者可以构造
     * "session_dir=/tmp\npid=1" 伪造出另一个字段。
     */
    rc = km_pidfile_update(path, "/tmp/a\npid=1");
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "含换行的会话目录必须被拒绝");

    memset(long_dir, 'a', sizeof(long_dir) - 1);
    long_dir[0] = '/';
    long_dir[sizeof(long_dir) - 1] = '\0';
    rc = km_pidfile_update(path, long_dir);
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "超长会话目录必须被拒绝（不得截断）");

    CHECK_EQ_INT(km_pidfile_read(path, &info, NULL, 0), KM_PIDFILE_OK,
                 "拒绝非法更新后文件仍应可读");
    CHECK_EQ_INT(info.session_dir[0], '\0', "会话目录应保持为空");

    km_pidfile_release(path);

    /* 文件名超过 NAME_MAX，创建必须失败而不是写出半截路径 */
    memset(path, 'b', 400);
    path[0] = '/';
    path[400] = '\0';
    err[0] = '\0';
    rc = km_pidfile_acquire(path, &info, err, sizeof(err));
    CHECK_EQ_INT(rc, KM_PIDFILE_ERR, "超长路径应失败");
}

static void test_default_path(void)
{
    char buf[KM_PIDFILE_PATH_LEN];
    char tiny[8];

    printf("默认路径：按权限在 /run、XDG、/tmp 之间回退\n");

    CHECK_EQ_INT(km_pidfile_default_path(buf, sizeof(buf)), 0,
                 "应能解析默认路径");
    CHECK(buf[0] == '/', "默认路径应为绝对路径");
    CHECK(strstr(buf, "kmscope") != NULL, "路径应包含 kmscope");

    /*
     * 只在 /run 可写时断言具体值：普通用户应回退到
     * $XDG_RUNTIME_DIR 或 /tmp，不能强行要求 /run。
     */
    if (access("/run", W_OK) == 0)
        CHECK(strcmp(buf, KM_PIDFILE_DEFAULT) == 0,
              "/run 可写时应使用标准默认路径");

    CHECK_EQ_INT(km_pidfile_default_path(NULL, 0), -1,
                 "空指针应返回失败");
    CHECK_EQ_INT(km_pidfile_default_path(tiny, sizeof(tiny)), -1,
                 "缓冲区不足应返回失败");
    CHECK_EQ_INT(tiny[0], '\0', "失败时必须置空串，不能留下半截路径");
}

int main(void)
{
    char root[256];

    printf("=== 阶段 12：pid 文件（status / stop 基础设施）===\n\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);
    if (km_mkdir_p(root) != 0) {
        fprintf(stderr, "错误: 无法创建测试目录 %s\n", root);
        return 1;
    }

    test_acquire_update_release(root);
    test_second_acquire_busy(root);
    test_missing_and_stale(root);
    test_corrupt_not_overwritten(root);
    test_owner_checks(root);
    test_pid_alive_and_comm();
    test_parse_robustness(root);
    test_input_limits(root);
    test_default_path();

    remove_tree(root);

    printf("\n检查 %d 项，失败 %d 项\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("阶段 12 测试全部通过\n");
        return 0;
    }
    return 1;
}
