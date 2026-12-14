/*
 * pidfile.h - 采集进程登记文件（status / stop 的唯一依据）
 *
 * 设计依据：设计文档 V1.1 §18.1（CLI 的 status / stop）、§17.3（错误处理）
 *
 * 为什么需要 pid 文件
 * ==================
 * start 是前台阻塞运行的。没有 pid 文件时，使用者只能用 Ctrl-C 停止，
 * 无法从另一个终端查询"现在有没有在采集""采集到哪个目录了"。
 *
 * 采用"轻量 pid 文件"而不是 daemon 化：
 *   - start 仍在前台运行，日志直接进终端，便于观察；
 *   - 需要后台时由使用者自己 nohup / &，工具不替使用者做进程管理；
 *   - status / stop 只依赖一个文本文件，不引入共享内存或 socket。
 *
 * 安全约束（重要）
 * ==============
 * 1. pid 可能被系统复用。stop 在发信号前必须核对 /proc/<pid>/comm，
 *    否则可能杀掉一个恰好复用了该 pid 的无关进程。
 * 2. pid 文件可能因 SIGKILL / 断电残留。acquire 必须能识别"进程已死"
 *    并接管，而不是永久拒绝启动。
 * 3. 文件损坏（内容无法解析）时不得静默覆盖——里面可能记录着
 *    一个仍在运行的实例，覆盖会让它失去登记。此时明确报错，
 *    由使用者决定是否删除。
 *
 * 文件格式（纯文本，一行一个 key=value）
 * ====================================
 *   pid=1234
 *   started_epoch=1795000000
 *   started_at=2026-11-25T13:15:02Z
 *   session_dir=/home/user/kmscope/sessions/20261125-131502-...
 *   state=running
 *
 * 为什么不用 JSON：这个文件要能被 shell 脚本、systemd、人工用 cat 直接读，
 * 单层 key=value 最省事；解析器只有几十行，出错点少。
 */
#ifndef KMSCOPE_PIDFILE_H
#define KMSCOPE_PIDFILE_H

#include <stddef.h>
#include <sys/types.h>

/*
 * 首选位置：tmpfs（/run），仅 root 可写，避免 /tmp 的符号链接攻击面。
 *
 * 普通用户无法写 /run，此时由 km_pidfile_default_path() 回退到
 * $XDG_RUNTIME_DIR 或 /tmp，保证路线 B（Buddy-only）无需 root 也能登记。
 */
#define KM_PIDFILE_DEFAULT "/run/kmscope.pid"
/* pid 文件路径长度上限 */
#define KM_PIDFILE_PATH_LEN 512
/* 会话目录字段长度（与 KM_SESSION_PATH_LEN 保持一致） */
#define KM_PIDFILE_SESSION_LEN 512
/* 时间戳文本长度 */
#define KM_PIDFILE_TIME_LEN 40
/* 状态文本长度 */
#define KM_PIDFILE_STATE_LEN 16

/* 返回码 */
#define KM_PIDFILE_OK 0        /* 成功 */
#define KM_PIDFILE_ERR (-1)    /* I/O 或格式错误（详见 errbuf） */
#define KM_PIDFILE_BUSY (-2)   /* 文件存在且记录的进程仍存活 */
#define KM_PIDFILE_MISSING (-4) /* 文件不存在 */

struct km_pidfile_info {
    pid_t pid;                                    /* 采集进程 pid */
    long long started_epoch;                      /* 启动时刻（Unix 秒） */
    char started_at[KM_PIDFILE_TIME_LEN];         /* ISO8601 UTC，供人读 */
    char session_dir[KM_PIDFILE_SESSION_LEN];     /* 空串表示未启用会话保存 */
    char state[KM_PIDFILE_STATE_LEN];             /* 预留：running / stopping */
};

/*
 * 解析 pid 文件的默认路径。
 *
 * 规则（按优先级）：
 *   1. /run 可写（通常是 root）   -> KM_PIDFILE_DEFAULT
 *   2. $XDG_RUNTIME_DIR 可写      -> $XDG_RUNTIME_DIR/kmscope.pid
 *   3. 其他（普通用户且无 XDG）   -> /tmp/kmscope-<uid>.pid
 *
 * start / status / stop 必须共用本函数，否则三者会看到不同的登记文件。
 * 返回 0 成功；参数无效或缓冲区不足返回 -1（buf 置空串）。
 */
int km_pidfile_default_path(char *buf, size_t len);

/*
 * 取得 pid 文件的独占登记。
 *
 * 语义：
 *   - 文件不存在：创建并写入当前进程信息，返回 KM_PIDFILE_OK
 *   - 文件存在且进程存活：返回 KM_PIDFILE_BUSY，out 填入对方信息
 *   - 文件存在但进程已死：视为残留，删除后重新创建，返回 OK
 *   - 文件存在但内容损坏：返回 ERR，不覆盖
 *
 * 成功时 out->session_dir 为空串，调用方在会话目录创建后
 * 用 km_pidfile_update() 补上。
 */
int km_pidfile_acquire(const char *path, struct km_pidfile_info *out,
                       char *errbuf, size_t errlen);

/*
 * 更新会话目录字段（原子替换）。
 * 文件必须存在且 pid 等于当前进程，否则返回 ERR。
 */
int km_pidfile_update(const char *path, const char *session_dir);

/*
 * 读取并解析。
 * 返回 KM_PIDFILE_OK / KM_PIDFILE_MISSING / KM_PIDFILE_ERR。
 */
int km_pidfile_read(const char *path, struct km_pidfile_info *out,
                    char *errbuf, size_t errlen);

/*
 * 原子写入完整记录（先写临时文件再 rename）。
 *
 * 供 update 与测试使用。正常启动路径请用 acquire，
 * 因为它带独占创建语义，能拒绝第二个实例。
 */
int km_pidfile_write(const char *path, const struct km_pidfile_info *info);

/*
 * 释放登记：仅当文件中记录的 pid 等于当前进程时才删除。
 *
 * 为什么要核对：进程退出路径与 stop 可能并发，
 * 不加核对会删掉后来者刚创建的登记文件。
 */
int km_pidfile_release(const char *path);

/*
 * 删除残留登记：仅当文件记录的 pid 等于 expect_pid 且该进程已不存在时删除。
 * stop 在确认进程退出后用它兜底清理。
 */
int km_pidfile_remove_stale(const char *path, pid_t expect_pid);

/*
 * 进程是否存活。
 * 返回 1 存活（含 EPERM：进程存在但无权操作）、0 不存在、-1 其他错误。
 */
int km_pid_alive(pid_t pid);

/* 读取 /proc/<pid>/comm 并去掉行尾换行。返回 0 成功。 */
int km_pid_comm(pid_t pid, char *out, size_t outlen);

#endif /* KMSCOPE_PIDFILE_H */
