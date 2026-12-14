/*
 * session.h - 会话持久化
 *
 * 设计依据：设计文档 V1.1 §18.3（会话内容）、§17.1（数据模型原则）、
 *           §18.4（报告结构）、§4.1（P0 交付要求）
 *
 * 为什么必须有会话文件
 * ==================
 * 没有会话持久化时，工具只能在"采集完立即打印"这一种模式下工作：
 *   - 数据无法存档，事后无法复查
 *   - 无法对比两次采集的差异
 *   - 无法把采集与分析分离（report/analyze 无从实现）
 *   - 出现争议时没有原始记录可追溯
 *
 * 设计书 §4.1 把「会话」列为 P0 必须交付项，理由正在于此：
 * 它是"一次性观测脚本"与"可用诊断工具"的分界线。
 *
 * 文件布局（分文件目录）
 * ====================
 *   <session_dir>/<session_id>/
 *     meta.json      会话 ID、时间、内核版本、架构、工具版本、schema 版本
 *     config.json    实际生效的采集配置
 *     capability.json 能力探测结果（§18.3 要求）
 *     stats.json     分层采集统计（内核/传输/用户态）
 *     ledger.json    账本统计与自洽性检查
 *     windows.json   逐窗口序列（§14.3；alloc/free、活动量、质量）
 *     buddy.json     Buddy 快照序列与风险判定
 *     stacks.json    指纹与前缀（未启用 --stacks 时 enabled=false）
 *     quality.json   质量状态与判定依据
 *     rules.json     规则结果
 *     perf.json      工具自身开销
 *     page_fail.json 页面分配失败采样（未启用时 measured=false）
 *
 * 常规会话共 12 个文件。未启用的数据源（stacks / page_fail）仍会写出文件，
 * 用 enabled/measured 显式标记为 false——省略文件会让"没采"与"文件损坏"
 * 无法区分；只有在能力探测结果本身无法生成时 capability.json 才缺失，
 * 报告会显式说明缺的是哪一节。
 *
 * 为什么分文件而不是单个大 JSON
 * ---------------------------
 * 1. Buddy 快照序列可能很大（512 帧 × 16 Zone × 16 Order），
 *    与几十字节的 meta 放在一起会让"只想看版本号"也要解析全文件。
 * 2. 分文件后可以只读需要的部分（report 读全部，analyze 只读 stats+ledger+rules）。
 * 3. 单个文件损坏时其他部分仍可用——这对"事后追溯"场景很重要。
 * 4. 人工排查时可以直接 cat 单个文件。
 *
 * 目录不可写时的处置
 * ================
 * 会话保存失败不能让采集结果丢失。因此：
 *   - 采集与报告照常进行
 *   - 保存失败时打印明确警告并返回非 0 退出码
 *   - 绝不在失败后假装成功（§17.3）
 */
#ifndef KMSCOPE_SESSION_H
#define KMSCOPE_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "rule_engine.h"

/*
 * 会话 ID 长度。
 *
 * 格式：YYYYMMDD-HHMMSS-<纳秒9位>-<pid>-<进程内序号>
 * 例：20261125-131502-123456789-4567-3
 * 最坏长度约 40 字节，64 留足余量。
 */
#define KM_SESSION_ID_LEN 64
/* 会话目录路径长度 */
#define KM_SESSION_PATH_LEN 512
/* 默认会话根目录（相对当前工作目录） */
#define KM_SESSION_DEFAULT_DIR "./sessions"

/* 会话元数据（meta.json） */
struct session_meta {
    char session_id[KM_SESSION_ID_LEN];
    char created_at_utc[32];  /* ISO8601 */
    char finished_at_utc[32]; /* 会话结束时填写 */

    char tool_version[32];
    int schema_version;

    char kernel_release[128];
    char arch[64];
    char hostname[128];
    uint64_t cpu_count;
    uint64_t page_size;

    /* 采集时长（秒）。
     *
     * 三个口径必须分开记录，否则"设置了 30 秒为什么显示 29 秒/31 秒"
     * 这类问题无法回答：
     *   collect_seconds    : --duration 采集循环的实际时长
     *   wall_seconds       : 进程从启动到写完会话的总时长
     *   event_span_seconds : 第一条事件到最后一条事件的跨度
     * duration_seconds 保留为 collect_seconds 的兼容字段（旧会话读取）。
     */
    double duration_seconds;
    double collect_seconds;
    double wall_seconds;
    double event_span_seconds;
    /* 实际启用的数据源，按位或（见下方 KM_SESSION_SRC_*） */
    uint32_t data_sources;

    /*
     * 指纹算法与版本（§11.3「指纹算法和版本写入会话元数据」）。
     *
     * 为什么必须记录：
     *   指纹就是 stack_id，而 stack_id 来自 bpf_get_stackid 的哈希。
     *   哈希算法、调用栈深度上限、栈比较标志一旦变化，
     *   同一个 stack_id 在不同版本里可能指向不同路径。
     *   不记录这些，跨会话/跨版本对比时无法判断"是行为变了还是算法变了"。
     */
    char fingerprint_algorithm[64];
    int fingerprint_algorithm_version;
    int stack_max_depth;
    /* 符号来源（如 "kallsyms"）；为空表示未加载符号表 */
    char symbol_source[64];
};

/* 数据源位标志。用于「明确说明实际启用了什么」（§27 要求） */
#define KM_SESSION_SRC_HEAP 0x01u
#define KM_SESSION_SRC_BUDDY 0x02u
#define KM_SESSION_SRC_STACKS 0x04u
#define KM_SESSION_SRC_CACHE_FREE 0x08u
#define KM_SESSION_SRC_PAGE_FAIL 0x10u
#define KM_SESSION_SRC_BULK_FREE 0x20u

/* 数据源标志的文本描述，如 "heap+buddy+stacks" */
void session_sources_text(uint32_t sources, char *out, size_t outlen);

/*
 * 会话句柄。
 *
 * 调用顺序：
 *   session_create()  -> 创建目录、写 meta.json
 *   session_write_*() -> 各阶段完成后写入对应文件
 *   session_finish()  -> 写结束时间、返回退出码建议值
 *   session_close()   -> 释放内存（不删除任何文件）
 */
struct km_session;

/*
 * 创建会话目录并初始化。
 *   base_dir : 会话根目录，NULL 使用 KM_SESSION_DEFAULT_DIR
 *   out      : 输出句柄
 * 返回 0 成功。
 *
 * 失败时（目录不可创建）返回负值，out 置 NULL。
 * 调用方应继续采集，仅在结束时报告保存失败。
 */
int session_create(const char *base_dir, struct km_session **out,
                   char *errbuf, size_t errlen);

/* 会话 ID（用于在日志中引用） */
const char *session_id(const struct km_session *s);

/* 会话目录的完整路径（日志中提示用户去哪里找） */
const char *session_path(const struct km_session *s);

/* 填写/更新元数据。可在 create 之后、finish 之前多次调用。 */
void session_set_meta(struct km_session *s, const struct session_meta *meta);

/* 读取当前元数据（用于 finish 时补全结束时间） */
struct session_meta *session_meta_mutable(struct km_session *s);

/*
 * 写入一个 JSON 文件到会话目录。
 *
 *   name    : 文件名（不含路径），如 "stats.json"
 *   content : 已渲染好的 JSON 文本
 *
 * 返回 0 成功。失败时记录内部错误状态，session_finish 会报告。
 *
 * 为什么由调用方提供已渲染的 JSON 而不是结构化数据：
 *   各模块已有自己的渲染函数（report_json.c / capability_report_render_json
 *   等），让它们直接产出文本可以避免在 session 层重复定义数据结构。
 */
int session_write_json(struct km_session *s, const char *name,
                       const char *content);

/*
 * 结束会话：写 finished_at_utc，重新落盘 meta.json。
 *
 * 返回 0 表示全部文件写入成功；负值表示存在写入失败。
 * 该返回值应影响 CLI 的退出码（§17.3：失败不得静默）。
 */
int session_finish(struct km_session *s);

/* 累计写入失败的次数（供 finish 之后查询细节） */
uint64_t session_write_failures(const struct km_session *s);

/* 释放句柄。不删除任何已写出的文件。 */
void session_close(struct km_session *s);

/*
 * 打开已有会话用于读取（report / analyze 使用）。
 *
 * 只读取 meta.json 并校验版本；其余文件按需用 session_read_json 读取。
 * 返回 0 成功；-1 目录不存在；-2 meta.json 缺失或损坏；-3 版本不兼容。
 */
struct km_session_reader;

int session_reader_open(const char *session_dir, struct km_session_reader **out,
                        char *errbuf, size_t errlen);

const struct session_meta *session_reader_meta(const struct km_session_reader *r);

/*
 * 读取会话目录下的一个 JSON 文件。
 * 返回 malloc 的字符串（调用方 free），失败返回 NULL。
 *
 * 为什么返回字符串而不是解析后的树：
 *   report 只需把内容原样重排到文本报告里；
 *   analyze 才需要解析。让调用方按需决定，避免不必要的解析开销。
 */
char *session_reader_read_file(const struct km_session_reader *r,
                               const char *name, size_t *out_len);

void session_reader_close(struct km_session_reader *r);

/*
 * 生成一个会话 ID（YYYYMMDD-HHMMSS-<纳秒>-<pid>-<序号>），返回 0 成功。
 *
 * 唯一性由三部分共同保证：
 *   - 纳秒时间戳（跨重启、跨进程）
 *   - pid（跨进程）
 *   - 进程内原子递增序号（同时钟值被连续读到、或时钟回拨时仍唯一）
 *
 * outlen 必须 >= 48，否则返回 -1（不会截断出一个不唯一的 ID）。
 */
int session_generate_id(char *out, size_t outlen);

/* 递归创建目录（语义同 mkdir -p）。返回 0 成功。 */
int km_mkdir_p(const char *path);

#endif /* KMSCOPE_SESSION_H */
