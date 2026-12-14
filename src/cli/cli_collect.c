/*
 * cli_collect.c - 采集相关子命令：start / stop / status / snapshot
 *
 * 设计依据：设计文档 V1.1 §18.1（CLI）、§9（线程模型与丢失统计）、
 *           §23 阶段 1 验收
 *
 * 阶段 1 的目标是 Gate A 验证，因此 start 的实现必须能回答：
 *   - 事件是否真的产生了（alloc/free 计数）
 *   - 字段映射是否正确（alloc/free 数量关系、size 分布）
 *   - Ring Buffer 与用户态队列是否丢失（各层计数分开）
 *   - 停止时资源是否正确释放
 *
 * 因此 start 在运行结束后打印完整的分层统计，而不是只打印总数。
 *
 * 线程模型（§9.2 的早期方案）：主线程 poll Ring Buffer，独立线程消费队列。
 * 这样 Ring Buffer 消费不被账本处理速度拖慢，能更真实暴露背压。
 */
#include "cli.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "collector.h"
#include "common.h"
#include "capability.h"
#include "event_queue.h"
#include "ledger.h"
#include "ledger_diag.h"
#include "buddy_analyzer.h"
#include "procfs.h"
#include "pagetypeinfo.h"
#include "snapshot_report.h"
#include "fsutil.h"
#include "quality.h"
#include "rule_engine.h"
#include "perf.h"
#include "symtab.h"
#include "fingerprint.h"
#include "report_json.h"
#include "session.h"
#include "config.h"
#include "pidfile.h"
#include "window_tracker.h"

/*
 * 窗口容量上限现在由 window_tracker 定义（KM_WINDOW_CAPACITY）。
 * 这里保留旧名的别名，避免破坏 rule_engine.h 中对 KM_RULE_WINDOWS 的引用，
 * 同时确保只有一处真实取值——两个独立常量会导致"改了一个忘了另一个"。
 */
#define KM_RULE_WINDOWS KM_WINDOW_CAPACITY

/*
 * 编译期断言：rule_inputs 的窗口数组容量必须 >= window_tracker 的槽位数。
 *
 * rule_engine.h 里的 window_active_objects[64] 是硬编码的（它不包含
 * window_tracker.h，避免头文件依赖倒置）。若不相等，
 * 拷贝循环要么静默截断（少），要么读越界（多）——两者都是数据错误。
 *
 * 用负数组长度在编译期触发错误，比运行期检查更早、更可靠。
 */
typedef char km_assert_window_capacity[
    (KM_WINDOW_CAPACITY <= 64) ? 1 : -1];

static void usage_collect(void)
{
    fprintf(stderr,
            "用法:\n"
            "  kmscope start [--bpf-obj <path>] [--duration <秒>]\n"
            "                [--ring-buffer <字节>] [--queue <容量>]\n"
            "                [--alloc-only | --free-only]\n"
            "                [--diag-duplicate] [--cache-free] [--bulk-free]\n"
            "                [--stacks] [--page-fail] [--exclude <模式>]...\n"
            "                [--inject-synthetic] [--json <文件>] [--session-dir <目录>]\n"
            "                [--no-session] [--config <文件>] [--config-lenient]\n"
            "                [--pid-file <路径>]\n"
            "  kmscope status [--pid-file <路径>]\n"
            "  kmscope stop [--pid-file <路径>] [--timeout <秒>]\n"
            "  kmscope snapshot --once [--format text|json] [--out <路径>]\n"
            "\n"
            "说明:\n"
            "  start 需要 root（CAP_BPF 或 CAP_SYS_ADMIN），并需要先编译 eBPF 对象。\n"
            "  默认 BPF 对象路径: build/bpf/mem_events.bpf.o\n"
            "  --duration 省略则持续运行，直到收到 Ctrl-C / SIGTERM。\n"
            "  --diag-duplicate 采集重复分配的完整上下文，用于判定其成因\n"
            "  --cache-free     补采 kmem_cache_free 中 kmalloc 家族的释放事件\n"
            "                   （用于验证 duplicate_alloc 的成因，默认关闭）\n"
            "  --bulk-free      补采 kfree_rcu/kvfree_rcu 的延迟释放事件\n"
            "                   （6.18+ 走 SLUB sheaf，其余走批量释放，\n"
            "                    两条路径互斥、同时挂载，默认关闭）\n"
            "  --stacks         采集调用栈，按分配路径聚合热点（开销较大，默认关闭）\n"
            "  --page-fail      采集页面分配失败事件（kprobe 探测分配器入口/返回，\n"
            "                   开销落在全部分配路径上，默认关闭）\n"
            "  --inject-synthetic 把 order>=N 的成功返回在探针内伪装成失败，\n"
            "                   仅用于验证上报链路（需构建时启用，默认不存在）；\n"
            "                   必须与 --page-fail 同用，产物标记 synthetic=true\n"
            "  --exclude <模式> 从热点列表中排除匹配该子串的路径（需 --stacks）\n"
            "                   可重复。例: --exclude vmwgfx --exclude ttm\n"
            "  --json <文件>    会话结束后额外写出 JSON 报告（供脚本/可视化消费）\n"
            "  --session-dir <目录>  会话文件根目录（默认 ./sessions）\n"
            "  --live-status <文件>  运行期间每秒写一次实时统计（JSON，供 TUI 轮询）\n"
            "  --no-session     不保存会话文件（仅打印报告，用于快速检查）\n"
            "  --config <文件>  从 JSON 配置文件读取采集参数（§18.2）\n"
            "                   命令行参数优先于配置文件\n"
            "  --config-lenient 配置中出现未知字段时只警告不失败\n"
            "  采集模式: 默认路线 A（Heap + Buddy）；配置 collector.enable_heap=false\n"
            "            且 collector.enable_buddy=true 时进入路线 B（Buddy-only）。\n"
            "  --pid-file <路径> 采集进程登记文件（默认 /run/kmscope.pid；\n"
            "                   /run 不可写时回退到 $XDG_RUNTIME_DIR 或 /tmp）\n"
            "                   status / stop 通过它找到采集进程\n"
            "  status 返回码: 0 运行中 / 3 未运行 / 4 登记文件异常\n"
            "  stop 返回码:   0 已停止 / 3 未运行 / 4 拒绝发送信号 / 1 失败\n"
            "  snapshot 读取 /proc/buddyinfo 输出 Zone/Order 表，不需要 root；\n"
            "           返回码: 0 成功 / 1 读取或写入失败 / 2 参数错误\n");
}

/*
 * 默认 pid 文件路径（进程内缓存一次）。
 * start / status / stop 共用，避免三者算出不同路径。
 */
static const char *default_pid_path(void)
{
    static char buf[KM_PIDFILE_PATH_LEN];

    if (buf[0] == '\0' &&
        km_pidfile_default_path(buf, sizeof(buf)) != 0)
        km_strlcpy(buf, KM_PIDFILE_DEFAULT, sizeof(buf));

    return buf;
}

#ifdef KMSCOPE_HAVE_COLLECTOR

/* --- 运行期上下文（仅单实例，符合"一次会话一个采集器"语义） --- */
struct run_ctx {
    struct km_event_queue queue;

    /*
     * 注意：这里刻意不保存 collector_stats。
     * 传输层与用户态的计数由采集器内部累加，必须通过
     * km_collector_get_stats() 读取，否则会出现
     * "采集了 49330 条但报告显示 0 条"的静默错误。
     */
    volatile sig_atomic_t stop_requested;

    /* 账本：由消费线程独占访问（ledger 内部无锁） */
    struct km_ledger *ledger;

    /* 事件线程消费统计（由消费线程独占写入，不与采集器计数混用） */
    unsigned long long consumed;
    unsigned long long alloc_seen;
    unsigned long long free_seen;
    unsigned long long zero_size_alloc;

    /*
     * 传输层已取出的记录数快照。
     *
     * 采集器内部计数仍是唯一权威来源；这里只保存轮询线程（同一条线程
     * 负责 km_collector_poll）在每次轮询后复制出的快照，供实时状态写入，
     * 避免消费线程跨线程读取采集器结构体。
     */
    unsigned long long transport_consumed;

    /*
     * 实时状态输出（--live-status <path>）：
     * 由消费线程每秒写一次，供 TUI/脚本轮询显示；为 NULL 时不产生任何 I/O。
     */
    const char *live_status_path;
    uint64_t live_last_ns;
    uint64_t start_ns; /* 会话起点，供实时进度使用（窗口起点会推进，不能用） */
    int bulk_free_enabled; /* 实时建议需要知道补采是否开启 */
    int stacks_enabled;

    /* cache_free 补采的地址匹配结果 */
    unsigned long long cache_free_matched;
    unsigned long long cache_free_unmatched;

    /*
     * 延迟释放补采（sheaf + bulk，两条互斥路径会同时挂载）的地址匹配结果。
     * 命中 = 该释放的对象确实在 kmalloc 账本里，是验证假说的核心证据。
     * sheaf 返回 false 的极少回落会被两个探针各报一次，第二次计入未命中。
     */
    unsigned long long probe_free_matched;
    unsigned long long probe_free_unmatched;

    /* Buddy 快照序列（§12）：固定大小，由快照线程写入 */
    struct buddy_series buddy;
    unsigned buddy_interval_ms;
    unsigned long long buddy_collect_count;
    unsigned long long buddy_parse_failures;

    /*
     * 迁移类型 Order>=4 的首末汇总（§12.1 可选数据源）。
     *
     * 只保留首末两份而不是逐帧保存：完整分布约 38 KB/帧，
     * 512 帧会让内存膨胀到约 19 MB；趋势只需要首末对比（§19.1）。
     * 由 Buddy 快照线程独占写入，主线程在 join 之后读取。
     */
    struct pti_ge4_summary migrate_first;
    struct pti_ge4_summary migrate_last;
    unsigned long long migrate_sample_count;
    unsigned long long migrate_parse_failures;
    char migrate_error[160];
    int migrate_disabled;

    /*
     * Heap 窗口聚合（§14.3）。
     *
     * 逻辑已收敛到 window_tracker 模块（include/window_tracker.h）：
     * 该模块负责窗口序列、容量滚动、覆盖时长与观测空洞计数，
     * 且可单元测试——之前这些字段散在这里，窗口相关的缺陷
     * （末窗口丢失、跨窗推进、覆盖时长算错）只能靠真实采集发现。
     */
    struct window_tracker windows;

    /* 工具自身开销（§19.2）：由消费线程记录处理延迟 */
    struct perf_latency ledger_latency;

    /*
     * 按分配路径聚合（§11）。仅在启用栈采集时使用。
     * 由消费线程独占写入，主线程停止后读取。
     */
    struct fingerprint_set *fingerprints;
    uint64_t stack_alloc_count;      /* 成功获取栈的 alloc 数 */
    uint64_t stack_missing_count;    /* 未获取栈的 alloc 数 */

    /*
     * 路径过滤模式（--exclude）。在报告阶段应用于渲染后的调用栈文本，
     * 不影响采集指标——否则会出现"过滤后丢失率为 0"的假象。
     */
    const char *exclude_patterns[16];
    size_t exclude_count;

    /*
     * 停止通知用的条件变量。
     *
     * 为什么需要它：Buddy 线程按固定间隔睡眠，若只靠轮询 stop_requested，
     * 停止时最坏要等一个完整间隔（1 秒）。用条件变量可以让停止立即生效，
     * 也让"等待下一次采样"与"收到停止请求"能在一个等待点上同时处理。
     */
    pthread_mutex_t stop_mu;
    pthread_cond_t stop_cv;
    int stop_flag;
    /*
     * 条件变量是否使用 CLOCK_MONOTONIC。
     * timedwait 的 deadline 必须与条件变量的时钟一致，
     * 否则会立即超时（实测导致 20 秒采样 14 万次）。
     */
    int stop_cv_monotonic;
};

static struct run_ctx *g_ctx;

static void on_signal(int sig)
{
    (void)sig;
    if (g_ctx)
        g_ctx->stop_requested = 1;
}

static void install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    /* 只处理可安全终止的三种信号；SIGKILL 无法捕获，属已知限制 */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
}

/*
 * Buddy 快照线程：周期性读取 /proc/buddyinfo 并追加到序列。
 *
 * 与事件消费线程完全独立——Buddy 是"快照"语义，Heap 是"事件"语义，
 * 两者时间基准一致（都用 CLOCK_MONOTONIC）但采样节奏不同（§1.3、§14.1）。
 */
/*
 * 采样一次迁移类型分布，更新首末汇总。
 *
 * 只在 Buddy 采样成功之后调用，时间戳与 Buddy 帧一致，
 * 便于报告把两类数据放在同一时间轴上比较。
 *
 * 失败处理：打开/解析失败通常是持续性的（非 root、文件被禁用）。
 * 记录首例原因并停止重试，避免每秒重复无意义开销；
 * 能力探测（kmscope caps）已单独给出可用性判断。
 */
static void migrate_sample_tick(struct run_ctx *ctx, uint64_t timestamp_ns)
{
    /*
     * 快照结构体约 38 KB。本函数只由 Buddy 快照线程调用，
     * 用静态缓冲避免在每次采样时占用线程栈（§19.1）。
     */
    static struct pagetypeinfo_snapshot snap;
    struct pti_ge4_summary sum;
    char err[160];

    if (ctx->migrate_disabled)
        return;

    err[0] = '\0';
    if (pagetypeinfo_parse_file(KM_PAGETYPEINFO_PATH, &snap, err,
                                sizeof(err)) != KM_OK) {
        ctx->migrate_parse_failures++;
        if (ctx->migrate_error[0] == '\0')
            km_strlcpy(ctx->migrate_error,
                       err[0] ? err : "读取 /proc/pagetypeinfo 失败",
                       sizeof(ctx->migrate_error));
        ctx->migrate_disabled = 1;
        return;
    }

    if (pagetypeinfo_summarize(&snap, KM_PTI_TREND_MIN_ORDER, &sum) != KM_OK) {
        ctx->migrate_parse_failures++;
        if (ctx->migrate_error[0] == '\0')
            km_strlcpy(ctx->migrate_error, "迁移类型汇总失败",
                       sizeof(ctx->migrate_error));
        ctx->migrate_disabled = 1;
        return;
    }

    sum.timestamp_ns = timestamp_ns;
    if (ctx->migrate_sample_count == 0)
        ctx->migrate_first = sum;
    ctx->migrate_last = sum;
    ctx->migrate_sample_count++;
}

static void *buddy_thread(void *arg)
{
    struct run_ctx *ctx = arg;

    for (;;) {
        struct buddy_snapshot snap;
        char errbuf[256];
        struct buddy_frame frame;
        size_t i;
        struct timespec ts;
        struct timespec deadline;

        /* 计算下一次采样时刻（绝对时间，避免累积漂移） */
        clock_gettime(ctx->stop_cv_monotonic ? CLOCK_MONOTONIC
                                             : CLOCK_REALTIME,
                      &deadline);
        deadline.tv_sec += (time_t)(ctx->buddy_interval_ms / 1000);
        deadline.tv_nsec +=
            (long)(ctx->buddy_interval_ms % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }

        /*
         * 用条件变量等待到采样时刻。
         * 相比 nanosleep 的两个优势：
         *   1. 停止时能被立即唤醒，不必等满一个间隔
         *   2. 用绝对超时时间（TIMEDWAIT），长时间运行不会累积漂移
         */
        pthread_mutex_lock(&ctx->stop_mu);
        while (!ctx->stop_flag) {
            int rc = pthread_cond_timedwait(&ctx->stop_cv, &ctx->stop_mu,
                                            &deadline);

            if (rc == ETIMEDOUT)
                break; /* 到采样时刻 */
            /* 被唤醒但 stop_flag 仍为 0：循环回去继续等 */
        }
        if (ctx->stop_flag) {
            pthread_mutex_unlock(&ctx->stop_mu);
            break;
        }
        pthread_mutex_unlock(&ctx->stop_mu);

        if (buddy_snapshot_parse_file(KM_BUDDYINFO_PATH, &snap, errbuf,
                                      sizeof(errbuf)) != KM_OK) {
            ctx->buddy_parse_failures++;
            continue;
        }

        memset(&frame, 0, sizeof(frame));
        clock_gettime(CLOCK_MONOTONIC, &ts);
        frame.timestamp_ns =
            (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        frame.page_size = (uint64_t)sysconf(_SC_PAGESIZE);
        /*
         * 完整性判定分两级：
         *
         * 整帧级：只有在"完全无法解析出任何 Zone"时才算失败，
         *         那种情况上面已经 continue 了，所以这里恒为 1。
         *
         * Zone 级：解析过程中出现的异常行会导致 bad_line_count > 0，
         *          但这些异常行可能只影响部分 Zone。由于 procfs 解析器
         *          不记录"哪一行属于哪个 Zone"，无法精确判断；
         *          因此保守处理：有异常行时把所有 Zone 标为不完整。
         *
         * 为什么保守：把可疑数据当可信会算出虚假趋势（错误结论），
         * 把好数据当可疑只会丢失一次采样（可容忍）。宁可少采不可错采。
         */
        frame.complete = 1;

        for (i = 0; i < snap.zone_count; i++) {
            struct buddy_zone_sample *z;

            if (frame.zone_count >= KM_BUDDY_MAX_ZONES) {
                frame.zones_dropped = snap.zone_count - frame.zone_count;
                break;
            }

            z = &frame.zones[frame.zone_count];
            memset(z, 0, sizeof(*z));
            km_strlcpy(z->node_name, snap.zones[i].node_name,
                       sizeof(z->node_name));
            km_strlcpy(z->zone_name, snap.zones[i].zone_name,
                       sizeof(z->zone_name));
            z->order_count = (uint32_t)snap.zones[i].order_count;
            /* 有异常行时保守标记为不完整（理由见上方注释） */
            z->complete = (snap.bad_line_count == 0);

            {
                size_t k;

                for (k = 0; k < snap.zones[i].order_count &&
                            k < KM_BUDDY_MAX_ORDERS;
                     k++) {
                    uint32_t order = snap.zones[i].orders[k].order;

                    if (order < KM_BUDDY_MAX_ORDERS)
                        z->blocks[order] = snap.zones[i].orders[k].free_blocks;
                    if (order > z->max_order)
                        z->max_order = order;
                }
            }

            frame.zone_count++;
        }

        buddy_snapshot_free(&snap);

        /*
         * 序列化写入：仅快照线程写入，主线程在停止后才读取，
         * 因此无需加锁（停止时先 join 快照线程再分析）。
         */
        buddy_series_append(&ctx->buddy, &frame);
        ctx->buddy_collect_count++;

        /*
         * 同一采样时刻顺带记录迁移类型汇总（§12.1 可选数据源）。
         * 读取失败不影响 Buddy 基础快照：只是该段报告不可用。
         */
        migrate_sample_tick(ctx, frame.timestamp_ns);
    }

    return NULL;
}

/* 指纹窗口快照回调：把 window_tracker 的窗口序号转给指纹集合。
 *
 * 为什么用回调而不是让 window_tracker 直接依赖 fingerprint_set：
 *   窗口模块只管时间轴，指纹聚合是另一个模块。解耦后窗口逻辑可独测。
 */
static void on_window_fp_tick(void *user, uint64_t window_index)
{
    struct run_ctx *ctx = user;

    if (ctx && ctx->fingerprints)
        fingerprint_window_tick(ctx->fingerprints, window_index);
}

/*
 * 提交当前窗口的适配层。
 *
 * 只做两件事：取指纹活动字节合计（窗口模块不依赖指纹实现），
 * 然后交给 window_tracker_close。窗口序列、容量滚动、空窗口判断、
 * 序号推进全部在模块内部完成。
 */
static void window_push(struct run_ctx *ctx, uint64_t active_objects,
                        uint64_t active_bytes, uint64_t end_ns)
{
    uint64_t fp_bytes = 0;

    if (!ctx)
        return;

    if (ctx->fingerprints) {
        uint64_t fo = 0;

        fingerprint_totals(ctx->fingerprints, &fo, &fp_bytes);
    }

    (void)window_tracker_close(&ctx->windows, active_objects,
                               active_bytes, fp_bytes, end_ns);
}

/* 实时状态：每秒原子写一次 JSON，供 TUI / 脚本轮询 */
static void write_live_status(struct run_ctx *ctx, uint64_t now_ns)
{
    struct km_ledger_stats ls;
    uint64_t start = ctx->start_ns;
    uint64_t elapsed_ms = 0;
    uint64_t rate = 0;
    unsigned long long rss_kb = 0;
    char tmp[600];
    FILE *fp;

    if (!ctx->live_status_path)
        return;

    {
        long pages = 0;
        long resident = 0;
        FILE *sfp = fopen("/proc/self/statm", "r");

        if (sfp) {
            if (fscanf(sfp, "%ld %ld", &pages, &resident) == 2)
                rss_kb = (unsigned long long)resident *
                         (unsigned long long)(sysconf(_SC_PAGESIZE) / 1024);
            fclose(sfp);
        }
    }
    if (start != 0 && now_ns > start)
        elapsed_ms = (now_ns - start) / 1000000ULL;
    if (elapsed_ms > 0)
        rate = ctx->consumed * 1000ULL / elapsed_ms;

    ledger_get_stats(ctx->ledger, &ls);

    if (snprintf(tmp, sizeof(tmp), "%s.tmp", ctx->live_status_path) >=
        (int)sizeof(tmp))
        return;

    fp = fopen(tmp, "w");
    if (!fp)
        return;

#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
    fprintf(fp, "{\"transport\":\"perf\",");
#else
    fprintf(fp, "{\"transport\":\"ringbuf\",");
#endif
    fprintf(fp,
            "\"ts_ns\":%llu,\"elapsed_ms\":%llu,\"rate\":%llu,"
            "\"consumed\":%llu,\"transport_consumed\":%llu,"
            "\"alloc\":%llu,\"free\":%llu,"
            "\"active_objects\":%llu,\"active_bytes\":%llu,"
            "\"peak_objects\":%llu,\"duplicate\":%llu,"
            "\"unmatched\":%llu,\"reuse\":%llu,\"dedup\":%llu,"
            "\"windows\":%llu,\"zero_size\":%llu,\"rss_kb\":%llu,"
            "\"bulk_free\":%d,\"stacks\":%d}\n",
            (unsigned long long)now_ns, (unsigned long long)elapsed_ms,
            (unsigned long long)rate,
            (unsigned long long)ctx->consumed,
            (unsigned long long)ctx->transport_consumed,
            (unsigned long long)ctx->alloc_seen,
            (unsigned long long)ctx->free_seen,
            (unsigned long long)ls.active_objects,
            (unsigned long long)ls.active_bytes,
            (unsigned long long)ls.peak_active_objects,
            (unsigned long long)ls.duplicate_alloc,
            (unsigned long long)ls.unmatched_free,
            (unsigned long long)ls.address_reuse,
            (unsigned long long)ls.double_emit_dropped,
            (unsigned long long)ctx->windows.count,
            (unsigned long long)ctx->zero_size_alloc,
            rss_kb,
            ctx->bulk_free_enabled, ctx->stacks_enabled);
    fclose(fp);
    (void)rename(tmp, ctx->live_status_path);
}

static void *consumer_thread(void *arg)
{
    struct run_ctx *ctx = arg;
    struct km_mem_event ev;

    /*
     * 阶段 2：消费线程直接维护账本（设计文档 §9.2 的"事件线程 + 分析线程"
     * 合并为单线程——实测账本处理速度远高于事件产生速度）。
     * 账本内部无锁，必须由本线程独占访问。
     */
    for (;;) {
        struct km_ledger_match match;
        int from_cache_free;
        int from_bulk_free;
        int from_kfree_rcu;
        int32_t fp_alloc_stack_id;
        int fp_have_alloc;
        uint64_t fp_alloc_size;

        if (km_event_queue_pop(&ctx->queue, &ev) != 0)
            break;

        from_cache_free = (ev.type == KM_MEM_EVENT_FREE) &&
                          (ev.flags & KM_MEM_EVENT_F_FROM_CACHE_FREE);
        from_bulk_free = (ev.type == KM_MEM_EVENT_FREE) &&
                         (ev.flags & KM_MEM_EVENT_F_FROM_BULK_FREE);
        from_kfree_rcu = (ev.type == KM_MEM_EVENT_FREE) &&
                         (ev.flags & KM_MEM_EVENT_F_FROM_KFREE_RCU);

        /*
         * 补采的 cache_free / bulk_free / kfree_rcu 事件必须在进入账本之前过滤。
         *
         * 原因：kmem_cache_free 覆盖所有 slab cache，__kfree_rcu_sheaf 也
         * 对所有 slab 对象生效，绝大多数与我们无关。
         * 若直接交给账本，会：
         *   - 让 unmatched_free 从数千暴涨到十几万
         *   - 用无关地址冲刷复用缓存，挤掉真实的复用记录
         * 实测未过滤时 address_reuse 从 7125 掉到 4859，即此原因。
         */
        if ((from_cache_free || from_bulk_free || from_kfree_rcu) &&
            !ledger_is_tracked_address(ctx->ledger, ev.address)) {
            if (from_cache_free)
                ctx->cache_free_unmatched++;
            else
                ctx->probe_free_unmatched++;
            continue; /* 未命中：不计入任何账本统计 */
        }

        ctx->consumed++;

        /*
         * 注意：alloc/free 的事件计数与窗口计数移到账本处理之后，
         * 因为需要 match.dedup 判断该 alloc 是否为"大对象重投递"。
         * 提前计数会把采集噪声算成第二次分配，干扰窗口差值判据。
         */

        /*
         * 按路径聚合（§11）需要在账本处理【之前】捕获分配时的 stack_id：
         * handle_free 会把活动记录置为墓碑，之后就查不到了。
         * 而按路径聚合必须用【分配时】的栈，不能用释放时的栈——
         * 释放点和分配点往往不是同一路径。
         */
        {
            fp_alloc_stack_id = -1;
            fp_have_alloc = 0;
            fp_alloc_size = 0;

            if (ctx->fingerprints && ev.type == KM_MEM_EVENT_FREE) {
                const struct km_allocation_record *rec =
                    ledger_find(ctx->ledger, ev.address);

                if (rec) {
                    /*
                     * 注意：stack_id 可能本身就是 -1（分配时未取到栈）。
                     * 必须用独立布尔量表示“找到了记录”，
                     * 否则“无栈分配”的释放会被误当成“没找到记录”而跳过，
                     * 导致 -1 桶的活动对象只增不减。
                     */
                    fp_have_alloc = 1;
                    fp_alloc_stack_id = (int32_t)rec->stack_id;
                    fp_alloc_size = rec->size;
                }
            }
        }

        /*
         * 测量账本处理延迟（§19.2 的"事件处理延迟"）。
         *
         * 只测 ledger_process_event_full 这一段的耗时，
         * 不含队列出队与统计更新——因为那两项是常数量级，
         * 而账本哈希操作才是随容量增长的可变成本。
         */
        {
            uint64_t t0 = km_monotonic_ns();

            ledger_process_event_full(ctx->ledger, &ev, &match);

            perf_latency_add(&ctx->ledger_latency,
                             km_monotonic_ns() - t0);
        }

        /*
         * 事件与窗口计数必须放在账本处理之后。
         *
         * 原因：大对象 alloc 的重投递（match.dedup）是采集噪声，
         * 不是第二次分配。若仍把它计入窗口 alloc，大对象密集负载下
         * 「alloc − free」会系统性偏正，干扰 RULE-HEAP-001 的第二判据。
         * 真实 duplicate 与容量拒绝（matched=0 但 dedup=0）仍然是
         * 发生过的 alloc 事件，照常计数。
         */
        if (ev.type == KM_MEM_EVENT_ALLOC) {
            ctx->alloc_seen++;
            if (!match.dedup)
                window_tracker_note_alloc(&ctx->windows);
            if (ev.size == 0)
                ctx->zero_size_alloc++;
        } else if (ev.type == KM_MEM_EVENT_FREE) {
            ctx->free_seen++;
            window_tracker_note_free(&ctx->windows);
        }

        /*
         * 实时状态：每秒写一次，供 TUI 轮询。
         * 只在显式要求时产生 I/O；写入由消费线程完成（账本无锁，必须同线程）。
         */
        if (ctx->live_status_path) {
            uint64_t now = km_monotonic_ns();

            if (ctx->live_last_ns == 0 ||
                now - ctx->live_last_ns >= 1000000000ULL) {
                write_live_status(ctx, now);
                ctx->live_last_ns = now;
            }
        }

        /*
         * 按分配路径聚合（§11）。
         *
         * 只在真正入账的事件上记录：
         *   - alloc 必须实际进入账本（未被 duplicate 拒绝）
         *   - free 必须命中活动记录，且能取到分配时的 stack_id
         * 否则 fingerprint 的 active 计数会偏离账本真实状态。
         */
        if (ctx->fingerprints) {
            if (ev.type == KM_MEM_EVENT_ALLOC) {
                if (match.matched) {
                    fingerprint_on_alloc(ctx->fingerprints, &ev, ev.size);
                    if (ev.stack_id >= 0)
                        ctx->stack_alloc_count++;
                    else
                        ctx->stack_missing_count++;
                }
            } else if (ev.type == KM_MEM_EVENT_FREE && fp_have_alloc) {
                fingerprint_on_free(ctx->fingerprints, fp_alloc_stack_id,
                                    fp_alloc_size, ev.timestamp_ns);
            }
        }

        /*
         * 窗口边界检查（§14.3）。
         *
         * 用事件时间戳而非墙上时钟判断窗口边界：
         * 时间戳来自 CLOCK_MONOTONIC（与内核侧同源，§14.1），
         * 不受系统时间调整影响。
         *
         * 窗口记录的是"窗口结束时刻的账本状态"，
         * 正是规则引擎判断"活动对象是否持续增长"所需的输入。
         */
        if (ctx->windows.duration_ns > 0 &&
            ev.timestamp_ns >=
                ctx->windows.start_ns + ctx->windows.duration_ns) {
            struct km_ledger_stats ls;
            uint64_t fp_bytes = 0;

            ledger_get_stats(ctx->ledger, &ls);

            if (ctx->fingerprints) {
                uint64_t fo = 0;

                fingerprint_totals(ctx->fingerprints, &fo, &fp_bytes);
            }

            /*
             * 逐窗口推进交给 window_tracker_advance：
             * 它负责"提交最后一个窗口 + 对中间窗口计入观测空洞"。
             * 这段逻辑曾有严重缺陷（中间窗口全部丢失且不计入任何统计），
             * 现在有 test_phase15 覆盖。
             */
            (void)window_tracker_advance(&ctx->windows, ev.timestamp_ns,
                                         ls.active_objects, ls.active_bytes,
                                         fp_bytes);
        }

        /*
         * cache_free 补采的地址匹配统计。
         * 走到这里的 cache_free 事件必然命中（未命中的已 continue），
         * 但仍记录 match 以保证统计口径与账本内部一致。
         */
        if (from_cache_free && match.matched)
            ctx->cache_free_matched++;
        if ((from_bulk_free || from_kfree_rcu) && match.matched)
            ctx->probe_free_matched++;
    }

    /*
     * 收尾：补记最后一个未完成的窗口。
     *
     * 为什么必须补：窗口只在"事件跨越边界"时才提交。于是
     *   - 5 秒采集（事件跨度 4 秒）→ 0 个窗口，报告显示"没有窗口数据"；
     *   - 40 秒采集 → 只记 7 个窗口，最后约 4 秒被整个丢弃。
     * 前者让人以为"观测时长不足"，后者是静默的数据丢失。
     *
     * 空窗口判断在 window_tracker_close 内部：没有 alloc/free 就不提交，
     * 避免无事件会话造出全零窗口。
     *
     * 结束时刻取 last_event_ns 而非墙上时钟：后者会把 stop 的响应延迟
     * 算进观测窗口。
     */
    {
        struct km_ledger_stats ls;

        ledger_get_stats(ctx->ledger, &ls);

        if (ctx->windows.cur_alloc > 0 || ctx->windows.cur_free > 0) {
            uint64_t end_ns = (ls.last_event_ns > ctx->windows.start_ns)
                                  ? ls.last_event_ns
                                  : ctx->windows.start_ns;

            window_push(ctx, ls.active_objects, ls.active_bytes, end_ns);
        }
    }

    return NULL;
}

/*
 * 判断一段调用栈文本是否被排除规则命中。
 *
 * 匹配方式：子串匹配（区分大小写）。
 * 理由：栈文本包含 "+0x偏移" 和 "[模块]"，精确匹配函数名会失效。
 *
 * 注意：子串匹配可能误伤（如 "drm" 也会匹配 "drm_kms_helper"），
 * 这是有意的取舍——宁可多过滤，也不要让使用者手工写正则。
 * 报告中会给出被过滤的数量，使用者能判断是否过度过滤。
 *
 * 空模式串必须跳过：strstr(text, "") 返回 text 本身（非 NULL），
 * 若不特判会让所有条目被过滤。
 */
static int stack_excluded(const char *stack_text, const char *const *patterns,
                          size_t count)
{
    size_t i;

    if (!stack_text || !patterns)
        return 0;

    for (i = 0; i < count; i++) {
        if (patterns[i] && patterns[i][0] != '\0' &&
            strstr(stack_text, patterns[i]) != NULL)
            return 1;
    }
    return 0;
}

/*
 * 把 page_fail 样本里的 stack_id 符号化成文本，随会话落盘。
 *
 * 时机：采集已停止、collector 尚未销毁、栈 map 仍可读。
 * 只对 Order >= KM_PAGE_FAIL_STACK_MIN_ORDER 的样本有 stack_id；
 * 低阶样本保持空文本，报告显示“未采集”，不能伪造调用栈。
 */
static void page_fail_symbolize_samples(struct page_fail_stats *pf,
                                        struct km_collector *collector)
{
    struct ksymtab ktab;
    char err[256];
    size_t i;

    if (!pf || !collector || pf->samples_kept == 0)
        return;

    /*
     * 先检查是否真的存在带栈样本：没有就不分配文本数组，
     * 避免“开了 page-fail 但全是低阶失败”的会话白占 512 KiB。
     */
    {
        size_t k;
        int any = 0;

        for (k = 0; k < pf->samples_kept; k++) {
            size_t idx = (pf->samples_head + KM_PAGE_FAIL_SAMPLE_CAPACITY -
                          pf->samples_kept + k) %
                         KM_PAGE_FAIL_SAMPLE_CAPACITY;

            if (pf->samples[idx].stack_id >= 0) {
                any = 1;
                break;
            }
        }
        if (!any)
            return;
    }

    pf->sample_stacks = calloc(KM_PAGE_FAIL_SAMPLE_CAPACITY,
                               sizeof(*pf->sample_stacks));
    if (!pf->sample_stacks)
        return;

    err[0] = '\0';
    if (ksymtab_load(&ktab, "/proc/kallsyms", err, sizeof(err)) != 0) {
        page_fail_stats_free_stacks(pf);
        return;
    }
    if (ktab.addresses_are_zeroed) {
        ksymtab_free(&ktab);
        page_fail_stats_free_stacks(pf);
        return;
    }

    for (i = 0; i < pf->samples_kept; i++) {
        size_t idx = (pf->samples_head + KM_PAGE_FAIL_SAMPLE_CAPACITY -
                      pf->samples_kept + i) %
                     KM_PAGE_FAIL_SAMPLE_CAPACITY;
        uint64_t frames[32];
        int nframes;

        if (pf->samples[idx].stack_id < 0)
            continue;

        nframes = km_collector_get_stack(collector,
                                         pf->samples[idx].stack_id, frames,
                                         sizeof(frames) / sizeof(frames[0]));
        if (nframes > 0)
            (void)ksymtab_render_stack(&ktab, frames, (size_t)nframes,
                                       pf->sample_stacks[idx],
                                       KM_PAGE_FAIL_STACK_TEXT);
    }

    ksymtab_free(&ktab);
}

static int cmd_start(int argc, char **argv)
{
    struct collector_config cfg;
    struct km_collector *collector = NULL;
    struct collector_stats stats;
    struct run_ctx ctx;
    char errbuf[512];
    char obj_path[512];
    int duration = 0;
    int enable_diag = 0;
    int i;
    /*
     * 参数解析阶段的暂存区：ctx 在解析之后会被 memset 清零，
     * 因此 --exclude 的结果必须先放在局部数组里。
     */
    const char *exclude_patterns[16];
    size_t exclude_count = 0;
    /*
     * JSON 报告的暂存区（--json）。
     *
     * 为什么在 cmd_start 里暂存而不是在需要时才计算：
     * 报告数据分散在多个代码块里（Buddy 风险、质量、规则、热点），
     * 且部分依赖 collector（栈读取）——collector 在函数末尾就被销毁。
     * 所以在各块产出结果时就地保存，最后统一渲染。
     */
    const char *json_path = NULL;
    /* 会话保存（§18.3）。--no-session 时保持 NULL。 */
    const char *session_dir = NULL; /* NULL 表示用默认 ./sessions */
    /* 运行期间可选地把实时统计写入该文件（供 TUI/脚本轮询） */
    const char *live_status_path = NULL;
    int enable_session = 1;
    struct km_session *session = NULL;
    char session_err[256];
    /* 配置文件（§18.2）。加载后覆盖命令行默认值，命令行再覆盖配置。 */
    const char *config_path = NULL;
    int config_lenient = 0;
    struct km_config file_cfg;
    int have_file_cfg = 0;
    /* 进程登记文件（status / stop 的依据），默认路径按权限选择 */
    const char *pid_path;
    int pidfile_owned = 0;
    /*
     * 记录命令行是否显式指定了某些项。
     * 配置文件只覆盖"未指定"的项——命令行优先级更高。
     *
     * 没有这些标志时，无法区分"命令行给了默认同值"与"没给"，
     * 会导致配置文件覆盖用户的显式选择。
     */
    int cfg_ringbuf_given = 0;
    int cfg_queue_given = 0;
    int cfg_alloc_free_given = 0;
    int cfg_cache_free_given = 0;
    int cfg_bulk_free_given = 0;
    int cfg_stacks_given = 0;
    int cfg_page_fail_given = 0;
    /*
     * 预先清零：即使下面的代码路径没有填写这些结构（如 Buddy 帧不足 2 帧
     * 导致 json_risk_ok 保持 0），也不会把未初始化栈内容读进报告。
     * 编译器对"可能未初始化"的告警在这里是真实风险，不是噪声。
     */
    struct buddy_risk_report json_risk;
    int json_risk_ok = 0;
    struct quality_report json_quality;
    struct rule_set json_rules;
    int json_diag_ok = 0;
    struct report_fingerprint_entry json_fps[10];
    size_t json_fp_count = 0;
    /*
     * 符号解析率的全局汇总（§16.2 质量维度"符号解析率"）。
     *
     * 为什么在热点块里累加：符号解析只发生在渲染调用栈时，
     * 这里是唯一能拿到"帧总数 / 已解析帧数"的位置。
     * 汇总后再交给质量评估，避免质量模块凭空猜测。
     */
    uint64_t sym_frames_total = 0;
    uint64_t sym_frames_resolved = 0;
    int sym_attempted = 0;
    struct perf_cpu json_cpu;
    struct perf_mem json_mem;
    double json_wall_sec = 0.0;
    int json_cpu_ok = 0;
    int json_mem_ok = 0;
    int exit_code = 0;
    pthread_t tid;
    pthread_t buddy_tid;
    int have_thread = 0;
    int have_buddy_thread = 0;
    uint64_t proc_start_ns = km_monotonic_ns();
    uint64_t collect_start_ns = 0;
    uint64_t collect_end_ns = 0;

    /*
     * 启动时能力探测结果（§5.2 第 1 步、§18.3 会话内容）。
     * cap_ok = 0 表示探测本身失败，此时不据此禁用任何数据源。
     */
    struct capability_report cap;
    int cap_ok = 0;
    /* 能力探测的 JSON 文本：先渲染好，等会话目录建好后再落盘 */
    char *cap_json = NULL;
    /* capability.json 是否真的写成功（用于最后的文件计数与提示） */
    int cap_session_ok = 0;

    /*
     * 由配置决定、并在运行期真正生效的开关。
     * 过去这些字段只被解析、不生效，属于"静默无效"——
     * §18.2 明确要求对不支持的功能必须告知。
     */
    int enable_buddy = 1;
    int enable_cross_layer = 1;
    int heap_enabled = 0;
    unsigned window_ms = 5000;
    unsigned buddy_interval_ms = 1000;

    /*
     * 规则阈值（§15.3）。默认值与 config_defaults()、rule_inputs_init()
     * 三处保持一致；配置文件给出时在下方覆盖。
     */
    unsigned rule_growth_min_windows = 3;
    unsigned rule_buddy_declines = 2;
    unsigned rule_min_obs_seconds = 10;
    unsigned rule_loss_pct = 5;
    unsigned rule_double_emit_gap_us = 100;

    memset(&cfg, 0, sizeof(cfg));
    /*
     * JSON 暂存结构必须在任何分支填写之前清零：
     * 若采集过程中途失败或分支未执行，报告也不能读到栈垃圾值。
     */
    memset(&json_risk, 0, sizeof(json_risk));
    memset(&json_quality, 0, sizeof(json_quality));
    memset(&json_rules, 0, sizeof(json_rules));
    memset(&json_fps, 0, sizeof(json_fps));
    memset(&json_cpu, 0, sizeof(json_cpu));
    memset(&json_mem, 0, sizeof(json_mem));

    pid_path = default_pid_path();

    cfg.enable_alloc = 1;
    cfg.enable_free = 1;
    cfg.ring_buffer_bytes = 8u << 20;
    cfg.queue_capacity = 65536;

    /*
     * BPF 对象默认路径。
     * 不使用相对当前工作目录的路径，而是优先使用编译期注入的绝对路径，
     * 这样从任意目录运行 `sudo kmscope start` 都能找到对象文件。
     * 若用户在构建时未定义该宏（例如手工编译），退回相对路径并给出提示。
     */
#ifdef KMSCOPE_DEFAULT_BPF_OBJ
    km_strlcpy(obj_path, KMSCOPE_DEFAULT_BPF_OBJ, sizeof(obj_path));
#else
    km_strlcpy(obj_path, "build/bpf/mem_events.bpf.o", sizeof(obj_path));
#endif

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--bpf-obj") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --bpf-obj 缺少参数\n");
                return 2;
            }
            km_strlcpy(obj_path, argv[++i], sizeof(obj_path));
        } else if (strcmp(argv[i], "--duration") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --duration 缺少参数\n");
                return 2;
            }
            duration = atoi(argv[++i]);
            if (duration <= 0) {
                fprintf(stderr, "错误: --duration 必须为正整数秒\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--ring-buffer") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --ring-buffer 缺少参数\n");
                return 2;
            }
            cfg.ring_buffer_bytes = (unsigned)strtoul(argv[++i], NULL, 10);
            cfg_ringbuf_given = 1;
        } else if (strcmp(argv[i], "--queue") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --queue 缺少参数\n");
                return 2;
            }
            cfg.queue_capacity = (size_t)strtoul(argv[++i], NULL, 10);
            cfg_queue_given = 1;
        } else if (strcmp(argv[i], "--alloc-only") == 0) {
            cfg.enable_free = 0;
            cfg_alloc_free_given = 1;
        } else if (strcmp(argv[i], "--free-only") == 0) {
            cfg.enable_alloc = 0;
            cfg_alloc_free_given = 1;
        } else if (strcmp(argv[i], "--diag-duplicate") == 0) {
            enable_diag = 1;
        } else if (strcmp(argv[i], "--cache-free") == 0) {
            cfg.enable_cache_free = 1;
            cfg_cache_free_given = 1;
        } else if (strcmp(argv[i], "--bulk-free") == 0) {
            cfg.enable_bulk_free = 1;
            cfg_bulk_free_given = 1;
        } else if (strcmp(argv[i], "--stacks") == 0) {
            cfg.enable_stacks = 1;
            cfg_stacks_given = 1;
        } else if (strcmp(argv[i], "--page-fail") == 0) {
            cfg.enable_page_fail = 1;
            cfg_page_fail_given = 1;
        } else if (strcmp(argv[i], "--inject-synthetic") == 0) {
            /*
             * 合成失败注入只用于仪器验证，必须在构建时显式启用。
             *
             * 未启用宏时直接拒绝，而不是"接受参数但什么也不做"：
             * 后者会让使用者拿到一份 total=0 的结果，误以为
             * "注入已生效、但系统没有失败"。
             */
#if KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER <= 0
            fprintf(stderr,
                    "错误: 本二进制未启用合成失败注入。\n"
                    "      需在构建时设置 "
                    "-DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=<order>"
                    "（例如 9）后重新编译。\n");
            return 2;
#else
            cfg.enable_synthetic_fail = 1;
#endif
        } else if (strcmp(argv[i], "--exclude") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --exclude 缺少参数\n");
                return 2;
            }
            if (exclude_count >=
                sizeof(exclude_patterns) / sizeof(exclude_patterns[0])) {
                fprintf(stderr, "错误: --exclude 最多 %zu 个\n",
                        sizeof(exclude_patterns) /
                            sizeof(exclude_patterns[0]));
                return 2;
            }
            /*
             * 暂存到局部数组而非直接写 ctx：
             * ctx 在参数解析之后会被 memset 清零，
             * 直接写入会被静默抹掉（这个坑实际踩过）。
             */
            exclude_patterns[exclude_count++] = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --json 缺少参数\n");
                return 2;
            }
            json_path = argv[++i];
        } else if (strcmp(argv[i], "--session-dir") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --session-dir 缺少参数\n");
                return 2;
            }
            session_dir = argv[++i];
        } else if (strcmp(argv[i], "--live-status") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --live-status 缺少参数\n");
                return 2;
            }
            live_status_path = argv[++i];
        } else if (strcmp(argv[i], "--no-session") == 0) {
            enable_session = 0;
        } else if (strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --config 缺少参数\n");
                return 2;
            }
            config_path = argv[++i];
        } else if (strcmp(argv[i], "--config-lenient") == 0) {
            config_lenient = 1;
        } else if (strcmp(argv[i], "--pid-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --pid-file 缺少参数\n");
                return 2;
            }
            pid_path = argv[++i];
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }

    cfg.bpf_obj_path = obj_path;

    /*
     * 加载配置文件（§18.2）。
     *
     * 优先级：命令行 > 配置文件 > 代码默认值。
     * 因此这里先把配置里的值写进 cfg，命令行参数在上面的解析循环里
     * 已经写过一遍——所以需要记录"命令行是否显式指定"，否则配置会覆盖它。
     *
     * 简化处理：配置文件先加载，然后只在命令行【未指定】时采用配置值。
     * 由于解析循环先执行，这里无法区分"默认值"与"命令行指定"，
     * 因此对这几项采用保守策略：配置文件的值优先于代码默认值，
     * 但若命令行指定了，以命令行为准（通过下面的显式标志判断）。
     */
    if (config_path) {
        char cerr[512];

        config_defaults(&file_cfg);
        cerr[0] = '\0';

        if (config_load_file(config_path, config_lenient, &file_cfg, cerr,
                             sizeof(cerr)) != 0) {
            fprintf(stderr, "错误: 配置文件无效 —— %s\n", cerr);
            return 2;
        }

        have_file_cfg = 1;

        if (cerr[0] != '\0') {
            /* 宽松模式的警告 */
            fprintf(stderr, "警告: %s\n", cerr);
        }

        /*
         * 应用配置到运行时 cfg。
         *
         * 只覆盖"命令行没有显式指定"的项。为简化实现，
         * 这里记录命令行是否给过对应参数。
         */
        if (!cfg_ringbuf_given)
            cfg.ring_buffer_bytes = file_cfg.ring_buffer_bytes;
        if (!cfg_queue_given)
            cfg.queue_capacity = file_cfg.user_queue_capacity;
        if (!cfg_alloc_free_given) {
            cfg.enable_alloc = file_cfg.enable_heap ? 1 : 0;
            cfg.enable_free = file_cfg.enable_heap ? 1 : 0;
        }
        if (!cfg_cache_free_given)
            cfg.enable_cache_free = file_cfg.enable_cache_free;
        if (!cfg_bulk_free_given)
            cfg.enable_bulk_free = file_cfg.enable_bulk_free;
        if (!cfg_stacks_given)
            cfg.enable_stacks = file_cfg.enable_stacks;
        if (!cfg_page_fail_given)
            cfg.enable_page_fail = file_cfg.enable_page_fail;
        if (!session_dir)
            session_dir = file_cfg.session_dir;

        /*
         * 采样与分析参数（§18.2 sampling.*）。
         *
         * 这几项没有对应的命令行参数，配置值直接生效。
         * 过去它们只被解析、不生效，属于"静默无效"——
         * 使用者以为改了窗口长度，实际仍是硬编码的 5 秒。
         */
        buddy_interval_ms = file_cfg.buddy_interval_ms;
        window_ms = file_cfg.analysis_window_ms;
        enable_buddy = file_cfg.enable_buddy ? 1 : 0;
        enable_cross_layer = file_cfg.enable_cross_layer_rules ? 1 : 0;
        rule_growth_min_windows = file_cfg.rule_heap_growth_min_windows;
        rule_buddy_declines = file_cfg.rule_buddy_min_declines;
        rule_min_obs_seconds = file_cfg.rule_min_observation_seconds;
        rule_loss_pct = file_cfg.rule_incomplete_loss_pct;
        rule_double_emit_gap_us = file_cfg.rule_double_emit_gap_us;

        /*
         * 阈值与默认值不同时必须显式说明。
         * §15.3 要求默认值不能被当成普适科学阈值，
         * 使用者需要一眼看到"这次用的是校准过的门槛"。
         */
        if (file_cfg.rule_heap_growth_min_windows != 3 ||
            file_cfg.rule_buddy_min_declines != 2 ||
            file_cfg.rule_min_observation_seconds != 10 ||
            file_cfg.rule_incomplete_loss_pct != 5 ||
            file_cfg.rule_double_emit_gap_us != 100) {
            fprintf(stderr,
                    "已应用规则阈值: Heap 连续增长 >= %u 窗口 / "
                    "Buddy 连续下降 >= %u 次 / 最短观测 %u 秒 / "
                    "丢失率门槛 %u%% / 大对象事件去重窗口 %u us\n",
                    file_cfg.rule_heap_growth_min_windows,
                    file_cfg.rule_buddy_min_declines,
                    file_cfg.rule_min_observation_seconds,
                    file_cfg.rule_incomplete_loss_pct,
                    file_cfg.rule_double_emit_gap_us);
        }

        /*
         * §18.2 要求：对不支持的功能，启动时必须明确告知是
         * 忽略、禁用还是启动失败。这里逐项显式说明，不允许静默。
         */
        if (file_cfg.enable_cma) {
            fprintf(stderr,
                    "提示: 配置 collector.enable_cma=true —— 本版本未实现 "
                    "CMA 专项分析（设计书 §13 列为 P2），\n"
                    "      该项被【忽略】；CMA 仅在能力探测中报告存在性，"
                    "不参与采集。\n");
        }
        if (!enable_buddy) {
            fprintf(stderr,
                    "提示: 配置 collector.enable_buddy=false —— "
                    "本次【禁用】Buddy 快照采集，\n"
                    "      buddy.json 将记录 enabled=false 且没有帧序列。\n");
        }
        if (!enable_cross_layer) {
            fprintf(stderr,
                    "提示: 配置 analysis.enable_cross_layer_rules=false —— "
                    "本次【禁用】跨层共现规则 RULE-CROSS-001。\n");
        }
        if (!file_cfg.enable_fingerprint && cfg.enable_stacks) {
            fprintf(stderr,
                    "说明: 配置 analysis.enable_fingerprint=false，但 "
                    "collector.enable_stacks=true。\n"
                    "      本版本的指纹聚合是栈采集的一部分（活动对象计数"
                    "依赖它），因此仍会输出指纹；\n"
                    "      若确实不需要指纹统计，请关闭 collector.enable_stacks。\n");
        }

        fprintf(stderr, "已加载配置: %s\n", config_path);
    }

    heap_enabled = (cfg.enable_alloc || cfg.enable_free) ? 1 : 0;

    /*
     * 至少要有一种数据源，否则本次采集没有意义。
     * 在创建 pid 文件、探测能力、创建会话目录之前拒绝，
     * 避免留下一个"只有元数据、没有任何数据"的半成品会话。
     */
    if (!heap_enabled && !enable_buddy) {
        fprintf(stderr,
                "错误: Heap 与 Buddy 采集均被禁用"
                "（collector.enable_heap=false 且 "
                "collector.enable_buddy=false）。\n"
                "  本次会话没有任何数据源，已拒绝启动。\n"
                "  如需路线 B（Buddy-only），请只关闭 collector.enable_heap。\n");
        return 2;
    }

    /*
     * 路线 B（Buddy-only，§4.4）：Heap 关闭时完全不接触 eBPF。
     * 依赖 Heap 的从属能力必须同步关闭，不能"配置了但静默无效"。
     */
    if (!heap_enabled) {
        fprintf(stderr,
                "提示: 已进入路线 B（Buddy-only）：Heap 采集被禁用，\n"
                "      不加载 eBPF，不产生 Object Ledger / 窗口 / 堆栈热点；\n"
                "      本会话不具备 Heap 对象级生命周期观测能力（§4.4）。\n");
        if (cfg.enable_stacks) {
            fprintf(stderr,
                    "      配置 collector.enable_stacks=true 随 Heap 关闭而禁用。\n");
            cfg.enable_stacks = 0;
        }
        if (cfg.enable_cache_free) {
            fprintf(stderr,
                    "      配置 collector.enable_cache_free=true "
                    "随 Heap 关闭而禁用。\n");
            cfg.enable_cache_free = 0;
        }
        if (cfg.enable_bulk_free) {
            fprintf(stderr,
                    "      配置 collector.enable_bulk_free=true "
                    "随 Heap 关闭而禁用。\n");
            cfg.enable_bulk_free = 0;
        }
        if (cfg.enable_page_fail) {
            fprintf(stderr,
                    "      配置 collector.enable_page_fail=true "
                    "随 Heap 关闭而禁用（失败探针依赖 Heap 采集链路）。\n");
            cfg.enable_page_fail = 0;
        }
        if (cfg.enable_synthetic_fail) {
            fprintf(stderr,
                    "      --inject-synthetic 随 Heap 关闭而禁用"
                    "（合成注入没有探针可挂载）。\n");
            cfg.enable_synthetic_fail = 0;
        }
    }

    /*
     * 合成注入依赖失败探针：没有 --page-fail 就没有可注入的判定点。
     * 在打开采集器之前拦截，避免产出一份"标记为合成、实际没注入"的空结果。
     */
    if (cfg.enable_synthetic_fail && !cfg.enable_page_fail) {
        fprintf(stderr,
                "错误: --inject-synthetic 必须与 --page-fail 同时使用。\n");
        return 2;
    }

    if (cfg.enable_synthetic_fail) {
        fprintf(stderr,
                "警告: 已启用合成失败注入（仪器验证专用）。\n"
                "      探针会把 order >= %d 的成功分配伪造成失败，\n"
                "      内核中的分配实际是成功的，请求侧不会出现失败；\n"
                "      结果只能证明记录与上报链路正确，不能作为真实失败的证据。\n",
                KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.live_status_path = live_status_path;
    ctx.bulk_free_enabled = cfg.enable_bulk_free;
    ctx.stacks_enabled = cfg.enable_stacks;

    /*
     * 把参数解析阶段暂存的过滤规则搬进 ctx。
     * 必须在 memset 之后——否则会被清零。
     */
    if (exclude_count > 0) {
        size_t k;

        for (k = 0; k < exclude_count; k++)
            ctx.exclude_patterns[k] = exclude_patterns[k];
        ctx.exclude_count = exclude_count;
    }

    if (km_event_queue_init(&ctx.queue, cfg.queue_capacity) != 0) {
        fprintf(stderr, "错误: 事件队列初始化失败\n");
        return 1;
    }

    /*
     * 阶段 2：初始化 Object Ledger。
     * 容量取用户态队列的两倍作为初始值（默认 131072 槽位 ≈ 7.3 MiB），
     * 上限使用默认值（4,194,304 槽位 ≈ 224 MiB），
     * 确保长时间运行内存有界（§19.1）。
     * 内存受限的目标应同时调小 --queue（账本初始容量随它线性变化）。
     */
    if (ledger_init(&ctx.ledger, cfg.queue_capacity * 2, 0) != KM_OK) {
        fprintf(stderr, "错误: 账本初始化失败\n");
        km_event_queue_destroy(&ctx.queue);
        return 1;
    }

    /*
     * 大对象 alloc 事件重投递去重。
     * 内核为大对象触发两次 kmalloc tracepoint，这里按配置窗口去重，
     * 避免把同一次分配算成 duplicate_alloc。0 表示显式关闭。
     */
    ledger_set_double_emit_dedup(ctx.ledger,
                                 (uint64_t)rule_double_emit_gap_us * 1000);

    /* 诊断模式必须在消费线程启动前开启 */
    if (cfg.enable_stacks) {
        if (fingerprint_init(&ctx.fingerprints, 1024) != 0) {
            fprintf(stderr,
                    "警告: 指纹统计初始化失败（内存不足），"
                    "--stacks 将只采集栈但不能聚合\n");
            cfg.enable_stacks = 0;
        } else {
            fprintf(stderr, "已启用调用栈采集（--stacks）\n");
        }
    }

    /* 诊断模式必须在消费线程启动前开启 */
    if (enable_diag && !heap_enabled) {
        fprintf(stderr,
                "提示: --diag-duplicate 依赖 Heap 事件，"
                "路线 B 下已忽略。\n");
    }
    if (enable_diag && heap_enabled) {
        ledger_enable_diag(ctx.ledger, 1);
        if (!ledger_diag(ctx.ledger)) {
            fprintf(stderr, "警告: 诊断模式启用失败（内存不足），继续正常采集\n");
        } else {
            fprintf(stderr, "已启用重复分配诊断（--diag-duplicate）\n");
        }
    }

    /*
     * 初始化停止通知用的同步原语。
     * 必须在创建任何线程之前完成，否则线程可能访问未初始化对象。
     */
    if (pthread_mutex_init(&ctx.stop_mu, NULL) != 0) {
        fprintf(stderr, "错误: 互斥量初始化失败\n");
        ledger_destroy(ctx.ledger);
        km_event_queue_destroy(&ctx.queue);
        return 1;
    }

    /*
     * 关键：条件变量必须显式设置为 CLOCK_MONOTONIC。
     *
     * pthread_cond_timedwait 默认按 CLOCK_REALTIME 解释超时时间。
     * 若传入 CLOCK_MONOTONIC 的 deadline（系统启动后秒数，如 8 万），
     * 而条件变量按 CLOCK_REALTIME（Unix 时间戳，如 17.9 亿）解释，
     * 该 deadline 永远处于过去，timedwait 会立即返回 ETIMEDOUT，
     * 循环退化为"无间隔连续采样"。
     *
     * 实测影响：20 秒内采样 144134 次（预期 20 次），
     * 环形缓冲 512 帧被瞬间填满，趋势分析完全失效。
     *
     * 选择 MONOTONIC 而非 REALTIME 的理由（§14.1）：
     * 单调时钟不受系统时间调整影响，采样间隔不会被 NTP 校时打乱。
     *
     * 若 setclock 失败（非 POSIX 实现），退回默认条件变量，
     * 并在 buddy_thread 中使用 REALTIME 构造 deadline。
     */
    ctx.stop_cv_monotonic = 0;
    {
        pthread_condattr_t attr;
        int created = 0;

        if (pthread_condattr_init(&attr) == 0) {
            if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0) {
                if (pthread_cond_init(&ctx.stop_cv, &attr) == 0) {
                    ctx.stop_cv_monotonic = 1;
                    created = 1;
                }
            }
            pthread_condattr_destroy(&attr);
        }

        if (!created) {
            if (pthread_cond_init(&ctx.stop_cv, NULL) != 0) {
                fprintf(stderr, "错误: 条件变量初始化失败\n");
                pthread_mutex_destroy(&ctx.stop_mu);
                ledger_destroy(ctx.ledger);
                km_event_queue_destroy(&ctx.queue);
                return 1;
            }
            fprintf(stderr,
                    "警告: 无法把条件变量设为 CLOCK_MONOTONIC，"
                    "退回 CLOCK_REALTIME（系统时间跳变可能影响采样间隔）\n");
        }
    }

    /*
     * 登记采集进程（status / stop 的唯一依据）。
     *
     * 放在加载 eBPF 与创建会话目录之前：
     *   - 第二个实例在创建任何会话目录之前就被拒绝，不留下空目录；
     *   - 加载阶段 status 就能看到实例。
     *
     * 文件存在且记录的进程存活 -> 拒绝启动（BUSY）。
     * 文件存在但进程已消失 -> 视为上次异常退出的残留，接管。
     */
    {
        struct km_pidfile_info self;
        char pid_err[256];
        int prc;

        pid_err[0] = '\0';
        prc = km_pidfile_acquire(pid_path, &self, pid_err, sizeof(pid_err));
        if (prc != KM_PIDFILE_OK) {
            if (prc == KM_PIDFILE_BUSY) {
                fprintf(stderr,
                        "错误: 已有采集实例在运行（pid %d）\n"
                        "  会话目录: %s\n"
                        "  停止它:   kmscope stop\n"
                        "  确需并行: 用 --pid-file 指定另一个登记文件\n",
                        (int)self.pid,
                        self.session_dir[0] ? self.session_dir : "（未知）");
            } else {
                fprintf(stderr,
                        "错误: 无法创建 pid 文件 %s —— %s\n"
                        "  提示: 用 --pid-file 指定可写路径\n",
                        pid_path, pid_err[0] ? pid_err : "未知原因");
            }
            pthread_cond_destroy(&ctx.stop_cv);
            pthread_mutex_destroy(&ctx.stop_mu);
            ledger_destroy(ctx.ledger);
            km_event_queue_destroy(&ctx.queue);
            return 1;
        }
        pidfile_owned = 1;
        fprintf(stderr, "进程登记: %s（pid %d）\n", pid_path, (int)getpid());
    }

    /*
     * 启动时能力探测（§5.2 数据流第 1 步、§7.1）。
     *
     * 为什么必须在加载 eBPF 之前做：
     *   能力探测回答"这台机器支持什么"，加载失败只能回答"这次为什么失败"。
     *   先探测才能给出可操作的结论（缺 tracefs / 缺权限 / 缺 CONFIG），
     *   并把结果随会话存档，供事后复核（§18.3）。
     *
     * 探测失败不阻止采集：探测本身可能因为权限或 /proc 异常失败，
     * 而实际加载仍可能成功。此时不据此禁用任何数据源。
     */
    {
        struct strbuf cj;
        int prc;

        memset(&cap, 0, sizeof(cap));
        prc = capability_probe_all(&cap);

        if (prc == KM_OK) {
            enum km_status tfs;

            cap_ok = 1;

            /*
             * tracefs_location 只有 found/mounted/events_readable 三个布尔，
             * 没有直接的 status 字段，这里按同一套语义折算，
             * 避免报告里出现"找到了但读不了"却被说成可用。
             */
            if (cap.tracefs.found && cap.tracefs.events_readable)
                tfs = KM_STATUS_AVAILABLE;
            else if (cap.tracefs.found)
                tfs = KM_STATUS_DEGRADED;
            else
                tfs = KM_STATUS_UNAVAILABLE;

            fprintf(stderr,
                    "能力探测: tracefs=%s buddy=%s "
                    "alloc=%s free=%s\n",
                    km_status_name(tfs),
                    cap.buddy_info_readable ? "available" : "unavailable",
                    (cap.selected_alloc_index >= 0)
                        ? cap.candidates[cap.selected_alloc_index].event
                        : "未选定",
                    (cap.selected_free_index >= 0)
                        ? cap.candidates[cap.selected_free_index].event
                        : "未选定");

            /*
             * 输出紧凑能力矩阵（§1337「启动时输出内核能力矩阵」）。
             *
             * 为什么只打状态与名称、不打完整 reason：
             * 完整文本在 `kmscope caps` 与会话的 capability.json 里都有，
             * 采集启动时刷屏会淹没更重要的事件统计。这里给出"一眼能看出
             * 哪些能力不可用"的最小信息集，同时指明去哪看细节。
             */
            {
                size_t ci;

                fprintf(stderr, "能力矩阵（详见 kmscope caps）：\n");
                for (ci = 0; ci < cap.item_count; ci++)
                    fprintf(stderr, "  [%s] %s\n",
                            km_status_name(cap.items[ci].status),
                            cap.items[ci].name);
            }

            /*
             * 关键能力缺失时给出可操作提示，而不是等加载失败再猜。
             * 这里只提示、不改写用户选择——探测可能有假阴性。
             *
             * 路线 B 例外：Heap 本来就被配置关闭，此时提示"Heap 采集很可能失败"
             * 与上文"已进入路线 B"直接矛盾，会让使用者以为配置没生效。
             */
            if (heap_enabled &&
                (cap.selected_alloc_index < 0 ||
                 cap.selected_free_index < 0)) {
                fprintf(stderr,
                        "警告: 未找到可用的 kmem 分配/释放 Tracepoint，"
                        "Heap 采集很可能失败。\n"
                        "      请先运行 `kmscope caps` 查看原因。\n");
            }

            /* 渲染成 JSON 存档（§18.3「能力探测结果」） */
            strbuf_init(&cj);
            if (capability_report_render_json(&cap, &cj) == KM_OK) {
                size_t n = strbuf_len(&cj);

                cap_json = malloc(n + 1);
                if (cap_json) {
                    memcpy(cap_json, strbuf_cstr(&cj), n);
                    cap_json[n] = '\0';
                }
            }
            strbuf_free(&cj);
        } else {
            fprintf(stderr,
                    "警告: 能力探测失败（错误码 %d），"
                    "本次会话不保存 capability.json\n",
                    prc);
        }
    }

    if (heap_enabled) {
        fprintf(stderr, "正在加载 eBPF: %s\n", obj_path);

        if (km_collector_open(&cfg, &collector, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "错误: %s\n", errbuf);
            if (pidfile_owned)
                km_pidfile_release(pid_path);
            pthread_cond_destroy(&ctx.stop_cv);
            pthread_mutex_destroy(&ctx.stop_mu);
            ledger_destroy(ctx.ledger);
            km_event_queue_destroy(&ctx.queue);
            /* 能力探测已分配的资源必须释放（否则每次失败都漏一份） */
            if (cap_ok)
                capability_report_free(&cap);
            free(cap_json);
            return 1;
        }

        /*
         * 传输通道必须在 attach 之前打开。
         * perf 通道如果不先为每个 CPU 建好 perf event，attach 后
         * 到首次 poll 之间提交的事件会因 helper 失败而丢失
         * （实测 10 秒采集丢约 10%，直接导致守恒不成立）。
         * Ring Buffer 提前创建无副作用。
         */
        if (km_collector_open_transport(collector, &ctx.queue) != 0) {
            fprintf(stderr, "错误: 传输通道初始化失败（%s）\n", errbuf);
            km_collector_destroy(collector);
            if (pidfile_owned)
                km_pidfile_release(pid_path);
            pthread_cond_destroy(&ctx.stop_cv);
            pthread_mutex_destroy(&ctx.stop_mu);
            ledger_destroy(ctx.ledger);
            km_event_queue_destroy(&ctx.queue);
            if (cap_ok)
                capability_report_free(&cap);
            free(cap_json);
            return 1;
        }

        /*
         * 采集窗口从 attach 之前开始计时：
         * attach 之后事件立刻可能产生，若等主循环再起表，
         * 事件跨度会大于采集时长（实测 12.1s > 10.0s）。
         */
        collect_start_ns = km_monotonic_ns();
        ctx.start_ns = collect_start_ns;

        if (km_collector_attach(collector, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "错误: %s\n", errbuf);
            km_collector_destroy(collector);
            if (pidfile_owned)
                km_pidfile_release(pid_path);
            pthread_cond_destroy(&ctx.stop_cv);
            pthread_mutex_destroy(&ctx.stop_mu);
            ledger_destroy(ctx.ledger);
            km_event_queue_destroy(&ctx.queue);
            if (cap_ok)
                capability_report_free(&cap);
            free(cap_json);
            return 1;
        }
    } else {
        fprintf(stderr, "Heap 采集未启用，跳过 eBPF 加载（路线 B）\n");
    }

    /*
     * 创建会话目录（§18.3）。
     *
     * 放在 eBPF 加载之后：加载失败时不留下只有 meta.json 的半成品
     * 目录，否则 report 会把"从未采集"误读成"采集了但全是空"。
     *
     * 但创建失败不阻止采集——采集结果仍有价值（会打印到 stdout）。
     * 失败只记录警告，并在结束时影响退出码。
     */
    if (enable_session) {
        session_err[0] = '\0';
        if (session_create(session_dir, &session, session_err,
                           sizeof(session_err)) == 0) {
            fprintf(stderr, "会话目录: %s\n", session_path(session));

            /*
             * 能力探测结果随会话存档（§18.3）。
             * 写入失败不单独报错：session 内部已累计失败次数，
             * session_finish 会统一反映到退出码。
             */
            if (cap_json &&
                session_write_json(session, "capability.json",
                                   cap_json) != 0) {
                fprintf(stderr,
                        "警告: 写入 capability.json 失败，"
                        "报告将缺少能力矩阵\n");
            } else if (cap_json) {
                cap_session_ok = 1;
            }
        } else {
            fprintf(stderr,
                    "警告: 无法创建会话目录 —— %s\n"
                    "      采集将继续，但数据不会保存到文件。\n",
                    session_err[0] ? session_err : "未知原因");
        }
    }

    /*
     * 会话目录创建后补进 pid 文件，status 才能告诉使用者
     * "这次采集的数据写到哪里"。
     * 更新失败不影响采集，但必须警告——否则 status 会显示空目录。
     */
    if (pidfile_owned) {
        if (km_pidfile_update(pid_path,
                              session ? session_path(session) : "") != 0)
            fprintf(stderr,
                    "警告: 无法更新 pid 文件中的会话目录（status 将显示为空）\n");
    }

    g_ctx = &ctx;
    install_signal_handlers();

    /*
     * 初始化窗口聚合（§14.3）。
     *
     * 窗口长度来自配置 sampling.analysis_window_ms（默认 5000）。
     * 窗口过小会导致每个窗口事件太少、趋势判据失效，下限保护到 100 ms。
     * 起点用 CLOCK_MONOTONIC，与事件时间戳同源（§14.1）。
     *
     * 指纹快照通过回调注入：窗口模块不认识指纹集合，
     * 由 on_window_fp_tick 完成转发。这样窗口逻辑可独立单测。
     */
    {
        struct timespec now;
        uint64_t start_ns;

        clock_gettime(CLOCK_MONOTONIC, &now);
        start_ns = (uint64_t)now.tv_sec * 1000000000ULL +
                   (uint64_t)now.tv_nsec;

        if (window_ms < 100)
            window_ms = 100;

        window_tracker_init(&ctx.windows, start_ns,
                            (uint64_t)window_ms * 1000000ULL);
        window_tracker_set_fp_tick(&ctx.windows, on_window_fp_tick, &ctx);
        ctx.start_ns = start_ns; /* 实时进度基准，不能跟随窗口推进 */
        perf_latency_init(&ctx.ledger_latency);
    }

    if (!heap_enabled) {
        fprintf(stderr, "Heap 事件消费线程未启动（Heap 采集未启用）\n");
    } else if (pthread_create(&tid, NULL, consumer_thread, &ctx) == 0)
        have_thread = 1;
    else
        fprintf(stderr, "警告: 事件消费线程创建失败，仅统计 Ring Buffer 消费数\n");

    /*
     * Buddy 快照线程：与事件链路独立，周期性采样。
     *
     * 配置 collector.enable_buddy=false 时完全不启动该线程——
     * 报告里 buddy.enabled 必须如实反映，而不是固定写 1。
     */
    buddy_series_init(&ctx.buddy);
    ctx.buddy_interval_ms = buddy_interval_ms ? buddy_interval_ms : 1000;
    if (!enable_buddy) {
        fprintf(stderr, "Buddy 快照采集已禁用（配置 collector.enable_buddy=false）\n");
    } else if (pthread_create(&buddy_tid, NULL, buddy_thread, &ctx) == 0)
        have_buddy_thread = 1;
    else
        fprintf(stderr, "警告: Buddy 快照线程创建失败，将缺少页面趋势数据\n");

    fprintf(stderr, "采集已启动（加载路径: %s）\n",
            collector ? km_collector_loader_name(collector)
                      : "未加载（Heap 采集未启用）");
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
    fprintf(stderr, "传输通道: perf_event_array（目标内核无 Ring Buffer）\n");
#else
    fprintf(stderr, "传输通道: BPF Ring Buffer\n");
#endif
    fprintf(stderr, "Buddy 快照间隔: %u ms\n", ctx.buddy_interval_ms);
    fprintf(stderr, "按 Ctrl-C 停止，或在另一终端执行 kmscope stop%s\n",
            duration ? "（或等待指定时长结束）" : "");

    /*
     * 时长用单调时钟：time(NULL) 只有秒级精度，会让“30 秒”实际停在
     * 30.0~30.9 秒之间，且受系统时间调整影响。
     *
     * 常规路径已在 attach 前起表；路线 B（无 attach）在这里补起。
     */
    if (collect_start_ns == 0) {
        collect_start_ns = km_monotonic_ns();
        ctx.start_ns = collect_start_ns;
    }

    while (!ctx.stop_requested) {
        if (collector) {
            struct collector_stats live_stats;

            if (km_collector_poll(collector, &ctx.queue, 200) != 0) {
                fprintf(stderr, "错误: Ring Buffer 轮询失败\n");
                break;
            }
            /* 同一条线程内读取，供实时状态展示传输取出量 */
            km_collector_get_stats(collector, &live_stats);
            ctx.transport_consumed = live_stats.ringbuf_consumed;
        } else {
            /*
             * 路线 B：没有事件链路可轮询。用固定步长睡眠，
             * 既不让 CPU 空转，也能被信号及时打断。
             */
            struct timespec tick = {0, 200L * 1000L * 1000L};

            nanosleep(&tick, NULL);
        }

        if (duration > 0 &&
            km_monotonic_ns() - collect_start_ns >=
                (uint64_t)duration * 1000000000ULL)
            break;
    }
    fprintf(stderr, "\n正在停止采集...\n");

    /*
     * 关键：必须显式通知所有线程停止。
     *
     * stop_requested 原本只在信号处理器里被设置（Ctrl-C / SIGTERM）。
     * 但 --duration 到期是"正常结束"，不会有信号到来，
     * 此时 Buddy 线程仍在等待下一次采样，
     * pthread_join 会永久阻塞，进程卡在"正在停止采集..."。
     *
     * 这是真实发生过的死锁。
     */
    ctx.stop_requested = 1;
    pthread_mutex_lock(&ctx.stop_mu);
    ctx.stop_flag = 1;
    pthread_cond_broadcast(&ctx.stop_cv);
    pthread_mutex_unlock(&ctx.stop_mu);

    /* 先停采集，再排空队列，最后读取统计，顺序不能颠倒 */
    if (collector)
        km_collector_stop(collector);
    km_event_queue_close(&ctx.queue);

    if (have_thread)
        pthread_join(tid, NULL);
    if (have_buddy_thread)
        pthread_join(buddy_tid, NULL);

    /*
     * 采集窗口在【停止完成】时才收口，而不是主循环退出时。
     *
     * 原因：循环退出到 km_collector_stop() 之间仍有几十毫秒，
     * 这期间内核还会为已附加的 tracepoint 产生事件并进入队列；
     * 若在退出循环时就把 collect_end 定下来，这些事件的
     * timestamp 会晚于 collect_end，导致"事件跨度 > 采集时长"的
     * 假异常（实测 5.087s > 5.064s）。收口放在 join 之后，
     * 保证首末事件都落在 [collect_start, collect_end] 内。
     */
    collect_end_ns = km_monotonic_ns();

    /*
     * 统计的唯一权威来源是采集器内部计数：
     * Ring Buffer 回调在采集器内累加，CLI 不维护副本。
     * 先取传输层/用户态计数，再单独刷新内核侧 map 计数。
     *
     * 路线 B 没有 collector，计数保持全 0；报告由 heap_enabled=0 标注，
     * 不能把这些 0 解释成"采集到了但全是空"。
     */
    stats = (struct collector_stats){0};
    if (collector) {
        km_collector_get_stats(collector, &stats);
        km_collector_refresh_stats(collector, &stats);
    }

    /*
     * 回填逐窗口的丢失计数（§14.3）。
     *
     * 必须在这里做：线程已全部 join，采集器计数稳定，
     * 不存在跨线程读取。消费线程写窗口时无法安全读到
     * 采集器内部计数（那是无同步的普通结构体），
     * 所以在那一侧只能留 0。
     *
     * 口径：窗口记录的是"窗口结束时的累计丢失"。
     * 我们在收尾阶段只知道最终累计值，无法还原每个窗口的历史值，
     * 因此把最终累计值写入最后一个窗口，其余保持 0 并在报告里说明。
     * 这个取舍必须显式声明，不能假装每个窗口都有准确值。
     */
    if (ctx.windows.count > 0) {
        ctx.windows.slots[ctx.windows.count - 1].lost_cumulative =
            stats.kernel_submit_fail + stats.userspace_queue_drop;
    }

    /* 队列自身也记了丢弃数，与采集器计数取一致值（以采集器为准） */
    if (stats.userspace_queue_drop == 0)
        stats.userspace_queue_drop = km_event_queue_drop_count(&ctx.queue);

    if (!heap_enabled) {
        printf("\n采集统计\n");
        printf("==================================================\n");
        printf("  Heap 采集未启用（collector.enable_heap=false），"
               "本会话跳过 eBPF 与事件链路。\n");
        printf("  Object Ledger / 窗口 / 堆栈热点均不适用；"
               "页面数据见下方 Buddy 分析。\n");
    } else {
        /* 报告：分层列出每个计数，不合并 */
        printf("\n采集统计（分层，不可合并解读）\n");
        printf("==================================================\n");
        printf("内核侧\n");
        printf("  kernel_submit_fail_count   : %llu%s\n",
               (unsigned long long)stats.kernel_submit_fail,
               stats.kernel_submit_fail_readable ? "" : "（统计不可读）");
        printf("传输层\n");
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
        printf("  perf_consumer_event        : %llu\n",
               (unsigned long long)stats.ringbuf_consumed);
#else
        printf("  ringbuf_consumer_event     : %llu\n",
               (unsigned long long)stats.ringbuf_consumed);
#endif
        printf("  event_size_mismatch        : %llu\n",
               (unsigned long long)stats.event_size_mismatch);
        printf("  event_zero_timestamp       : %llu\n",
               (unsigned long long)stats.event_zero_timestamp);
        printf("  malformed_event_count      : %llu\n",
               (unsigned long long)stats.malformed_event);
        printf("  unknown_type_count         : %llu\n",
               (unsigned long long)stats.unknown_type);
        printf("  null_addr_free (kfree(NULL)): %llu（合法 no-op，未入账本）\n",
               (unsigned long long)stats.event_null_addr_free);
        printf("  null_addr_alloc (分配失败)  : %llu（真实行为，未入账本）\n",
               (unsigned long long)stats.event_null_addr_alloc);
        printf("  free 来源 kfree / cache_free / bulk_free / kfree_rcu: "
               "%llu / %llu / %llu / %llu\n",
               (unsigned long long)stats.free_from_kfree,
               (unsigned long long)stats.free_from_cache_free,
               (unsigned long long)stats.free_from_bulk_free,
               (unsigned long long)stats.free_from_kfree_rcu);

        /*
         * 补采诊断：cache_free 为 0 时必须说明是哪一层的问题，
         * 不能只报一个 0 让人猜。
         */
        if (stats.cache_free_enabled) {
            struct collector_cache_free_diag diag;

            km_collector_get_cache_free_diag(collector, &diag);

            printf("  cache_free 补采诊断       : ");
            if (!diag.stat_readable) {
                printf("统计 map 不可读（补采未真正生效）\n");
            } else if (diag.seen == 0) {
                printf("程序从未被触发（seen=0）\n");
                printf("    → 附加上可能失败，或该内核无 kmem_cache_free 事件\n");
            } else {
                printf("触发 %llu 次，产生事件 %llu 条\n",
                       (unsigned long long)diag.seen,
                       (unsigned long long)stats.free_from_cache_free);
                printf("    地址命中账本 / 未命中 : %llu / %llu\n", ctx.cache_free_matched,
                       ctx.cache_free_unmatched);
                if (ctx.cache_free_matched > 0) {
                    printf("    → 命中说明确实存在「kmalloc 对象的 cache_free 释放」\n");
                    printf("      这正是此前未采集的释放路径，补采有效。\n");
                } else {
                    printf("    → 全部未命中：这些 cache_free 释放的都是非 kmalloc 对象，\n");
                    printf("      说明该假说在本次负载下不成立。\n");
                }
            }
        }

        /*
         * 补采诊断：延迟释放为 0 时必须说明是哪一层的问题。
         * 同时必须标出实际使用的探针（sheaf / bulk），
         * 否则"未命中"会被误读成"假说不成立"。
         */
        if (stats.bulk_free_enabled) {
            struct collector_bulk_free_diag diag;

            km_collector_get_bulk_free_diag(collector, &diag);

            if (diag.mode == KM_BULK_FREE_MODE_SHEAF)
                printf("  kfree_rcu 补采诊断(入队) : ");
            else if (diag.mode == KM_BULK_FREE_MODE_BULK)
                printf("  bulk_free 补采诊断        : ");
            else if (diag.mode == KM_BULK_FREE_MODE_BOTH)
                printf("  kfree_rcu 补采诊断(sheaf+bulk): ");
            else
                printf("  延迟释放补采诊断          : ");

            if (!diag.stat_readable) {
                printf("统计 map 不可读（补采未真正生效）\n");
            } else if (diag.seen == 0) {
                printf("程序从未被触发（seen=0）\n");
                printf("    → kprobe 可能未挂上，或本次负载没有延迟释放调用\n");
            } else {
                printf("触发 %llu 次，提交事件 %llu 条",
                       (unsigned long long)diag.seen,
                       (unsigned long long)diag.emitted);
                if (diag.skipped > 0)
                    printf("，未能采集 %llu 个指针（超上限或读取失败）",
                           (unsigned long long)diag.skipped);
                printf("\n");
                printf("    地址命中账本 / 未命中 : %llu / %llu\n",
                       ctx.probe_free_matched, ctx.probe_free_unmatched);
                if (diag.mode == KM_BULK_FREE_MODE_BOTH)
                    printf("    事件来源 sheaf / bulk : %llu / %llu\n",
                           (unsigned long long)stats.free_from_kfree_rcu,
                           (unsigned long long)stats.free_from_bulk_free);
                if (ctx.probe_free_matched > 0) {
                    printf("    → 命中说明确实存在「经 RCU 延迟释放的 "
                           "kmalloc 对象」\n");
                    printf("      这正是此前未采集的释放路径，补采有效。\n");
                    if (diag.mode != KM_BULK_FREE_MODE_BULK)
                        printf("      注：sheaf 模式在入队时刻记录，"
                               "对象真正回收要等一个宽限期。\n");
                } else {
                    printf("    → 全部未命中：被释放的对象均不在账本中，\n");
                    printf("      本次负载下该路径不能解释 duplicate_alloc。\n");
                }
            }
        }

        printf("用户态\n");
        printf("  userspace_queue_drop_count : %llu\n",
               (unsigned long long)stats.userspace_queue_drop);
        printf("  ledger_processed_event     : %llu\n", ctx.consumed);
        printf("\n事件观测\n");
        printf("  alloc 事件                 : %llu\n", ctx.alloc_seen);
        printf("  free  事件                 : %llu\n", ctx.free_seen);
        printf("  size=0 的 alloc            : %llu\n", ctx.zero_size_alloc);
        printf("  零地址事件（未入账本）     : %llu",
               (unsigned long long)(stats.event_null_addr_free +
                                    stats.event_null_addr_alloc));

        /*
         * 显式说明"事件数 vs 账本处理数"的差值来源。
         *
         * 没有这句说明，使用者会误以为"采了 1000 万条却只处理 126 万条"
         * 是丢失或 bug。实际上差值恰好等于零地址事件——
         * 这是 kfree(NULL) 与进程退出时批量释放的正常结果。
         */
        if (stats.ringbuf_consumed > 0) {
            uint64_t null_total = stats.event_null_addr_free +
                                  stats.event_null_addr_alloc;
            /*
             * page_fail_total 是页面分配失败记录数：它也从同一个 Ring Buffer
             * 取出，但不进入账本（不是对象生命周期事件）。
             * 不计入这里，启用 --page-fail 后守恒等式会凭空多出差额。
             */
            uint64_t page_fail_total = stats.page_fail.total;
            /*
             * 补采事件里的未命中项同样是从 Ring Buffer 取出后被消费线程
             * 主动丢弃的（预过滤），必须计入守恒，否则补采开启后会凭空
             * 出现与未命中数相等的差额，被误读成"事件丢失"。
             */
            uint64_t supplemental_skip =
                (uint64_t)ctx.cache_free_unmatched +
                (uint64_t)ctx.probe_free_unmatched;
            uint64_t accounted = null_total + page_fail_total +
                                 supplemental_skip + (uint64_t)ctx.consumed;

            printf("（占 %.1f%%）\n",
                   (double)null_total * 100.0 /
                       (double)stats.ringbuf_consumed);

            if (accounted == stats.ringbuf_consumed) {
                printf("    → 事件数 %llu = 零地址 %llu + 页失败 %llu"
                       " + 补采未命中 %llu + 账本处理 %llu（守恒）\n",
                       (unsigned long long)stats.ringbuf_consumed,
                       (unsigned long long)null_total,
                       (unsigned long long)page_fail_total,
                       (unsigned long long)supplemental_skip,
                       (unsigned long long)ctx.consumed);
            } else {
                /*
                 * 不守恒时必须暴露差额，不能静默。
                 * 差额来源：malformed、unknown_type、队列丢弃。
                 */
                printf("    → 事件数 %llu ≠ 零地址 %llu + 页失败 %llu"
                       " + 补采未命中 %llu + 账本处理 %llu"
                       "（差额 %lld，见上方各类异常计数）\n",
                       (unsigned long long)stats.ringbuf_consumed,
                       (unsigned long long)null_total,
                       (unsigned long long)page_fail_total,
                       (unsigned long long)supplemental_skip,
                       (unsigned long long)ctx.consumed,
                       (long long)stats.ringbuf_consumed -
                           (long long)accounted);
            }
        } else {
            printf("\n");
        }

        printf("\nGate A 判读提示\n");
        printf("==================================================\n");

        if (stats.ringbuf_consumed == 0) {
            printf("  ✗ 未收到任何事件。请依次排查：\n");
            printf("    1) 布局核对是否通过（不匹配会拒绝附加，见上面错误输出）\n");
            printf("    2) 是否用内核自身的内存分配作为负载：\n");
            printf("       用户态 malloc/bytearray 不会触发 kmem/kmalloc，\n");
            printf("       应使用 cat /proc/*、ping、dd 等让内核分配内存的操作\n");
            printf("    3) Ring Buffer 是否被内核拒绝（见 dmesg）\n");
        } else {
            printf("  ✓ 采集到事件（%llu 条）\n",
                   (unsigned long long)stats.ringbuf_consumed);
        }

        if (ctx.alloc_seen > 0 && ctx.free_seen == 0)
            printf("  ! 有 alloc 无 free：可能 kfree 未挂载成功，"
                   "或该 workload 确实只分配不释放\n");

        if (stats.userspace_queue_drop > 0)
            printf("  ! 用户态队列发生丢弃：账本将不完整，需标记 DEGRADED\n");

        if (stats.kernel_submit_fail > 0)
            printf("  ! Ring Buffer 提交失败：内核侧丢弃，需增大 ring buffer\n");

        if (stats.event_size_mismatch > 0)
            printf("  ! 记录长度不符：内核与用户态结构定义漂移，"
                   "需检查 event.h 与 BPF 侧结构是否一致\n");

        if (stats.event_zero_timestamp > 0)
            printf("  ! 时间戳为 0：字段偏移可能错误，数据无法参与时间线\n");

        /*
         * 零地址事件占比较高时的说明：这不是异常，但会让人误以为丢数据。
         * kfree(NULL) 在内核中非常普遍（大量代码直接 kfree 而不判空）。
         */
        if (stats.ringbuf_consumed > 0) {
            unsigned long long null_total = (unsigned long long)
                (stats.event_null_addr_free + stats.event_null_addr_alloc);
            unsigned long long pct =
                null_total * 100ULL / (unsigned long long)stats.ringbuf_consumed;

            if (pct >= 10)
                printf("  i 零地址事件占 %llu%%（多为 kfree(NULL)）："
                       "不属于数据异常，但账本不收录\n", pct);
        }

        printf("\n注意：以上仅为采集链路验证。事件语义正确性仍需用可控工作负载核对，\n");
        printf("      不能仅凭“收到了事件”判定 Gate A 通过（设计文档 §20.5）。\n");
    }

    if (!heap_enabled) {
        printf("\nObject Ledger 账本统计\n");
        printf("==================================================\n");
        printf("  Heap 采集未启用，本会话无对象级账本数据。\n");
    } else {
        /* ---- Object Ledger 报告（阶段 2） ---- */
        {
            struct km_ledger_stats ls;
            uint64_t span_ns;

            ledger_get_stats(ctx.ledger, &ls);
            span_ns = (ls.last_event_ns > ls.first_event_ns)
                          ? (ls.last_event_ns - ls.first_event_ns)
                          : 0;

            printf("\nObject Ledger 账本统计\n");
            printf("==================================================\n");

            /*
             * 丢弃与 duplicate_alloc 的因果链必须在账本段开头就点明：
             * 用户最先看的是这里的数字，若等到末尾汇总才提示，
             * duplicate 的涨幅已经被当成"账本逻辑有问题"了。
             */
            if (stats.kernel_submit_fail > 0 ||
                stats.userspace_queue_drop > 0) {
                printf("  ! 本轮存在事件丢弃（内核提交失败 %llu / 队列丢弃 %llu）：\n"
                       "    账本不完整，duplicate_alloc 与活动对象数可能被高估，\n"
                       "    不得据此判定泄漏；建议加大 --ring-buffer 与 --queue 重跑。\n",
                       (unsigned long long)stats.kernel_submit_fail,
                       (unsigned long long)stats.userspace_queue_drop);
            }

            printf("账本基础\n");
            printf("  事件计数 alloc / free      : %llu / %llu\n",
                   (unsigned long long)ls.alloc_events,
                   (unsigned long long)ls.free_events);
            printf("  活动对象（会话结束时）     : %llu\n",
                   (unsigned long long)ls.active_objects);
            printf("  活动字节（会话结束时）     : %llu\n",
                   (unsigned long long)ls.active_bytes);
            printf("  累计分配 / 释放字节        : %llu / %llu\n",
                   (unsigned long long)ls.total_allocated_bytes,
                   (unsigned long long)ls.total_freed_bytes);
            printf("  峰值活动对象 / 字节        : %llu / %llu\n",
                   (unsigned long long)ls.peak_active_objects,
                   (unsigned long long)ls.peak_active_bytes);
            printf("  观测时间跨度               : %.3f 秒\n",
                   (double)span_ns / 1e9);

            printf("\n账本异常（全部必须向外报告，不得隐藏）\n");
            printf("  duplicate_alloc（重复分配）: %llu\n",
                   (unsigned long long)ls.duplicate_alloc);
            printf("  double_emit_dropped（大对象重投递去重）: %llu\n",
                   (unsigned long long)ls.double_emit_dropped);
            printf("  unmatched_free（未匹配释放）: %llu\n",
                   (unsigned long long)ls.unmatched_free);
            printf("  address_reuse（地址复用）  : %llu\n",
                   (unsigned long long)ls.address_reuse);
            printf("  invalid_events（无效事件） : %llu\n",
                   (unsigned long long)ls.invalid_events);
            printf("  capacity_exceeded（超容量）: %llu\n",
                   (unsigned long long)ls.capacity_exceeded);
            printf("  zero_size_alloc（零大小）  : %llu\n",
                   (unsigned long long)ls.zero_size_alloc);

            printf("\n账本资源\n");
            printf("  当前槽位 / 上限            : %zu / %zu\n", ls.capacity,
                   ls.max_capacity);
            printf("  账本内存占用               : %zu 字节 (%zu KB)\n",
                   ledger_memory_bytes(ctx.ledger),
                   ledger_memory_bytes(ctx.ledger) / 1024);

            /*
             * 自洽性自检。
             * 不变式：active_bytes == total_allocated_bytes - total_freed_bytes
             * 这条不变式能抓出"字节被重复累加""事件计数与账本状态脱节"等
             * 内部错误。必须每次运行都检查，不能只依赖单元测试——
             * 因为真实事件流才会产生 duplicate/unmatched 等异常组合。
             */
            {
                uint64_t expect = ls.total_allocated_bytes -
                                  (ls.total_freed_bytes <= ls.total_allocated_bytes
                                       ? ls.total_freed_bytes
                                       : ls.total_allocated_bytes);
                int consistent = (ls.active_bytes == expect);

                printf("\n自洽性自检\n");
                printf("  不变式: 活动字节 == 累计分配 - 累计释放\n");
                printf("    实际活动字节      : %llu\n",
                       (unsigned long long)ls.active_bytes);
                printf("    累计分配 - 释放   : %llu\n",
                       (unsigned long long)expect);

                if (consistent) {
                    printf("  ✓ 不变式成立，字节账目自洽\n");
                } else {
                    int64_t diff = (int64_t)ls.active_bytes - (int64_t)expect;

                    printf("  ✗ 不变式不成立！差额 %lld 字节\n", (long long)diff);
                    printf("    这是账本内部错误，相关统计与结论均不可信。\n");
                    printf("    可能原因：某类事件被计入流量但未进入账本（或反之）。\n");
                }
            }

            /*
             * 账本健康判读。
             * 关键原则（§10.7）：会话结束时仍活动 ≠ 泄漏。
             */
            printf("\n账本健康判读\n");
            printf("==================================================\n");

            if (ls.duplicate_alloc == 0 && ls.unmatched_free == 0) {
                printf("  ✓ 无重复分配、无未匹配释放：账本内部自洽\n");
                if (ls.double_emit_dropped > 0)
                    printf("  i 另有 %llu 条大对象 alloc 重投递已去重"
                           "（同一次分配的两次 tracepoint，非异常）\n",
                           (unsigned long long)ls.double_emit_dropped);
            } else {
                if (ls.duplicate_alloc > 0)
                    printf("  ! 存在 %llu 次重复分配：可能为事件乱序、free 丢失、"
                           "地址复用或数据源语义问题，不能判定为泄漏\n",
                           (unsigned long long)ls.duplicate_alloc);
                if (ls.unmatched_free > 0)
                    printf("  ! 存在 %llu 次未匹配释放：可能为 alloc 丢失、"
                           "会话外分配或未采集的分配路径（如 kmem_cache_alloc）\n",
                           (unsigned long long)ls.unmatched_free);
            }

            if (ls.capacity_exceeded > 0)
                printf("  ! 账本达到容量上限：活动对象数已不可信，"
                       "结论必须标记 INCOMPLETE\n");

            if (ls.active_objects > 0) {
                printf("  i 会话结束时仍有 %llu 个活动对象（%llu 字节）：\n",
                       (unsigned long long)ls.active_objects,
                       (unsigned long long)ls.active_bytes);
                printf("    按规定只能称为「未观察到释放的对象」，不能称为泄漏。\n");
                printf("    判定泄漏需多窗口持续增长 + 工作负载结束后不回落"
                       " + 数据质量足够（§10.7）。\n");
            }

            printf("\n注意：账本是基于已观测事件的状态，不是内核真实状态的绝对镜像（§10.1）。\n");
        }
    }

    /* ---- 重复分配诊断结果（仅在 --diag-duplicate 下输出） ---- */
    {
        struct km_ledger_diag *dg = ledger_diag(ctx.ledger);

        if (dg && dg->enabled) {
            char buf[4096];

            printf("\n重复分配诊断（--diag-duplicate）\n");
            printf("==================================================\n");

            if (diag_render_text(dg, buf, sizeof(buf)) > 0)
                fputs(buf, stdout);
        }
    }

    /* ---- Buddy 趋势分析报告（阶段 3） ---- */
    {
        struct buddy_risk_report risk;
        const struct buddy_frame *latest = buddy_series_latest(&ctx.buddy);

        printf("\nBuddy 页面状态分析\n");
        printf("==================================================\n");

        if (ctx.buddy.count == 0) {
            printf("  未采集到任何快照%s\n",
                   ctx.buddy_parse_failures > 0 ? "（解析失败，见下方计数）" : "");
            if (ctx.buddy_parse_failures > 0)
                printf("  /proc/buddyinfo 解析失败次数: %llu\n",
                       ctx.buddy_parse_failures);
        } else {
            printf("  快照数                     : %zu%s\n", ctx.buddy.count,
                   ctx.buddy.overwritten > 0 ? "（环形缓冲已覆盖旧帧）" : "");
            printf("  采样间隔 / 采集次数        : %u ms / %llu\n",
                   ctx.buddy_interval_ms, ctx.buddy_collect_count);
            printf("  解析失败次数               : %llu\n",
                   ctx.buddy_parse_failures);

            if (latest) {
                uint64_t total_pages = 0;
                size_t zi;

                for (zi = 0; zi < latest->zone_count; zi++)
                    total_pages +=
                        buddy_zone_free_pages(&latest->zones[zi]);

                printf("  最新帧 Zone 数             : %zu%s\n",
                       latest->zone_count,
                       latest->zones_dropped > 0 ? "（超出容量已丢弃部分）"
                                                 : "");
                printf("  Buddy 空闲等效页数         : %llu（%.2f MiB）\n",
                       (unsigned long long)total_pages,
                       (double)total_pages * (double)latest->page_size /
                           (1024.0 * 1024.0));

                printf("\n  最新帧各 Zone 明细\n");
                printf("  %-8s %-10s %-14s %s\n", "Node", "Zone",
                       "Order>=4 块数", "等效页数");
                for (zi = 0; zi < latest->zone_count; zi++) {
                    const struct buddy_zone_sample *z = &latest->zones[zi];
                    uint32_t k;
                    uint64_t high = 0;

                    for (k = 4; k <= z->max_order; k++)
                        high += z->blocks[k];

                    printf("  %-8s %-10s %-14llu %llu\n", z->node_name,
                           z->zone_name, (unsigned long long)high,
                           (unsigned long long)buddy_zone_free_pages(z));
                }
            }
        }

        /*
         * 高阶页风险判定（§12.5）。
         * 要求至少 3 帧才能形成趋势；连续下降次数门槛来自配置（§15.3）。
         */
        if (ctx.buddy.count >= 2) {
            int rc = buddy_analyze_high_order_risk(
                &ctx.buddy, 4, /* 关注 Order>=4 */
                3,            /* 至少 3 帧 */
                rule_buddy_declines, /* 至少连续下降次数（可配置） */
                &risk);

            printf("\n  高阶页风险判定（Order>=4，需≥3 帧，连续下降≥%u 次）\n",
                   rule_buddy_declines);

            if (rc != 0) {
                printf("    分析失败（参数或数据异常）\n");
            } else {
                /* 供 JSON 报告复用，避免二次计算出现不一致 */
                json_risk = risk;
                json_risk_ok = 1;

                switch (risk.level) {
                case BUDDY_RISK_INSUFFICIENT:
                    printf("    状态: 数据不足，无法判定\n");
                    break;
                case BUDDY_RISK_NONE:
                    printf("    状态: 未发现风险信号\n");
                    break;
                case BUDDY_RISK_SIGNAL:
                    printf("    状态: 风险信号\n");
                    printf("    Zone: %s / %s\n", risk.node_name,
                           risk.zone_name);
                    printf("    Order>=%u 块数: %llu → %llu（Δ=%lld）\n",
                           risk.from_order,
                           (unsigned long long)risk.start_blocks,
                           (unsigned long long)risk.end_blocks,
                           (long long)risk.delta);
                    if (risk.has_ratio)
                        printf("    变化比例: %.1f%%\n",
                               risk.delta_ratio * 100.0);
                    printf("    理论可拆分能力 C_m: %llu → %llu\n",
                           (unsigned long long)risk.start_split_capacity,
                           (unsigned long long)risk.end_split_capacity);
                    printf("    该 Zone 总空闲页: %llu → %llu（Δ=%lld%s）\n",
                           (unsigned long long)risk.start_total_pages,
                           (unsigned long long)risk.end_total_pages,
                           (long long)risk.total_pages_delta,
                           risk.has_total_ratio ? "" : "，比例无定义");
                    if (risk.has_total_ratio)
                        printf("      相对变化: %+.2f%%（容差 ±5%%）\n",
                               risk.total_ratio_pct);
                    printf("    低阶（Order<%u）块数/页数: %llu / %llu\n",
                           risk.from_order,
                           (unsigned long long)risk.low_order_blocks,
                           (unsigned long long)risk.low_order_pages);
                    break;
                default:
                    printf("    状态: 未知\n");
                    break;
                }

                /*
                 * 判读依据与限制说明：无论哪种 level 都必须输出。
                 * 只给"未发现风险"四个字，使用者无法判断
                 * 是真的没风险，还是判定维度选错了。
                 */
                if (risk.rationale[0] != '\0')
                    printf("    依据: %s\n", risk.rationale);
                if (risk.limitation[0] != '\0')
                    printf("    限制: %s\n", risk.limitation);
            }

            /*
             * 逐 Order 趋势明细，便于人工核对。
             * 只输出有变化的项，避免刷屏——但必须说明"有多少项被检查过"，
             * 否则标题下空无一物时，使用者无法区分
             * "确实全都没变化" 与 "这段输出坏了"。
             */
            if (latest) {
                size_t zi;
                size_t checked = 0;
                size_t changed = 0;

                printf("\n  逐 Order 趋势（仅列出有变化的项）\n");

                for (zi = 0; zi < latest->zone_count; zi++) {
                    const struct buddy_zone_sample *z = &latest->zones[zi];
                    uint32_t k;

                    for (k = 0; k <= z->max_order; k++) {
                        struct buddy_order_trend t;

                        if (buddy_compute_order_trend(
                                &ctx.buddy, z->node_name, z->zone_name, k,
                                &t) != 0)
                            continue;

                        checked++;
                        if (t.delta == 0)
                            continue;

                        changed++;
                        printf("    %s/%s Order %u: %llu → %llu (Δ=%lld)\n",
                               z->node_name, z->zone_name, k,
                               (unsigned long long)t.start_blocks,
                               (unsigned long long)t.end_blocks,
                               (long long)t.delta);
                    }
                }

                if (checked == 0) {
                    printf("    （无可用趋势：各 Zone 在本序列中均未出现）\n");
                } else if (changed == 0) {
                    printf("    （已检查 %zu 个 Zone/Order 组合，"
                           "首末帧块数全部相同，无变化）\n", checked);
                } else {
                    printf("    （已检查 %zu 个组合，其中 %zu 个有变化）\n",
                           checked, changed);
                }
            }
        } else if (ctx.buddy.count == 1) {
            printf("\n  高阶页风险判定: 仅 1 帧，无法形成趋势（需≥3 帧）\n");
        }

        printf("\n  口径说明（§12.3 / §12.4）\n");
        printf("    Order k 的每个空闲块含 2^k 个基础页；\n");
        printf("    等效页数 = Σ N_k × 2^k，乘以页大小才是字节数；\n");
        printf("    理论可拆分能力 C_m = Σ_{k>=m} N_k × 2^(k-m)，\n");
        printf("      它只是 Buddy 统计下的理论上限，不保证分配成功。\n");
    }

    /* ---- 分配路径热点（§11 Allocation Fingerprint） ---- */
    if (ctx.fingerprints) {
        struct fingerprint_stat top[10];
        size_t n;
        size_t i;
        struct ksymtab ktab;
        char kerr[256];
        int ksym_ok;

        printf("\n分配路径热点（按活动字节降序）\n");
        printf("==================================================\n");

        /*
         * 栈采集质量。
         *
         * 注意分母：这两个计数只覆盖【成功入账的 alloc】，
         * 因为被 duplicate/capacity 拒绝的事件不会进入指纹统计
         * （否则 fingerprint 的 active 计数会偏离账本真实状态）。
         *
         * 因此不能用 alloc 事件总数作分母——那样会把"被账本拒绝"错算成
         * "栈采集失败"。实测 1416 条 alloc、1347 条入账、69 条 duplicate，
         * 若拿 1416 当分母会显示 95.1%，而真实栈采集成功率是 100%。
         */
        {
            uint64_t total = ctx.stack_alloc_count + ctx.stack_missing_count;

            printf("  栈采集统计          : 成功 %llu / 缺失 %llu",
                   (unsigned long long)ctx.stack_alloc_count,
                   (unsigned long long)ctx.stack_missing_count);
            if (total > 0)
                printf("（成功率 %.2f%%）",
                       (double)ctx.stack_alloc_count * 100.0 /
                           (double)total);
            printf("\n");
            printf("    口径: 分母是【成功入账】的 alloc（%llu 条），"
                   "不是 alloc 事件总数（%llu 条）\n",
                   (unsigned long long)total,
                   (unsigned long long)ctx.alloc_seen);
            if (ctx.alloc_seen > total) {
                struct km_ledger_stats ls;
                uint64_t diff = ctx.alloc_seen - total;

                /*
                 * 未入账的 alloc 有三条互斥路径，必须分开点名：
                 * 把大对象重投递去重（double_emit_dropped）说成“重复分配”
                 * 会误导读者去查地址复用，而这两者的处置方式完全不同。
                 */
                ledger_get_stats(ctx.ledger, &ls);
                printf("    → 差额 %llu 条为未入账的 alloc：重复地址 %llu / "
                       "容量拒绝 %llu / 大对象重投递去重 %llu，"
                       "不计入栈采集统计\n",
                       (unsigned long long)diff,
                       (unsigned long long)ls.duplicate_alloc,
                       (unsigned long long)ls.capacity_exceeded,
                       (unsigned long long)ls.double_emit_dropped);
            }
        }

        /*
         * 加载符号表以把栈地址翻译成函数名。
         *
         * 失败时明确说明原因，不能用"未解析"含糊过去——
         * kptr_restrict 导致的地址隐藏和"没有栈数据"是两回事。
         */
        kerr[0] = '\0';
        ksym_ok = (ksymtab_load(&ktab, "/proc/kallsyms", kerr,
                                sizeof(kerr)) == 0);

        if (!ksym_ok) {
            printf("  符号表              : 加载失败 —— %s\n", kerr);
            printf("    → 热点将只显示 stack_id，无法给出函数名\n");
        } else if (ktab.addresses_are_zeroed) {
            printf("  符号表              : 地址被隐藏 —— %s\n", kerr);
            printf("    → kptr_restrict 已启用，非 root 无法解析栈\n");
        } else {
            printf("  符号表              : 已加载 %zu 个代码符号%s\n",
                   ktab.count,
                   ktab.dropped > 0 ? "（容量不足，部分未加载）" : "");
        }

        n = fingerprint_top_by_bytes(ctx.fingerprints, top, 10);

        if (n == 0) {
            printf("  （无指纹数据：可能所有事件都未获取到栈）\n");
        } else {
            size_t shown = 0;
            size_t excluded_count = 0;
            uint64_t excluded_bytes = 0;

            /*
             * 过滤说明必须前置：否则使用者会误以为"系统只有这几个路径"，
             * 而实际是被过滤掉了——那与隐藏数据没有区别。
             */
            if (ctx.exclude_count > 0) {
                size_t k;

                printf("  过滤规则            : 排除 %zu 个模式（",
                       ctx.exclude_count);
                for (k = 0; k < ctx.exclude_count; k++)
                    printf("%s%s", k ? ", " : "",
                           ctx.exclude_patterns[k]);
                printf("）\n");
            }

            printf("\n  %-4s %-10s %-8s %-14s %s\n", "#", "stack_id",
                   "对象数", "活动字节", "分配路径");
            printf("  --------------------------------------------------"
                   "----------------------\n");

            for (i = 0; i < n; i++) {
                char stack_text[512] = "";
                uint64_t frames[32];
                int nframes;
                struct ksym_resolve_stat sym;
                int64_t growth = 0;
                int has_growth = 0;

                memset(&sym, 0, sizeof(sym));

                if (ksym_ok && !ktab.addresses_are_zeroed) {
                    nframes = km_collector_get_stack(
                        collector, top[i].stack_id, frames,
                        sizeof(frames) / sizeof(frames[0]));
                    if (nframes > 0) {
                        /*
                         * 用带统计的版本：symbolization_rate 只能在这里得到。
                         * 拿渲染后的文本去数字符串并不可靠——
                         * 函数名里也可能出现 "[未知]" 之类的片段。
                         */
                        ksymtab_render_stack_ex(&ktab, frames,
                                                (size_t)nframes, stack_text,
                                                sizeof(stack_text), &sym);
                    }
                }

                if (stack_text[0] == '\0') {
                    if (top[i].stack_id < 0)
                        snprintf(stack_text, sizeof(stack_text),
                                 "（未获取栈）");
                    else
                        snprintf(stack_text, sizeof(stack_text),
                                 "stack_id=%d（无法解析）", top[i].stack_id);
                }

                /*
                 * 过滤在渲染之后应用：需要看到完整栈文本才能判断是否命中。
                 * 被过滤的条目单独统计，不静默丢弃。
                 *
                 * JSON 里保留全部条目并打 excluded 标记，而不是直接移除：
                 * 消费者需要知道"有多少被过滤了"，否则会得出
                 * "系统只有这几条路径"的错误结论。
                 */
                {
                    int excluded = stack_excluded(
                        stack_text, ctx.exclude_patterns, ctx.exclude_count);

                    if (json_fp_count <
                        sizeof(json_fps) / sizeof(json_fps[0])) {
                        struct report_fingerprint_entry *e =
                            &json_fps[json_fp_count];

                        memset(e, 0, sizeof(*e));
                        e->stack_id = top[i].stack_id;
                        e->active_object_count = top[i].active_object_count;
                        e->active_bytes = top[i].active_bytes;
                        e->alloc_count = top[i].alloc_count;
                        e->free_count = top[i].free_count;
                        e->max_object_size = top[i].max_object_size;

                        /* §11.4 的其余统计字段：采集时已有，不能丢弃 */
                        e->total_allocated_bytes =
                            top[i].total_allocated_bytes;
                        e->total_freed_bytes = top[i].total_freed_bytes;
                        e->first_seen_ns = top[i].first_seen_ns;
                        e->last_seen_ns = top[i].last_seen_ns;

                        /* §11.4 window_growth：跨窗口时才有定义 */
                        if (ctx.fingerprints &&
                            fingerprint_window_growth(
                                ctx.fingerprints, top[i].stack_id, &growth,
                                &has_growth) == 0 &&
                            has_growth) {
                            e->has_window_growth = 1;
                            e->window_growth = growth;
                        }

                        /*
                         * §11.4 symbolization_rate。
                         * 分母为 0（没取到栈、或符号表不可用）时保持
                         * has=0，让 JSON 输出 null 而不是编一个 0%——
                         * "解析率 0%" 会被读成"全部解析失败"。
                         */
                        if (sym.total_frames > 0) {
                            e->has_symbolization_rate = 1;
                            e->symbolization_rate =
                                (double)sym.resolved_frames * 100.0 /
                                (double)sym.total_frames;
                        }

                        /*
                         * 汇总到全局：质量评估需要"整体符号解析率"，
                         * 而不是逐条指纹的百分比。只统计真正渲染过的
                         * 栈（total_frames > 0），未取到栈的条目不计入，
                         * 它们的缺失已由 stack_missing_count 单独反映。
                         */
                        if (sym.total_frames > 0) {
                            sym_attempted = 1;
                            sym_frames_total += sym.total_frames;
                            sym_frames_resolved += sym.resolved_frames;
                        }

                        e->excluded = excluded;
                        km_strlcpy(e->stack_text, stack_text,
                                   sizeof(e->stack_text));
                        json_fp_count++;
                    }

                    if (excluded) {
                        excluded_count++;
                        excluded_bytes += top[i].active_bytes;
                        continue;
                    }
                }

                shown++;
                printf("  %-4zu %-10d %-8llu %-14llu %s\n", shown,
                       top[i].stack_id,
                       (unsigned long long)top[i].active_object_count,
                       (unsigned long long)top[i].active_bytes, stack_text);
            }

            if (excluded_count > 0) {
                printf("\n  已过滤              : %zu 个指纹，涉及 %llu 字节\n",
                       excluded_count, (unsigned long long)excluded_bytes);
                printf("    → 过滤只影响本列表呈现，"
                       "采集指标（丢失、速率）仍是未过滤的全局值\n");
            }

            if (shown == 0)
                printf("  （全部条目均被过滤规则排除）\n");

            /*
             * 必须声明"还有多少没显示"。
             *
             * 这里有三层计数，混在一起就会说不清：
             *   total_fp   : 指纹集合里的全部指纹数
             *   listed     : 参与排序的前 N 条候选（本实现 N=10）
             *   shown      : 真正打印出来的条数（扣除被过滤的）
             * 实测一次 15 秒会话有 83 个指纹，其中前 10 条里 7 条被过滤，
             * 所以用户只看到 3 行——若不说清，会以为"系统只有 3 条路径"。
             */
            {
                size_t total_fp = ctx.fingerprints->used;
                uint64_t all_obj = 0;
                uint64_t all_bytes = 0;

                fingerprint_totals(ctx.fingerprints, &all_obj, &all_bytes);

                printf("\n  显示范围            : 实际显示 %zu 条"
                       "（候选前 %zu 条，其中 %zu 条被过滤规则排除）\n",
                       shown, n, excluded_count);
                printf("    指纹总数          : %zu 个"
                       "（活动对象合计 %llu，活动字节合计 %llu）\n",
                       total_fp, (unsigned long long)all_obj,
                       (unsigned long long)all_bytes);

                if (ctx.fingerprints->overflow > 0)
                    printf("    ⚠ 容量溢出        : 有 %llu 条分配未记入指纹统计"
                           "（不同路径数已达上限 %d）\n",
                           (unsigned long long)ctx.fingerprints->overflow,
                           KM_FP_MAX);

                if (total_fp > n)
                    printf("    → 另有 %zu 个指纹未进入候选列表"
                           "（活动字节小于前 %zu 条）\n",
                           total_fp - n, n);
                printf("    → 完整数据请用 --json 输出，"
                       "按 fingerprint_total 字段核对总数\n");
            }

            printf("\n  指纹内存占用        : %zu KB\n",
                   fingerprint_memory_bytes(ctx.fingerprints) / 1024);
        }

        /* 限制说明（§11.3）：栈哈希跨内核/跨构建不可直接比较 */
        printf("\n  限制说明\n");
        printf("    - 指纹 = 内核栈的 stack_id，跨内核或跨内核构建"
               "不可直接比较\n");
        printf("    - 无法解析的帧保留为地址，不与其他未知栈合并\n");
        if (ctx.stack_missing_count > 0)
            printf("    - 有 %llu 条 alloc 未获取到栈，"
                   "热点列表不覆盖这部分对象\n",
                   (unsigned long long)ctx.stack_missing_count);

        if (ksym_ok)
            ksymtab_free(&ktab);
    }

    /* ---- 诊断结论（阶段 4：质量系统 + 规则引擎） ---- */
    {
        struct quality_inputs qi;
        struct rule_inputs ri;
        struct rule_set rs;
        struct km_ledger_stats ls;
        size_t i;

        ledger_get_stats(ctx.ledger, &ls);
        memset(&qi, 0, sizeof(qi));

        /*
         * 把采集统计映射为质量维度（§16.2）。
         * 每个字段对应一个明确的原始事实，不做推断。
         */
        qi.kernel_submit_fail = stats.kernel_submit_fail;
        qi.queue_dropped = stats.userspace_queue_drop;
        qi.malformed_events = stats.malformed_event;
        qi.unknown_type_events = stats.unknown_type;
        qi.duplicate_alloc = ls.duplicate_alloc;
        qi.unmatched_free = ls.unmatched_free;
        /*
         * 归因前提：未启用补采时 duplicate 的主因是 kfree_rcu 漏采，
         * 启用后若仍有 duplicate，需区分"丢弃导致"与"真实复用"。
         */
        qi.bulk_free_enabled = cfg.enable_bulk_free;
        qi.capacity_exceeded = ls.capacity_exceeded;
        /*
         * 页面分配失败事件的提交失败（§4.3 P2）。
         * 未启用时恒为 0，不影响质量判定；启用且发生丢弃时必须降级，
         * 否则"失败次数"会被读成精确值。
         */
        qi.page_fail_submit_fail = stats.page_fail.submit_fail;
        qi.events_observed = stats.ringbuf_consumed;

        qi.heap_source_available = (stats.ringbuf_consumed > 0) ? 1 : 0;
        qi.buddy_source_available = (ctx.buddy.count > 0) ? 1 : 0;
        qi.buddy_samples = (int)ctx.buddy.count;
        qi.buddy_parse_failures = (int)ctx.buddy_parse_failures;

        /*
         * 时间对齐与采集连续性（§14.1 / §16.2）。
         *
         * 用 Buddy 快照时间戳作为证据：它与 Heap 事件时间戳同为
         * CLOCK_MONOTONIC 语义（ktime 与 clock_gettime 同源），
         * 因此"快照是否按标称间隔稳定推进"可直接复核。
         *
         * 少于两帧时无法计算间隔，两个维度都保持未评估状态，
         * 由 quality_evaluate() 跳过，而不是用 0 冒充"检查通过"。
         */
        if (ctx.buddy.count >= 2 && ctx.buddy_interval_ms > 0) {
            uint64_t nominal_ns =
                (uint64_t)ctx.buddy_interval_ms * 1000000ULL;
            uint64_t max_jitter = 0;
            uint64_t max_gap = 0;
            uint64_t missed = 0;
            size_t fi;

            for (fi = 1; fi < ctx.buddy.count; fi++) {
                const struct buddy_frame *prev =
                    buddy_series_at(&ctx.buddy, fi - 1);
                const struct buddy_frame *cur =
                    buddy_series_at(&ctx.buddy, fi);
                uint64_t gap;
                uint64_t delta;
                uint64_t ticks;

                if (!prev || !cur ||
                    cur->timestamp_ns < prev->timestamp_ns)
                    continue;

                gap = cur->timestamp_ns - prev->timestamp_ns;
                if (gap > max_gap)
                    max_gap = gap;

                delta = (gap > nominal_ns) ? (gap - nominal_ns)
                                           : (nominal_ns - gap);
                if (delta > max_jitter)
                    max_jitter = delta;

                /* 四舍五入到最近的标称周期，超过 1 个周期即为漏采 */
                ticks = (gap + nominal_ns / 2) / nominal_ns;
                if (ticks > 1)
                    missed += ticks - 1;
            }

            qi.alignment_measured = 1;
            qi.alignment_interval_ns = nominal_ns;
            qi.alignment_max_jitter_ns = max_jitter;
            qi.continuity_measured = 1;
            qi.continuity_interval_ns = nominal_ns;
            qi.continuity_max_gap_ns = max_gap;
            qi.continuity_missed_ticks = missed;
        }

        /*
         * 符号解析率（§16.2）。只有真的尝试过渲染调用栈时才评估，
         * 否则未启用 --stacks 的会话会被误判为"符号解析失败"。
         */
        if (sym_attempted) {
            qi.symbolization_attempted = 1;
            qi.stacks_total = sym_frames_total;
            qi.stacks_symbolized = sym_frames_resolved;
        }

        /*
         * 调用栈获取成功率（§16.2）：与符号解析率是两个阶段。
         * 前者是"alloc 事件是否拿到栈"，后者是"拿到的栈能否解析成符号"。
         * 只有真的采过栈（成功或失败都有计数）时才评估。
         */
        if (ctx.stack_alloc_count + ctx.stack_missing_count > 0) {
            qi.stack_acquisition_measured = 1;
            qi.allocs_total = ctx.stack_alloc_count + ctx.stack_missing_count;
            qi.allocs_with_stack = ctx.stack_alloc_count;
        }

        /*
         * Ring Buffer 消费侧的丢弃（截至当前版本尚未单独计数）。
         *
         * 这里刻意不写 0 冒充"已检查"：km_collector_stats 目前没有
         * 独立的消费侧丢弃字段，丢弃都体现在 kernel_submit_fail 与
         * userspace_queue_drop 上。留 NULL 语义（结构体清零）比
         * 编一个数字更诚实，质量模块只会把 0 当作"没有此类丢失"。
         */
        qi.ringbuf_dropped = 0;

        rule_inputs_init(&ri);

        /*
         * 应用配置文件里的阈值（§15.3）。
         * rule_inputs_init() 只负责给默认值；这里用配置覆盖，
         * 使"改配置真的改变判定门槛"可被验证，而不是只有结构体字段可改。
         */
        ri.heap_growth_min_windows = rule_growth_min_windows;
        ri.buddy_min_declines = rule_buddy_declines;
        ri.min_observation_seconds = rule_min_obs_seconds;

        /*
         * 质量门槛同样来自配置。
         * 用 0.05 之类的硬编码会让 --config 里的阈值形同虚设。
         */
        if (quality_evaluate(&qi, (double)rule_loss_pct / 100.0,
                             &ri.quality) != 0)
            memset(&ri.quality, 0, sizeof(ri.quality));

        ri.heap_available = qi.heap_source_available;
        ri.buddy_available = qi.buddy_source_available;
        ri.duplicate_alloc = ls.duplicate_alloc;
        ri.unmatched_free = ls.unmatched_free;
        /*
         * 页面分配失败证据（§4.3 P2）。
         * 只有 measured && attach_ok 才算"可用"：
         * 配置开了但符号缺失时，结论强度必须退回"无法确认"。
         */
        ri.page_fail_available = (stats.page_fail.measured &&
                                  stats.page_fail.attach_ok)
                                     ? 1
                                     : 0;
        ri.page_fail_total = stats.page_fail.total;
        ri.page_fail_covered_seconds =
            page_fail_covered_seconds(&stats.page_fail);
        /* 跨层共现规则是否参与（配置 analysis.enable_cross_layer_rules） */
        ri.enable_cross_layer = enable_cross_layer;

        /* 窗口聚合数据 */
        ri.window_count = ctx.windows.count;
        /*
         * 窗口长度现在可配置（sampling.analysis_window_ms）。
         * 向下取整会把 500 ms 的窗口算成 0 秒，使"观测时长是否足够"
         * 的判定永远不成立；这里向上取整，至少记 1 秒。
         */
        ri.window_seconds =
            (ctx.windows.duration_ns + 999999999ULL) / 1000000000ULL;
        if (ri.window_seconds == 0)
            ri.window_seconds = 1;
        for (i = 0; i < ctx.windows.count && i < 64; i++) {
            ri.window_active_objects[i] =
                ctx.windows.slots[i].active_objects;
            ri.window_active_bytes[i] = ctx.windows.slots[i].active_bytes;
            ri.window_alloc[i] = ctx.windows.slots[i].alloc_count;
            ri.window_free[i] = ctx.windows.slots[i].free_count;
        }

        /* Buddy 风险（复用前面算过的结果，门槛与上面的判定保持一致） */
        if (ctx.buddy.count >= 2) {
            if (buddy_analyze_high_order_risk(&ctx.buddy, 4, 3,
                                              rule_buddy_declines,
                                              &ri.buddy_risk) != 0)
                ri.buddy_risk.level = BUDDY_RISK_INSUFFICIENT;
        } else {
            ri.buddy_risk.level = BUDDY_RISK_INSUFFICIENT;
        }

        printf("\n诊断结论\n");
        printf("==================================================\n");

        if (rule_engine_run(&ri, &rs) != 0) {
            printf("  规则引擎执行失败（参数异常）\n");
        } else {
            printf("  数据质量            : %s\n",
                   quality_state_name(ri.quality.state));
            printf("  质量判定依据\n");
            if (ri.quality.reason_count == 0) {
                printf("    （未发现已知关键数据质量问题）\n");
            } else {
                for (i = 0; i < ri.quality.reason_count; i++)
                    printf("    - %s\n", ri.quality.reasons[i]);
            }
            if (ri.quality.has_loss_ratio)
                printf("  事件丢失率          : %.2f%%"
                       "（工程质量指标，非统计学置信度）\n",
                       ri.quality.loss_ratio * 100.0);

            /*
             * 时间对齐与采集连续性（§16.2）。
             * 只在真的评估过时打印数值：没采 Buddy 或快照不足 2 帧时
             * 不输出「0 次漏采」，避免把"没检查"读成"检查通过"。
             */
            if (ri.quality.alignment_measured)
                printf("  时间对齐            : 已评估"
                       "（最大抖动 %.2f ms / 标称 %.1f ms）\n",
                       (double)ri.quality.alignment_max_jitter_ns / 1000000.0,
                       (double)ri.quality.alignment_interval_ns / 1000000.0);
            if (ri.quality.continuity_measured)
                printf("  采集连续性          : 已评估"
                       "（漏采 %llu 次 / 最大间隔 %.2f ms）\n",
                       (unsigned long long)ri.quality.continuity_missed_ticks,
                       (double)ri.quality.continuity_max_gap_ns / 1000000.0);
            if (ri.quality.stack_acquisition_measured)
                printf("  调用栈获取成功率    : %.2f%%\n",
                       ri.quality.stack_acquisition_rate * 100.0);

            /*
             * 覆盖时长与末窗口完整性由 window_tracker 提供。
             *
             * 这两项曾在 cli_collect.c 与 report_json.c 各手算一份，
             * 第二次改动只改了一处，导致同一份报告输出 9 秒与 39 秒。
             * 现在只有一份实现，且有 test_phase15 覆盖。
             *
             * 路线 B 没有窗口，打印“0 个窗口，覆盖 0 秒”会被误读成
             * 一次空观测，因此整行跳过。
             */
            if (heap_enabled) {
                uint64_t covered =
                    window_tracker_covered_seconds(&ctx.windows);

                printf("  窗口聚合            : %zu 个窗口，覆盖 %llu 秒",
                       ctx.windows.count, (unsigned long long)covered);
                if (window_tracker_tail_partial(&ctx.windows))
                    printf("（末窗口不完整，按实际事件时间计）");
                if (ctx.windows.skipped > 0)
                    printf("（已丢弃最早 %llu 个窗口，仅保留最近 %d 个）",
                           (unsigned long long)ctx.windows.skipped,
                           KM_WINDOW_CAPACITY);
                if (ctx.windows.gaps > 0)
                    printf("（另有 %llu 个窗口未被观测）",
                           (unsigned long long)ctx.windows.gaps);
                printf("\n");
            }

            printf("\n  规则结果 %zu 条", rs.count);
            if (rs.suppressed > 0)
                printf("，被质量门槛抑制 %zu 条", rs.suppressed);
            printf("\n");

            if (rs.count == 0) {
                printf("    （未触发任何诊断规则）\n");
            }

            for (i = 0; i < rs.count; i++) {
                const struct rule_finding *f = &rs.findings[i];
                size_t j;

                printf("\n  [%s] %s\n", f->rule_id, f->rule_name);
                printf("    严重度: %s\n", rule_severity_name(f->severity));
                printf("    质量  : %s\n", quality_state_name(f->quality));
                printf("    摘要  : %s\n", f->summary);

                if (f->evidence_count > 0) {
                    printf("    证据:\n");
                    for (j = 0; j < f->evidence_count; j++)
                        printf("      - %s\n", f->evidence[j]);
                }
                if (f->limit_count > 0) {
                    printf("    限制:\n");
                    for (j = 0; j < f->limit_count; j++)
                        printf("      - %s\n", f->limitations[j]);
                }
                if (f->suggest_count > 0) {
                    printf("    建议检查方向:\n");
                    for (j = 0; j < f->suggest_count; j++)
                        printf("      - %s\n", f->suggested_checks[j]);
                }
            }

            printf("\n  注意：以上结论基于单次会话的观测。\n");
            printf("        本次阈值: Heap 连续增长 >= %u 窗口 / "
                   "Buddy 连续下降 >= %u 次 / 最短观测 %u 秒 / "
                   "丢失率门槛 %u%% / 大对象事件去重窗口 %u us\n",
                   rule_growth_min_windows, rule_buddy_declines,
                   rule_min_obs_seconds, rule_loss_pct,
                   rule_double_emit_gap_us);
            printf("        §15.3 要求阈值按目标设备实测校准；"
                   "可在配置 analysis.thresholds.* 中调整。\n");

            /* 供 JSON 报告复用 */
            json_quality = ri.quality;
            json_rules = rs;
            json_diag_ok = 1;
        }
    }

    /* ---- 工具自身开销（§19.2） ---- */
    {
        struct perf_cpu cpu;
        struct perf_mem mem;
        double wall_sec = 0.0;
        double cpu_ratio = 0.0;
        int have_cpu = (perf_read_cpu(&cpu) == 0);
        int have_mem = (perf_read_mem(&mem) == 0);

        /*
         * 观测跨度：Heap 会话用账本记录的首末事件时间差，
         * 它比 time() 更精确，且与事件时间基准一致（§14.1）。
         * 注意它不是进程墙钟：探测/加载/收尾不在其中。
         *
         * 路线 B 没有 Heap 事件，若仍取账本跨度会得到 0 秒，
         * 把一次正常会话误报成"未观测"。此时改用 Buddy 帧跨度
         * （同为 CLOCK_MONOTONIC）；不足两帧时退化为采集窗口计时。
         */
        if (heap_enabled) {
            struct km_ledger_stats ls2;

            ledger_get_stats(ctx.ledger, &ls2);
            if (ls2.last_event_ns > ls2.first_event_ns)
                wall_sec = (double)(ls2.last_event_ns - ls2.first_event_ns) /
                           1e9;
        } else if (ctx.buddy.count >= 2 &&
                   ctx.buddy.frames[ctx.buddy.count - 1].timestamp_ns >
                       ctx.buddy.frames[0].timestamp_ns) {
            wall_sec = (double)(ctx.buddy.frames[ctx.buddy.count - 1]
                                    .timestamp_ns -
                                ctx.buddy.frames[0].timestamp_ns) /
                       1e9;
        } else if (collect_end_ns > collect_start_ns) {
            wall_sec = (double)(collect_end_ns - collect_start_ns) / 1e9;
        }

        /*
         * CPU 占用的分母必须是进程墙钟（启动→现在），
         * 不能用上面的观测跨度：后者不含能力探测/加载/收尾，
         * 会把 32.3 秒的进程开销算成 30.0 秒的分母，虚高比例。
         */
        {
            double proc_wall_sec =
                (double)(km_monotonic_ns() - proc_start_ns) / 1e9;

            if (have_cpu && proc_wall_sec > 0.0)
                cpu_ratio = cpu.total_sec / proc_wall_sec;

            printf("\n工具自身开销\n");
            printf("==================================================\n");

            if (have_cpu) {
                printf("  CPU 时间            : user=%.3fs sys=%.3fs 合计=%.3fs\n",
                       cpu.user_sec, cpu.sys_sec, cpu.total_sec);
                if (proc_wall_sec > 0.0)
                    printf("  占墙钟比例          : %.2f%%（进程墙钟 %.3f 秒）\n",
                           cpu_ratio * 100.0, proc_wall_sec);
                printf("    说明：user 高指向账本/规则算法成本，"
                       "sys 高指向系统调用与文件解析成本\n");
            } else {
                printf("  CPU 时间            : 读取失败\n");
            }
        }

        if (have_mem) {
            if (mem.rss_valid)
                printf("  当前 RSS            : %.2f MiB\n",
                       (double)mem.rss_bytes / (1024.0 * 1024.0));
            if (mem.peak_valid)
                printf("  峰值 RSS (VmHWM)    : %.2f MiB\n",
                       (double)mem.peak_bytes / (1024.0 * 1024.0));
        } else {
            printf("  RSS                 : 读取失败\n");
        }

        /* 事件处理速率（仅 Heap 会话有意义；路线 B 无事件链路） */
        if (heap_enabled && wall_sec > 0.0) {
            unsigned long long filtered =
                stats.ringbuf_consumed > ctx.consumed
                    ? stats.ringbuf_consumed - ctx.consumed
                    : 0;

            printf("  事件处理速率        : %.0f 条/秒（共 %llu 条）\n",
                   (double)stats.ringbuf_consumed / wall_sec,
                   (unsigned long long)stats.ringbuf_consumed);
            /*
             * 传输取出量与账本入账量必须分开显示：
             * cache_free / bulk_free 补采中未命中账本的记录在进账本前被过滤，
             * 只报一个总数会让读者误以为账本处理了全部记录。
             */
            printf("  账本入账            : %.0f 条/秒（共 %llu 条，过滤/丢弃 %llu 条）\n",
                   (double)ctx.consumed / wall_sec,
                   (unsigned long long)ctx.consumed, filtered);
        }

        /*
         * 账本处理延迟分布（仅 Heap 会话有意义）。
         *
         * 路线 B 没有账本，打印"无样本"会被读成"账本已启用但没采到事件"，
         * 与上文"Heap 采集未启用"矛盾，因此整段跳过。
         */
        if (heap_enabled) {
            const struct perf_latency *l = &ctx.ledger_latency;

            if (l->samples > 0) {
                int b;

                printf("  账本处理延迟        : 平均 %.2f us，最小 %.2f us，"
                       "最大 %.2f us（样本 %llu）\n",
                       (double)perf_latency_avg_ns(l) / 1000.0,
                       (double)l->min_ns / 1000.0,
                       (double)l->max_ns / 1000.0,
                       (unsigned long long)l->samples);

                printf("    分布:");
                for (b = 0; b < 6; b++) {
                    if (l->buckets[b] == 0)
                        continue;
                    printf(" %s=%.1f%%", perf_latency_bucket_name(b),
                           (double)l->buckets[b] * 100.0 /
                               (double)l->samples);
                }
                printf("\n");
            } else {
                printf("  账本处理延迟        : 无样本\n");
            }
        }

        printf("\n  注意：§19.2 要求不预设固定开销阈值，"
               "应结合目标设备与工作负载实测校准。\n");

        /* 供 JSON 报告复用（避免二次读取产生不一致的数字） */
        json_cpu = cpu;
        json_mem = mem;
        json_wall_sec = wall_sec;
        json_cpu_ok = have_cpu;
        json_mem_ok = have_mem;
    }

    /* ---- JSON 报告与会话文件（§17.1 数据模型 / §18.3 会话内容） ---- */
    if (json_path || session) {
        struct report_context rpt;
        struct km_ledger_stats js;
        struct utsname un;
        int write_rc;
        /*
         * 逐窗口序列的存储（§14.3）。
         *
         * 放栈上：64 个窗口 × 约 64 字节 ≈ 4 KB，可忽略。
         * rpt.windows 指向它，因此必须在 rpt 被使用（写会话/写 --json）
         * 的整个作用域内保持有效——不要挪进更内层的块。
         */
        struct window_series win_series[KM_RULE_WINDOWS];

        memset(&rpt, 0, sizeof(rpt));
        ledger_get_stats(ctx.ledger, &js);

        /*
         * 目标系统信息。
         * uname 可能失败（极少见），此时保留空串而非编造。
         */
        if (uname(&un) == 0) {
            km_strlcpy(rpt.kernel_release, un.release,
                       sizeof(rpt.kernel_release));
            km_strlcpy(rpt.arch, un.machine, sizeof(rpt.arch));
            km_strlcpy(rpt.hostname, un.nodename, sizeof(rpt.hostname));
        }
        {
            /*
             * sysconf 失败返回 -1。必须先收进有符号变量再判断，
             * 直接转 uint64_t 会把 -1 变成极大值，导致
             * "cpu_count = 18446744073709551615" 这种荒谬输出。
             */
            long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
            long pgsz = sysconf(_SC_PAGESIZE);

            rpt.cpu_count = (ncpu > 0) ? (uint64_t)ncpu : 1;
            rpt.page_size = (pgsz > 0) ? (uint64_t)pgsz : 4096;
        }

        /*
         * 记录【实际生效】的配置：cfg 在采集过程中可能被降级
         * （如指纹初始化失败会把 enable_stacks 置 0），
         * 报告必须反映真实状态否则误导。
         */
        rpt.heap_enabled = heap_enabled;
        /*
         * 如实反映 Buddy 是否真的在采集：
         *   配置关闭      -> 0（本次没有页面数据）
         *   线程创建失败  -> 0（没有帧产生，说"已启用"是误导）
         * 用 have_buddy_thread 而不是仅看配置，是因为"配了但没跑起来"
         * 在报告里必须表现为未启用，否则读者会以为有趋势数据可看。
         */
        rpt.buddy_enabled = (enable_buddy && have_buddy_thread) ? 1 : 0;
        rpt.stacks_enabled = cfg.enable_stacks;
        rpt.cache_free_enabled = cfg.enable_cache_free;
        rpt.bulk_free_enabled = cfg.enable_bulk_free;
        rpt.page_fail_enabled = cfg.enable_page_fail;
        rpt.cross_layer_enabled = enable_cross_layer;
        rpt.fingerprint_enabled = ctx.fingerprints ? 1 : 0;
        /* CMA 专项分析属 P2：本版本只探测，不产生任何分析结论 */
        rpt.cma_enabled = 0;
        rpt.loaded_from_file = have_file_cfg;
        km_strlcpy(rpt.output_format,
                   have_file_cfg ? file_cfg.format : "json",
                   sizeof(rpt.output_format));
#if defined(KM_HAVE_RINGBUF) && (KM_HAVE_RINGBUF == 0)
        rpt.transport = "perf";
#else
        rpt.transport = "ringbuf";
#endif
        rpt.ring_buffer_bytes = cfg.ring_buffer_bytes;
        rpt.queue_capacity = cfg.queue_capacity;
        rpt.buddy_interval_ms = ctx.buddy_interval_ms;
        rpt.analysis_window_ms = window_ms;
        rpt.rule_heap_growth_min_windows = rule_growth_min_windows;
        rpt.rule_buddy_min_declines = rule_buddy_declines;
        rpt.rule_min_observation_seconds = rule_min_obs_seconds;
        rpt.rule_incomplete_loss_pct = rule_loss_pct;
        rpt.rule_double_emit_gap_us = rule_double_emit_gap_us;

        {
            size_t k;
            size_t cap = sizeof(rpt.exclude_patterns) /
                         sizeof(rpt.exclude_patterns[0]);
            size_t n = ctx.exclude_count;

            if (n > cap)
                n = cap;

            for (k = 0; k < n; k++)
                km_strlcpy(rpt.exclude_patterns[k], ctx.exclude_patterns[k],
                           sizeof(rpt.exclude_patterns[k]));
            rpt.exclude_count = n;
        }

        rpt.stats = stats;
        if (stats.page_fail.measured && stats.page_fail.attach_ok)
            page_fail_symbolize_samples(&stats.page_fail, collector);
        rpt.page_fail = stats.page_fail;
        rpt.ledger = js;
        rpt.ledger_memory_bytes = ledger_memory_bytes(ctx.ledger);

        rpt.window_count = ctx.windows.count;
        rpt.window_seconds =
            (ctx.windows.duration_ns + 999999999ULL) / 1000000000ULL;
        if (rpt.window_seconds == 0)
            rpt.window_seconds = 1;
        rpt.windows_skipped = ctx.windows.skipped;
        rpt.window_gaps = ctx.windows.gaps;

        /*
         * 逐窗口序列（§14.3）：把采集侧的窗口槽位整理成报告用的结构。
         *
         * 质量状态统一使用会话级质量（json_quality.state）：
         * 逐窗口分别评估质量需要每个窗口都做一次完整评估，
         * 而丢失/异常计数没有逐窗口历史（见收尾阶段的说明）。
         * 用一个统一值并在报告里说明，比给一个看似细粒度
         * 实则不可信的逐窗口状态更诚实。
         */
        {
            size_t wi;
            size_t wn = ctx.windows.count;
            int qstate = json_diag_ok ? (int)json_quality.state
                                      : (int)QUALITY_UNAVAILABLE;

            if (wn > KM_WINDOW_CAPACITY)
                wn = KM_WINDOW_CAPACITY;

            for (wi = 0; wi < wn; wi++) {
                const struct window_slot *s = &ctx.windows.slots[wi];

                win_series[wi].end_ns = s->end_ns;
                win_series[wi].alloc_count = s->alloc_count;
                win_series[wi].free_count = s->free_count;
                win_series[wi].active_objects = s->active_objects;
                win_series[wi].active_bytes = s->active_bytes;
                win_series[wi].lost_cumulative = s->lost_cumulative;
                win_series[wi].fp_active_bytes_total =
                    s->fp_active_bytes_total;
                win_series[wi].quality_state = qstate;
                /*
                 * Buddy 可用性：与报告里的 buddy.enabled 保持一致。
                 *
                 * 逐窗口精确对齐（按 end_ns 在 frames 里找最近的帧）
                 * 属于报告阶段的职责——那里持有原始时间戳。
                 * 这里只标"本会话 Buddy 是否可用"，不假装精确到窗口，
                 * 并在 windows.json 的字段说明里写清这一点。
                 */
                win_series[wi].buddy_available = rpt.buddy_enabled;
            }

            rpt.windows = win_series;
            rpt.window_series_count = wn;
        }

        rpt.invariant_ok =
            (js.active_bytes ==
             js.total_allocated_bytes -
                 (js.total_freed_bytes <= js.total_allocated_bytes
                      ? js.total_freed_bytes
                      : js.total_allocated_bytes))
                ? 1
                : 0;
        rpt.invariant_actual_bytes = js.active_bytes;
        rpt.invariant_expected_bytes =
            js.total_allocated_bytes -
            (js.total_freed_bytes <= js.total_allocated_bytes
                 ? js.total_freed_bytes
                 : js.total_allocated_bytes);

        if (json_risk_ok) {
            rpt.buddy_risk = json_risk;
        } else {
            /*
             * 未做风险分析（帧数不足或分析失败）时，
             * 必须让 rationale/limitation 说明"为什么没有结论"，
             * 否则消费者看到 level=insufficient 却不知原因。
             */
            rpt.buddy_risk.level = BUDDY_RISK_INSUFFICIENT;
            km_strlcpy(rpt.buddy_risk.rationale,
                       "未执行高阶页风险分析（Buddy 帧数不足 2 帧或分析失败）",
                       sizeof(rpt.buddy_risk.rationale));
            km_strlcpy(rpt.buddy_risk.limitation,
                       "无趋势结论：本会话的 Buddy 数据不足以判断碎片化",
                       sizeof(rpt.buddy_risk.limitation));
        }
        rpt.buddy_sample_count = ctx.buddy.count;
        rpt.buddy_parse_failures = (int)ctx.buddy_parse_failures;
        /*
         * 原始快照序列一并交给渲染层（§18.3）。
         * 只给聚合结论时，趋势算法一改旧会话就无法复核。
         */
        rpt.buddy_series = &ctx.buddy;

        /*
         * 迁移类型汇总（§12.1 可选数据源）。
         * valid 为 0 时传 NULL，让渲染层输出 available=false 与原因，
         * 而不是输出一份空表冒充"全是 0"。
         */
        rpt.migrate_first =
            ctx.migrate_first.valid ? &ctx.migrate_first : NULL;
        rpt.migrate_last = ctx.migrate_last.valid ? &ctx.migrate_last : NULL;
        rpt.migrate_sample_count = ctx.migrate_sample_count;
        rpt.migrate_parse_failures = ctx.migrate_parse_failures;
        if (ctx.migrate_error[0])
            rpt.migrate_error = ctx.migrate_error;
        else
            rpt.migrate_error =
                enable_buddy
                    ? "未采集到迁移类型（/proc/pagetypeinfo 不可读或解析失败）"
                    : "Buddy 采集未启用，未采集迁移类型";

        rpt.stack_alloc_count = ctx.stack_alloc_count;
        rpt.stack_missing_count = ctx.stack_missing_count;
        rpt.fingerprints = json_fps;
        rpt.fingerprint_count = json_fp_count;
        /* 指纹总数来自集合本身，不是输出条数 */
        rpt.fingerprint_total =
            ctx.fingerprints ? ctx.fingerprints->used : 0;
        rpt.fingerprint_memory_bytes = ctx.fingerprints
                                          ? fingerprint_memory_bytes(
                                                ctx.fingerprints)
                                          : 0;
        /* 因路径数达到上限而未记入统计的分配事件数（0 = 无丢失） */
        rpt.fingerprint_overflow =
            ctx.fingerprints ? ctx.fingerprints->overflow : 0;
        if (ctx.fingerprints) {
            uint64_t all_obj = 0;
            uint64_t all_bytes = 0;

            fingerprint_totals(ctx.fingerprints, &all_obj, &all_bytes);
            rpt.fingerprint_active_objects_total = all_obj;
            rpt.fingerprint_active_bytes_total = all_bytes;
        }

        if (json_diag_ok) {
            rpt.quality = json_quality;
            rpt.rules = json_rules;
        } else {
            /*
             * 规则引擎未成功执行时绝不能留空。
             *
             * 清零的 quality_report 其 state 恰好是 QUALITY_COMPLETE（枚举 0），
             * 直接输出就会把"根本没做质量评估"谎报成"数据完全可靠"——
             * 这是最危险的一类错误：消费者会把不可信的会话当成可信。
             */
            rpt.quality.state = QUALITY_UNAVAILABLE;
            rpt.quality.has_loss_ratio = 0;
            rpt.quality.reason_count = 1;
            km_strlcpy(rpt.quality.reasons[0],
                       "规则引擎未成功执行，本次会话未做质量评估",
                       sizeof(rpt.quality.reasons[0]));
        }

        rpt.cpu = json_cpu;
        rpt.mem = json_mem;
        rpt.wall_seconds = json_wall_sec;
        rpt.cpu_valid = json_cpu_ok;
        rpt.mem_valid = json_mem_ok;
        rpt.latency = ctx.ledger_latency;

        /*
         * 写会话文件（§18.3）。
         *
         * 必须在写 --json 之前：会话是长期存档，--json 是一次性副本。
         * 若会话写失败，--json 仍应尽量成功（它更小、路径由用户指定）。
         */
        if (session) {
            struct session_meta *sm = session_meta_mutable(session);

            if (sm) {
                km_strlcpy(sm->kernel_release, rpt.kernel_release,
                           sizeof(sm->kernel_release));
                km_strlcpy(sm->arch, rpt.arch, sizeof(sm->arch));
                km_strlcpy(sm->hostname, rpt.hostname,
                           sizeof(sm->hostname));
                sm->cpu_count = rpt.cpu_count;
                sm->page_size = rpt.page_size;
                /*
                 * 三个时长分开记录：
                 *   collect : attach 前 → 停止完成（含 detach/join，单调时钟）
                 *   wall    : 进程从启动到写会话（含探测/加载/收尾）
                 *   span    : 第一条事件到最后一条事件（必然 ≤ collect）
                 */
                sm->collect_seconds =
                    (collect_end_ns > collect_start_ns)
                        ? (double)(collect_end_ns - collect_start_ns) / 1e9
                        : 0.0;
                sm->wall_seconds =
                    (double)(km_monotonic_ns() - proc_start_ns) / 1e9;
                sm->event_span_seconds = json_wall_sec;
                /* 兼容字段：旧版本消费者仍读 duration_seconds */
                sm->duration_seconds = sm->collect_seconds;

                /* 实际启用的数据源（§27 要求明确说明） */
                sm->data_sources = 0;
                if (rpt.heap_enabled)
                    sm->data_sources |= KM_SESSION_SRC_HEAP;
                if (rpt.buddy_enabled)
                    sm->data_sources |= KM_SESSION_SRC_BUDDY;
                if (rpt.stacks_enabled)
                    sm->data_sources |= KM_SESSION_SRC_STACKS;
                if (rpt.cache_free_enabled)
                    sm->data_sources |= KM_SESSION_SRC_CACHE_FREE;
                if (rpt.bulk_free_enabled)
                    sm->data_sources |= KM_SESSION_SRC_BULK_FREE;
                /*
                 * 只有真的建立并附加了失败探针才标记该数据源。
                 * 配置开了但符号缺失时不得标记——否则 meta.json
                 * 会声称"采集了失败事件"，而 page_fail.measured=0。
                 */
                if (rpt.stats.page_fail.measured &&
                    rpt.stats.page_fail.attach_ok)
                    sm->data_sources |= KM_SESSION_SRC_PAGE_FAIL;

                /*
                 * 指纹算法与版本（§11.3）。
                 *
                 * 这三个值与 bpf/mem_events.bpf.c 里的实现一一对应：
                 *   algorithm : bpf_get_stackid + BPF_F_FAST_STACK_CMP
                 *   version   : 1（算法本身变化时递增）
                 *   depth     : STACK_TRACE map 的 value_size / 8 = 32
                 * 改 BPF 侧时这三处必须同步，否则跨会话对比会失真。
                 */
                km_strlcpy(sm->fingerprint_algorithm,
                           "bpf_get_stackid+BPF_F_FAST_STACK_CMP",
                           sizeof(sm->fingerprint_algorithm));
                sm->fingerprint_algorithm_version = 1;
                sm->stack_max_depth = 32;
                km_strlcpy(sm->symbol_source, "kallsyms",
                           sizeof(sm->symbol_source));
            }

            {
                static const enum report_section secs[] = {
                    REPORT_SECTION_CONFIG, REPORT_SECTION_STATS,
                    REPORT_SECTION_LEDGER, REPORT_SECTION_WINDOWS,
                    REPORT_SECTION_BUDDY, REPORT_SECTION_STACKS,
                    REPORT_SECTION_QUALITY, REPORT_SECTION_RULES,
                    REPORT_SECTION_PERF, REPORT_SECTION_PAGE_FAIL,
                };
                struct strbuf sb;
                size_t si;
                /*
                 * 计数必须与磁盘上的文件数一致。
                 * meta.json 由 session_create/finish 单独写入，
                 * capability.json 在创建目录时写入，两者都不在下面的
                 * 按节渲染循环里；漏掉任一个都会让提示语少报文件数。
                 */
                int written = 1 /* meta.json */ + (cap_session_ok ? 1 : 0);
                int failed = 0;

                strbuf_init(&sb);

                for (si = 0; si < sizeof(secs) / sizeof(secs[0]); si++) {
                    /*
                     * config.json 与报告的 config 段使用同一个平坦结构。
                     *
                     * 早期实现按"是否用了 --config"分成两种形状（嵌套 /
                     * 平坦），导致同一工具产出的会话文件结构不一致，
                     * 脚本消费时必须同时兼容两套键名。现在统一为平坦结构，
                     * 字段全部来自 rpt 的【实际生效值】（默认值 + 文件 + 命令行）。
                     */
                    if (report_render_section(&rpt, secs[si], &sb) != 0) {
                        failed++;
                        continue;
                    }
                    if (session_write_json(
                            session, report_section_filename(secs[si]),
                            strbuf_cstr(&sb)) != 0) {
                        failed++;
                        continue;
                    }
                    written++;
                }

                strbuf_free(&sb);

                if (failed == 0) {
                    printf("\n会话已保存: %s（%d 个文件）\n",
                           session_path(session), written);
                    printf("  查看报告: kmscope report --session %s\n",
                           session_path(session));
                    /*
                     * 以 root 采集时，会话目录属主是 root 且权限 0700
                     * （§19.3 要求），普通用户读不了。
                     * 必须给出可执行的移交命令，否则使用者会遇到
                     * "报告说保存了，但 ls 却说权限不够"的困惑。
                     */
                    if (geteuid() == 0) {
                        const char *sudo_user = getenv("SUDO_USER");

                        if (sudo_user && sudo_user[0] != '\0')
                            printf("  注意: 会话属主为 root 且权限 0700"
                                   "（§19.3），普通用户无法直接读取。\n"
                                   "        移交给自己: sudo chown -R %s:%s %s\n",
                                   sudo_user, sudo_user,
                                   session_path(session));
                        else
                            printf("  注意: 会话属主为 root 且权限 0700"
                                   "（§19.3），普通用户无法直接读取。\n"
                                   "        移交命令: sudo chown -R <用户名>:"
                                   "<用户名> %s\n",
                                   session_path(session));
                    }
                } else {
                    fprintf(stderr,
                            "警告: 会话文件有 %d 个写入失败（成功 %d 个）\n",
                            failed, written);
                }
            }

            /*
             * finish 必须检查返回值：它会把 write_failures 折算成结果。
             * 有失败时退出码要非 0，否则脚本会误以为数据已完整保存。
             */
            if (session_finish(session) != 0) {
                fprintf(stderr,
                        "警告: 会话未完整保存（累计 %llu 次写入失败）\n",
                        (unsigned long long)session_write_failures(session));
                exit_code = 1;
            }
        }

        if (json_path) {
            write_rc = report_write_json_file(&rpt, json_path);
            if (write_rc == 0) {
                printf("\nJSON 报告已写出: %s\n", json_path);
                printf("  校验方式: python3 -m json.tool %s > /dev/null\n",
                       json_path);
            } else {
                /*
                 * 写文件失败必须显式报告并返回非 0：
                 * 用户明确要求了 JSON 输出，静默丢失属于违约（§17.3）。
                 * 同时把失败码翻译成可操作的原因——只说"写失败"帮不上忙。
                 */
                const char *why;

                switch (write_rc) {
                case -2:
                    why = "渲染失败（内存不足）";
                    break;
                case -3:
                    why = "无法打开文件（权限不足或父目录不存在）";
                    break;
                case -4:
                    why = "写入失败";
                    break;
                case -5:
                    why = "刷新/关闭失败（磁盘可能已满）";
                    break;
                default:
                    why = "参数无效";
                    break;
                }

                fprintf(stderr, "错误: 无法写出 JSON 报告到 %s —— %s\n",
                        json_path, why);
                exit_code = 1;
            }
        }
    }

    page_fail_stats_free_stacks(&stats.page_fail);
    km_collector_destroy(collector);
    ledger_destroy(ctx.ledger);
    km_event_queue_destroy(&ctx.queue);
    pthread_cond_destroy(&ctx.stop_cv);
    pthread_mutex_destroy(&ctx.stop_mu);
    fingerprint_destroy(ctx.fingerprints);
    session_close(session);
    if (pidfile_owned)
        km_pidfile_release(pid_path);
    if (cap_ok)
        capability_report_free(&cap);
    free(cap_json);
    g_ctx = NULL;

    return exit_code;
}

#else /* !KMSCOPE_HAVE_COLLECTOR */

static int cmd_start(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    fprintf(stderr,
            "错误: 本二进制未编译采集器。\n"
            "原因：构建时缺少 libbpf 或无法编译 eBPF 程序。\n"
            "构建阶段 0 能力探测功能不受影响（kmscope caps 可用）。\n");
    return 3;
}

#endif /* KMSCOPE_HAVE_COLLECTOR */

/*
 * status / stop 的共用参数解析。
 *
 * timeout 传 NULL 表示该子命令不接受 --timeout。
 * 返回 0 成功，2 参数错误。
 */
static int parse_control_args(int argc, char **argv, const char **pid_path,
                              int *timeout)
{
    int i;

    *pid_path = default_pid_path();
    if (timeout)
        *timeout = 10;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --pid-file 缺少参数\n");
                return 2;
            }
            *pid_path = argv[++i];
        } else if (timeout && strcmp(argv[i], "--timeout") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --timeout 缺少参数\n");
                return 2;
            }
            *timeout = atoi(argv[++i]);
            if (*timeout <= 0 || *timeout > 600) {
                fprintf(stderr, "错误: --timeout 必须在 1..600 秒之间\n");
                return 2;
            }
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }
    return 0;
}

/*
 * status：查询采集进程。
 *
 * 返回码约定（与 LSB 的 status 语义一致，便于脚本判断）：
 *   0 运行中
 *   3 未运行（文件不存在，或记录的进程已消失）
 *   4 登记文件损坏 / 无法解析
 *   1 其他错误
 */
static int cmd_status(int argc, char **argv)
{
    const char *pid_path;
    struct km_pidfile_info info;
    char err[256];
    char comm[64];
    long long uptime;
    int rc;
    int alive;

    rc = parse_control_args(argc, argv, &pid_path, NULL);
    if (rc != 0)
        return rc;

    err[0] = '\0';
    rc = km_pidfile_read(pid_path, &info, err, sizeof(err));

    if (rc == KM_PIDFILE_MISSING) {
        printf("状态: 未运行\n");
        printf("  pid 文件不存在: %s\n", pid_path);
        printf("  启动采集: kmscope start\n");
        return 3;
    }
    if (rc != KM_PIDFILE_OK) {
        fprintf(stderr, "错误: 无法读取 pid 文件 %s —— %s\n", pid_path,
                err[0] ? err : "未知原因");
        fprintf(stderr,
                "  若确认没有采集在运行，可删除该文件后重试\n");
        return 4;
    }

    alive = km_pid_alive(info.pid);
    if (alive == 0) {
        printf("状态: 未运行（pid 文件残留）\n");
        printf("  pid 文件 : %s\n", pid_path);
        printf("  记录 pid : %d（进程已不存在）\n", (int)info.pid);
        if (info.session_dir[0] != '\0')
            printf("  会话目录 : %s\n", info.session_dir);
        printf("  清理残留 : kmscope stop\n");
        return 3;
    }
    if (alive < 0) {
        fprintf(stderr, "错误: 无法判断 pid %d 是否存活\n", (int)info.pid);
        return 1;
    }

    comm[0] = '\0';
    if (km_pid_comm(info.pid, comm, sizeof(comm)) != 0)
        km_strlcpy(comm, "（无法读取）", sizeof(comm));

    printf("状态: 运行中\n");
    printf("  pid      : %d\n", (int)info.pid);
    printf("  进程名   : %s\n", comm);

    /*
     * pid 复用警告：pid 文件可能是上次异常退出留下的，
     * 而该 pid 恰好被别的进程复用。这里只警告，不替使用者下结论。
     */
    if (strcmp(comm, "kmscope") != 0)
        printf("  警告     : 进程名不是 kmscope，pid 可能已被系统复用；"
               "stop 会拒绝向它发信号\n");

    printf("  启动时间 : %s\n", info.started_at);
    if (info.started_epoch > 0) {
        uptime = (long long)time(NULL) - info.started_epoch;
        if (uptime >= 0)
            printf("  已运行   : %lld 秒\n", uptime);
    }
    printf("  会话目录 : %s\n",
           info.session_dir[0] ? info.session_dir : "（未启用会话保存）");
    printf("  停止命令 : kmscope stop\n");
    return 0;
}

/*
 * stop：向采集进程发送 SIGTERM 并等待退出。
 *
 * 安全约束：发信号前必须核对 /proc/<pid>/comm。
 * 只凭 pid 文件里的数字就 kill，在 pid 被复用时会杀掉无关进程——
 * 这是不可接受的副作用，宁可拒绝停止。
 *
 * 返回码：
 *   0 已停止
 *   3 未运行（残留文件会被清理）
 *   4 进程名不符，拒绝发送信号
 *   1 发送失败或等待超时
 */
static int cmd_stop(int argc, char **argv)
{
    const char *pid_path;
    struct km_pidfile_info info;
    struct timespec t0;
    struct timespec t1;
    char err[256];
    char comm[64];
    pid_t target;
    int timeout;
    int rc;
    int alive;
    int i;
    double waited;

    rc = parse_control_args(argc, argv, &pid_path, &timeout);
    if (rc != 0)
        return rc;

    err[0] = '\0';
    rc = km_pidfile_read(pid_path, &info, err, sizeof(err));

    if (rc == KM_PIDFILE_MISSING) {
        printf("状态: 未运行（pid 文件不存在: %s）\n", pid_path);
        return 3;
    }
    if (rc != KM_PIDFILE_OK) {
        fprintf(stderr, "错误: 无法读取 pid 文件 %s —— %s\n", pid_path,
                err[0] ? err : "未知原因");
        return 4;
    }

    target = info.pid;
    alive = km_pid_alive(target);
    if (alive == 0) {
        km_pidfile_remove_stale(pid_path, target);
        printf("状态: 未运行（已清理残留 pid 文件）\n");
        return 3;
    }
    if (alive < 0) {
        fprintf(stderr, "错误: 无法判断 pid %d 是否存活\n", (int)target);
        return 1;
    }

    comm[0] = '\0';
    if (km_pid_comm(target, comm, sizeof(comm)) != 0)
        comm[0] = '\0';

    if (strcmp(comm, "kmscope") != 0) {
        fprintf(stderr,
                "错误: pid %d 的进程名是 '%s'，不是 kmscope。\n"
                "      拒绝发送信号（pid 可能已被系统复用）。\n"
                "      请人工确认: ps -p %d -o pid,comm,args\n",
                (int)target, comm[0] ? comm : "（未知）", (int)target);
        return 4;
    }

    clock_gettime(CLOCK_MONOTONIC, &t0);
    printf("正在停止 kmscope（pid %d）...\n", (int)target);

    if (kill(target, SIGTERM) != 0) {
        int saved = errno;

        fprintf(stderr, "错误: 发送 SIGTERM 失败: %s\n",
                km_errno_text(saved));
        if (saved == EPERM)
            fprintf(stderr, "  提示: stop 需要 root 权限\n");
        return 1;
    }

    /*
     * 每 100 ms 检查一次，最多 timeout 秒。
     * 采集停止要写会话文件（可能几十 MB），给它足够时间；
     * 超时也不擅自 SIGKILL——强杀会留下写了一半的会话。
     */
    for (i = 0; i < timeout * 10; i++) {
        if (km_pid_alive(target) == 0)
            break;
        usleep(100 * 1000);
    }

    if (km_pid_alive(target) != 0) {
        fprintf(stderr,
                "错误: 等待 %d 秒后进程 %d 仍未退出。\n"
                "      采集可能卡在无法中断的内核路径。\n"
                "      确认后请人工执行: kill -9 %d\n",
                timeout, (int)target, (int)target);
        return 1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    waited = (double)(t1.tv_sec - t0.tv_sec) +
             (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;

    /*
     * 正常退出路径会自己删除登记文件；这里最多再等 2 秒，
     * 然后兜底清理（只删 pid 等于 target 且已死的残留）。
     */
    for (i = 0; i < 20; i++) {
        struct km_pidfile_info tmp;

        if (km_pidfile_read(pid_path, &tmp, NULL, 0) == KM_PIDFILE_MISSING)
            break;
        usleep(100 * 1000);
    }
    km_pidfile_remove_stale(pid_path, target);

    if (access(pid_path, F_OK) == 0)
        fprintf(stderr,
                "警告: pid 文件仍存在（%s），下次 start 会自动接管\n",
                pid_path);

    printf("已停止（pid %d，用时 %.1f 秒）\n", (int)target, waited);
    return 0;
}

/*
 * snapshot --once：一次性读取 /proc/buddyinfo 并输出 Zone/Order 表。
 *
 * 为什么要求显式 --once：
 *   设计文档 §18.1 只定义了 `snapshot --once`。未来若加入周期性采样，
 *   需要明确的间隔参数与停止方式；现在拒绝无参数调用，避免用户误以为
 *   它会在后台持续采样。
 *
 * 退出码：0 成功 / 1 读取、解析或写入失败 / 2 参数错误。
 */
static void usage_snapshot(void)
{
    fprintf(stderr,
            "用法: kmscope snapshot --once [--format text|json] [--out <路径>]\n"
            "  --once         必填；当前仅支持一次性快照\n"
            "  --format       输出格式，默认 text（可选 text/json）\n"
            "  --out          写入文件（自动创建父目录），默认输出到标准输出\n"
            "输出内容：/proc/buddyinfo 的 Order 分布 + /proc/pagetypeinfo 的\n"
            "          迁移类型分布（Order>=4 汇总）；后者不可用时注明原因\n");
}

static int cmd_snapshot(int argc, char **argv)
{
    const char *format = "text";
    const char *out_path = NULL;
    int once = 0;
    int i;
    int rc;
    long page_size;
    char errbuf[256];
    struct buddy_snapshot snap;
    struct snapshot_report rep;
    struct strbuf out;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--once") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "--format") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --format 缺少参数\n");
                return 2;
            }
            format = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "错误: --out 缺少参数\n");
                return 2;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage_snapshot();
            return 0;
        } else {
            fprintf(stderr, "错误: 未知参数 '%s'\n", argv[i]);
            usage_snapshot();
            return 2;
        }
    }

    if (!once) {
        fprintf(stderr, "错误: 当前仅支持一次性快照，请加 --once\n");
        usage_snapshot();
        return 2;
    }

    if (strcmp(format, "text") != 0 && strcmp(format, "json") != 0) {
        fprintf(stderr, "错误: 不支持的格式 '%s'（可选 text/json）\n", format);
        return 2;
    }

    memset(&snap, 0, sizeof(snap));
    errbuf[0] = '\0';
    rc = buddy_snapshot_parse_file(KM_BUDDYINFO_PATH, &snap, errbuf,
                                   sizeof(errbuf));
    if (rc != KM_OK) {
        /*
         * 解析器失败时已经释放内部缓冲；这里只负责把错误说清楚。
         * errbuf 为空时退回错误码名称，避免输出一个空的原因。
         */
        fprintf(stderr, "错误: 读取 Buddy 快照失败: %s\n",
                errbuf[0] ? errbuf : km_error_name(rc));
        return 1;
    }

    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        page_size = 4096; /* 兜底：procfs 数据本身与页大小无关 */

    memset(&rep, 0, sizeof(rep));
    rep.snap = &snap;
    rep.source = KM_BUDDYINFO_PATH;
    rep.page_size = (uint64_t)page_size;

    /*
     * 可选：迁移类型分布（§12.1）。
     *
     * 必须在 memset(&rep) 之后设置——否则会被清零。
     *
     * 读失败不终止：buddyinfo 的快照本身仍然有效。
     * 但必须把原因传给渲染层，让它明确输出"不可用（原因）"，
     * 而不是静默省略整段（那会让读者以为这台机器没有该数据源）。
     *
     * pti 用静态存储：它是一个约 38 KB 的结构体，
     * 放栈上对某些线程栈偏大；cmd_snapshot 是单线程且不递归，静态安全。
     */
    {
        static struct pagetypeinfo_snapshot pti;
        static char pti_err[256];

        pti_err[0] = '\0';
        if (pagetypeinfo_parse_file(KM_PAGETYPEINFO_PATH, &pti, pti_err,
                                    sizeof(pti_err)) == KM_OK) {
            rep.pti = &pti;
        } else {
            rep.pti = NULL;
            rep.pti_error = pti_err[0] ? pti_err : "读取失败";
        }
    }

    strbuf_init(&out);
    if (strcmp(format, "json") == 0)
        rc = snapshot_report_render_json(&rep, &out);
    else
        rc = snapshot_report_render_text(&rep, &out);

    if (rc != KM_OK) {
        fprintf(stderr, "错误: 快照渲染失败: %s\n", km_error_name(rc));
        strbuf_free(&out);
        buddy_snapshot_free(&snap);
        return 1;
    }

    if (out_path) {
        if (km_ensure_parent_dir(out_path) != 0) {
            fprintf(stderr, "错误: 无法创建 %s 的父目录\n", out_path);
            rc = 1;
        } else if (km_write_text_file(out_path, strbuf_cstr(&out)) != 0) {
            fprintf(stderr, "错误: 无法写入 %s: %s\n", out_path,
                    km_errno_text(errno));
            rc = 1;
        } else {
            fprintf(stderr, "已写入: %s\n", out_path);
            rc = 0;
        }
    } else {
        fputs(strbuf_cstr(&out), stdout);
        rc = 0;
    }

    strbuf_free(&out);
    buddy_snapshot_free(&snap);
    return rc;
}

int cli_collect(int argc, char **argv)
{
    if (argc < 1) {
        usage_collect();
        return 2;
    }

    if (strcmp(argv[0], "start") == 0)
        return cmd_start(argc - 1, argv + 1);

    if (strcmp(argv[0], "status") == 0)
        return cmd_status(argc - 1, argv + 1);

    if (strcmp(argv[0], "stop") == 0)
        return cmd_stop(argc - 1, argv + 1);

    if (strcmp(argv[0], "snapshot") == 0)
        return cmd_snapshot(argc - 1, argv + 1);

    fprintf(stderr, "错误: 未知采集子命令 '%s'\n", argv[0]);
    usage_collect();
    return 2;
}
