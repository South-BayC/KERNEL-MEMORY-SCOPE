/*
 * main.c - kmscope CLI 入口
 *
 * 只负责子命令分发与帮助输出，具体实现位于 src/cli/。
 */
#include <stdio.h>
#include <string.h>

#include "cli.h"
#include "common.h"

static void usage(FILE *out)
{
    fprintf(out,
            "kmscope %s - Linux 内核内存全链路观测与智能诊断系统\n"
            "\n"
            "用法:\n"
            "  kmscope caps [--format text|json] [--out <path>]\n"
            "  kmscope start [--duration <秒>] [--stacks] [--session-dir <目录>]\n"
            "  kmscope status [--pid-file <路径>]\n"
            "  kmscope stop [--pid-file <路径>] [--timeout <秒>]\n"
            "  kmscope snapshot --once [--format text|json] [--out <路径>]\n"
            "  kmscope report  --session <会话目录> [--format text|json]\n"
            "  kmscope analyze --session <会话目录>\n"
            "  kmscope diff    --a <会话A> --b <会话B> [--format text|json] [--out <路径>]\n"
            "  kmscope tui     [--session-dir <目录>]\n"
            "  kmscope target  <config|probe|gen|build> [参数]\n"
            "  kmscope version\n"
            "  kmscope help\n"
            "\n"
            "子命令:\n"
            "  caps      能力探测，输出能力矩阵\n"
            "  start     启动 eBPF Heap 事件采集（需要 root），结束后保存会话\n"
            "  status    查询是否有采集在运行（读 pid 文件，不需要 root）\n"
            "  stop      停止采集进程（发送 SIGTERM 并等待退出）\n"
            "  snapshot  读取 /proc/buddyinfo 输出 Zone/Order 快照（不需要 root）\n"
            "  report    从会话文件重放报告（不需要 root）\n"
            "  analyze   从会话文件做判读与建议（不需要 root）\n"
            "  diff      对比两次会话的账本与指纹指标（不需要 root）\n"
            "  tui       终端交互界面（能力自检/采集实时显示/报告）\n"
            "  target    目标板工作流：config/probe/gen/build（纯 C，无 Python）\n"
            "  version   显示版本与 schema 版本\n"
            "  help      显示本帮助\n"
            "\n"
            "实现进度:\n"
            "  caps            已实现\n"
            "  start           已实现（前台运行，结束后保存会话）\n"
            "  status/stop     已实现（pid 文件 + SIGTERM，不 daemon 化）\n"
            "  snapshot        已实现（/proc/buddyinfo 一次性快照，text/json）\n"
            "  report/analyze  已实现（只读会话文件）\n"
            "  diff            已实现（两次会话数值对比，不做因果判断）\n",
            KMSCOPE_VERSION);
}

static int cmd_version(void)
{
    printf("kmscope %s (schema %d)\n", KMSCOPE_VERSION, KMSCOPE_SCHEMA_VERSION);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 2;
    }

    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0) {
        usage(stdout);
        return 0;
    }

    if (strcmp(argv[1], "version") == 0)
        return cmd_version();

    if (strcmp(argv[1], "caps") == 0)
        return cli_caps(argc - 2, argv + 2);

    if (strcmp(argv[1], "start") == 0 || strcmp(argv[1], "status") == 0 ||
        strcmp(argv[1], "stop") == 0 || strcmp(argv[1], "snapshot") == 0)
        return cli_collect(argc - 1, argv + 1);

    if (strcmp(argv[1], "report") == 0 || strcmp(argv[1], "analyze") == 0 ||
        strcmp(argv[1], "diff") == 0)
        return cli_report(argc - 1, argv + 1);

    if (strcmp(argv[1], "tui") == 0)
        return cli_tui(argc - 1, argv + 1);

    if (strcmp(argv[1], "target") == 0)
        return cli_target(argc - 1, argv + 1);

    fprintf(stderr, "错误: 未知子命令 '%s'\n\n", argv[1]);
    usage(stderr);
    return 2;
}
