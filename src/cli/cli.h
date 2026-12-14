/*
 * cli.h - CLI 子命令接口
 */
#ifndef KMSCOPE_CLI_H
#define KMSCOPE_CLI_H

/* caps 子命令：能力探测与能力矩阵输出 */
int cli_caps(int argc, char **argv);

/* 采集相关子命令：start / stop / status / snapshot */
int cli_collect(int argc, char **argv);

/* 会话报告子命令：report / analyze / diff（只读会话文件，不需要 root） */
int cli_report(int argc, char **argv);

/* 终端交互界面（板端运行，纯 C） */
int cli_tui(int argc, char **argv);

/* 目标板工作流：config / probe / gen / build */
int cli_target(int argc, char **argv);

#endif /* KMSCOPE_CLI_H */
