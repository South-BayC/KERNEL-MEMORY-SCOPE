/*
 * cli_caps.c - caps 子命令实现
 *
 * 从原 main.c 抽出，保持单一职责：解析参数 -> 探测 -> 渲染 -> 输出。
 */
#include "capability.h"
#include "cli.h"
#include "common.h"
#include "fsutil.h"
#include "strbuf.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * 输出报告：path 为 NULL 时写 stdout，否则写文件。
 * 父目录创建与文件写入复用 fsutil，caps 与 snapshot 行为保持一致。
 */
static int write_output(const char *path, const char *text)
{
    if (!path) {
        fputs(text, stdout);
        return 0;
    }

    if (km_ensure_parent_dir(path) != 0) {
        fprintf(stderr, "错误: 无法创建 %s 的父目录\n", path);
        return 1;
    }

    if (km_write_text_file(path, text) != 0) {
        fprintf(stderr, "错误: 无法写入 %s: %s\n", path,
                km_errno_text(errno));
        return 1;
    }

    fprintf(stderr, "已写入: %s\n", path);
    return 0;
}

int cli_caps(int argc, char **argv)
{
    const char *format = "text";
    const char *out_path = NULL;
    struct capability_report report;
    struct strbuf out;
    int rc;
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--format") == 0) {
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
        } else {
            fprintf(stderr, "错误: 未知参数 %s\n", argv[i]);
            return 2;
        }
    }

    if (strcmp(format, "text") != 0 && strcmp(format, "json") != 0) {
        fprintf(stderr, "错误: 不支持的格式 '%s'（可选 text/json）\n", format);
        return 2;
    }

    if (capability_probe_all(&report) != KM_OK) {
        fprintf(stderr, "错误: 能力探测初始化失败\n");
        return 1;
    }

    strbuf_init(&out);

    if (strcmp(format, "json") == 0)
        rc = capability_report_render_json(&report, &out);
    else
        rc = capability_report_render_text(&report, &out);

    if (rc != KM_OK) {
        fprintf(stderr, "错误: 报告生成失败: %s\n", km_error_name(rc));
        strbuf_free(&out);
        capability_report_free(&report);
        return 1;
    }

    rc = write_output(out_path, strbuf_cstr(&out));

    strbuf_free(&out);
    capability_report_free(&report);
    return rc;
}
