/*
 * cli_target.c - 目标板工作流（纯 C 实现）
 *
 * 设计依据：docs/portability-design.md。
 *
 * 提供四个子命令，替代原先的 Python 脚本：
 *   kmscope target config   交互生成 profiles/<name>.json
 *   kmscope target probe    采集目标事实（内核/事件/符号/配置）→ *.probe.json
 *   kmscope target gen      生成 vmlinux.h / build_features.h / target.cmake
 *   kmscope target build    调用 cmake 构建目标版本
 *
 * 为什么用 C：这些命令既要在目标板上跑（probe），也要在主机上跑（gen/build）。
 * 板端通常没有 Python；工具本身是 C，就不该为配置流程引入解释器依赖。
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common.h"
#include "json.h"
#include "session.h"
#include "tracefs.h"

#define KM_TARGET_PATH_LEN 512
#define KM_TARGET_NAME_LEN 64
#define KM_TARGET_MAX_CFG 32

static const char *k_event_candidates[] = {
    "kmem/kmalloc",
    "kmem/kfree",
    "kmem/kmem_cache_free",
    "kmem/mm_page_alloc",
};

static const char *k_symbols[] = {
    "__kfree_rcu_sheaf",
    "kmem_cache_free_bulk",
    "__alloc_frozen_pages_noprof",
    "__alloc_pages_noprof",
    "__alloc_pages",
};

static const char *k_config_keys[] = {
    "CONFIG_BPF_SYSCALL", "CONFIG_BPF_JIT", "CONFIG_HAVE_EBPF_JIT",
    "CONFIG_KPROBE_EVENTS", "CONFIG_UPROBE_EVENTS", "CONFIG_DEBUG_INFO_BTF",
    "CONFIG_FTRACE", "CONFIG_TRACEPOINTS", "CONFIG_PERF_EVENTS",
    "CONFIG_STACKTRACE", "CONFIG_CMA",
};

/* ------------------------------------------------------------------ */
/* 通用小工具                                                          */
/* ------------------------------------------------------------------ */

static char *read_all(const char *path, size_t *out_len)
{
    FILE *fp;
    long sz;
    char *buf;

    fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz < 0 || sz > (4 << 20)) {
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

static void json_escape(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    for (; p && *p; p++) {
        switch (*p) {
        case '"':
            fputs("\\\"", fp);
            break;
        case '\\':
            fputs("\\\\", fp);
            break;
        case '\n':
            fputs("\\n", fp);
            break;
        case '\r':
            fputs("\\r", fp);
            break;
        case '\t':
            fputs("\\t", fp);
            break;
        default:
            if (*p < 0x20)
                fprintf(fp, "\\u%04x", *p);
            else
                fputc(*p, fp);
            break;
        }
    }
}

static int prompt(const char *text, const char *def, char *out, size_t len)
{
    char line[256];
    size_t n;

    if (def && def[0])
        printf("%s [%s]: ", text, def);
    else
        printf("%s: ", text);
    fflush(stdout);

    if (!fgets(line, sizeof(line), stdin))
        return -1;
    n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        line[--n] = '\0';
    if (n == 0 && def && out != def)
        km_strlcpy(out, def, len);
    else if (!(n == 0 && def))
        km_strlcpy(out, line, len);
    return 0;
}

static int choose(const char *title, const char *const *items, int count,
                  int def_index)
{
    char line[32];
    int i;
    char *end;
    long v;

    printf("%s\n", title);
    for (i = 0; i < count; i++)
        printf("  %d) %s%s\n", i + 1, items[i],
               i + 1 == def_index ? "（默认）" : "");
    for (;;) {
        printf("选择 [%d]: ", def_index);
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin))
            return def_index;
        if (line[0] == '\n')
            return def_index;
        v = strtol(line, &end, 10);
        if (end != line && v >= 1 && v <= count)
            return (int)v;
        printf("  请输入 1-%d\n", count);
    }
}

static void word_size_and_arch(const char *machine, int *word_size,
                               char *tarch, size_t len)
{
    if (strcmp(machine, "aarch64") == 0 || strcmp(machine, "arm64") == 0) {
        *word_size = 8;
        km_strlcpy(tarch, "arm64", len);
    } else if (strncmp(machine, "arm", 3) == 0) {
        *word_size = 4;
        km_strlcpy(tarch, "arm", len);
    } else if (strcmp(machine, "i386") == 0 || strcmp(machine, "i686") == 0) {
        *word_size = 4;
        km_strlcpy(tarch, "x86", len);
    } else {
        *word_size = 8;
        km_strlcpy(tarch, "x86", len);
    }
}

static int run_wait(char *const argv[])
{
    pid_t pid = fork();
    int status;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* 执行命令并把 stdout 写入 path；stderr 继承终端 */
static int run_redirect(char *const argv[], const char *path)
{
    pid_t pid = fork();
    int status;
    int fd;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0)
            _exit(126);
        dup2(fd, STDOUT_FILENO);
        close(fd);
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/*
 * sudo 运行时把生成物交还给调用者：否则 probe/gen 产物是 root 属主，
 * 普通用户后续无法读、TUI 也无法列目录。
 */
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

static int version_ge(const char *release, int major, int minor)
{
    int a = 0, b = 0;

    if (sscanf(release, "%d.%d", &a, &b) != 2)
        return 0;
    return (a > major) || (a == major && b >= minor);
}

/* ------------------------------------------------------------------ */
/* target config                                                       */
/* ------------------------------------------------------------------ */

static int cmd_config(int argc, char **argv)
{
    char name[KM_TARGET_NAME_LEN] = "board";
    char arch[64] = "";
    char prefix[128] = "";
    char sysroot[KM_TARGET_PATH_LEN] = "";
    char btf[KM_TARGET_PATH_LEN] = "";
    char vmlinux[KM_TARGET_PATH_LEN] = "";
    char source[KM_TARGET_PATH_LEN] = "";
    char mcpu[8] = "v3";
    char build_dir[KM_TARGET_PATH_LEN] = "";
    char tarch[16];
    char path[KM_TARGET_PATH_LEN];
    char outdir[KM_TARGET_PATH_LEN] = "profiles";
    int word_size;
    int mode;
    int src_pick;
    int i;
    FILE *fp;
    struct utsname un;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc)
            km_strlcpy(name, argv[++i], sizeof(name));
        else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc)
            km_strlcpy(outdir, argv[++i], sizeof(outdir));
        else {
            fprintf(stderr, "用法: kmscope target config [--name N] "
                            "[--out-dir DIR]\n");
            return 2;
        }
    }

    if (uname(&un) != 0) {
        memset(&un, 0, sizeof(un));
        km_strlcpy(un.machine, "x86_64", sizeof(un.machine));
    }

    printf("== KERNEL-MEMORY-SCOPE 目标配置 ==\n");
    if (prompt("目标名称", name, name, sizeof(name)) != 0)
        return 1;

    {
        static const char *const modes[] = {
            "native（目标板上自编 / 当前机当作目标）",
            "cross（主机交叉编译到目标板）",
        };
        mode = choose("构建模式：", modes, 2, 1);
    }

    if (prompt("目标架构（uname -m）", un.machine, arch, sizeof(arch)) != 0)
        return 1;
    word_size_and_arch(arch, &word_size, tarch, sizeof(tarch));
    printf("  → 字长 %d，BPF 目标宏 __TARGET_ARCH_%s\n", word_size, tarch);

    if (mode == 2) {
        prompt("交叉工具链前缀（如 aarch64-linux-gnu-）", "", prefix,
               sizeof(prefix));
        prompt("sysroot（可留空）", "", sysroot, sizeof(sysroot));
    }

    {
        static const char *const srcs[] = {
            "当前系统 BTF（仅 native）",
            "目标 BTF 文件",
            "目标 vmlinux",
            "内核源码/构建树（含 vmlinux）",
        };
        src_pick = choose("内核输入来源：", srcs, 4, 1);
    }
    if (src_pick == 1) {
        km_strlcpy(btf, "/sys/kernel/btf/vmlinux", sizeof(btf));
        prompt("BTF 路径", btf, btf, sizeof(btf));
    } else if (src_pick == 2) {
        prompt("BTF 文件路径", "", btf, sizeof(btf));
    } else if (src_pick == 3) {
        prompt("vmlinux 路径", "", vmlinux, sizeof(vmlinux));
    } else {
        prompt("内核源码/构建树路径", "", source, sizeof(source));
    }

    prompt("BPF 指令集版本 v1/v2/v3/v4", "v3", mcpu, sizeof(mcpu));
    {
        char def[KM_TARGET_PATH_LEN];

        snprintf(def, sizeof(def), "build-target/%s", name);
        prompt("构建目录", def, build_dir, sizeof(build_dir));
    }

    if (km_mkdir_p(outdir) != 0) {
        fprintf(stderr, "无法创建目录 %s: %s\n", outdir, strerror(errno));
        return 1;
    }
    snprintf(path, sizeof(path), "%s/%s.json", outdir, name);
    fp = fopen(path, "w");
    if (!fp) {
        fprintf(stderr, "无法写入 %s: %s\n", path, strerror(errno));
        return 1;
    }
    fprintf(fp, "{\n  \"schema_version\": 1,\n  \"name\": \"");
    json_escape(fp, name);
    fprintf(fp, "\",\n  \"mode\": \"%s\",\n  \"arch\": \"",
            mode == 2 ? "cross" : "native");
    json_escape(fp, arch);
    fprintf(fp, "\",\n  \"word_size\": %d,\n", word_size);
    fprintf(fp, "  \"toolchain\": {\"prefix\": \"");
    json_escape(fp, prefix);
    fprintf(fp, "\", \"sysroot\": \"");
    json_escape(fp, sysroot);
    fprintf(fp, "\", \"static_libbpf\": false},\n");
    fprintf(fp, "  \"kernel\": {\"btf\": \"");
    json_escape(fp, btf);
    fprintf(fp, "\", \"vmlinux\": \"");
    json_escape(fp, vmlinux);
    fprintf(fp, "\", \"source\": \"");
    json_escape(fp, source);
    fprintf(fp, "\"},\n");
    fprintf(fp, "  \"bpf\": {\"mcpu\": \"");
    json_escape(fp, mcpu);
    fprintf(fp, "\", \"target_arch\": \"%s\"},\n", tarch);
    fprintf(fp, "  \"build_dir\": \"");
    json_escape(fp, build_dir);
    fprintf(fp, "\"\n}\n");
    fclose(fp);

    printf("\n已写入: %s\n", path);
    printf("下一步:\n  sudo kmscope target probe --profile %s\n", path);
    printf("  kmscope target gen --profile %s\n", path);
    return 0;
}

/* ------------------------------------------------------------------ */
/* target probe                                                        */
/* ------------------------------------------------------------------ */

static void probe_symbols(FILE *fp)
{
    int found[sizeof(k_symbols) / sizeof(k_symbols[0])];
    char line[512];
    FILE *kallsyms;
    size_t i;
    int first = 1;
    int readable = 0;

    memset(found, 0, sizeof(found));
    kallsyms = fopen("/proc/kallsyms", "r");
    if (kallsyms) {
        readable = 1;
        while (fgets(line, sizeof(line), kallsyms)) {
            char *p = line;
            char *name;

            /* 跳过地址与类型，取第三列 */
            p = strchr(p, ' ');
            if (!p)
                continue;
            p++;
            p = strchr(p, ' ');
            if (!p)
                continue;
            p++;
            name = p;
            while (*p && *p != ' ' && *p != '\n')
                p++;
            *p = '\0';
            for (i = 0; i < sizeof(k_symbols) / sizeof(k_symbols[0]); i++) {
                if (strcmp(name, k_symbols[i]) == 0)
                    found[i] = 1;
            }
        }
        fclose(kallsyms);
    }

    fprintf(fp, "  \"kallsyms\": {\"readable\": %s, \"symbols\": {",
            readable ? "true" : "false");
    for (i = 0; i < sizeof(k_symbols) / sizeof(k_symbols[0]); i++) {
        fprintf(fp, "%s\"%s\": %s", first ? "" : ", ", k_symbols[i],
                found[i] ? "true" : "false");
        first = 0;
    }
    fprintf(fp, "}},\n");
}

static void probe_events(FILE *fp, const struct tracefs_location *loc)
{
    size_t e;
    int first_event = 1;

    fprintf(fp, "  \"events\": {");
    for (e = 0; e < sizeof(k_event_candidates) / sizeof(k_event_candidates[0]);
         e++) {
        char fmt_path[KM_TARGET_PATH_LEN];
        struct tracepoint_format fmt;
        char err[256];
        size_t f;
        int first_field = 1;

        fprintf(fp, "%s\"%s\": {\"exists\": %s",
                first_event ? "" : ", ", k_event_candidates[e],
                (loc->found && tracefs_event_exists(loc->root,
                                                    k_event_candidates[e]))
                    ? "true"
                    : "false");
        first_event = 0;

        if (!loc->found) {
            fprintf(fp, ", \"readable\": false, \"fields\": []}");
            continue;
        }

        snprintf(fmt_path, sizeof(fmt_path), "%s/events/%s/format",
                 loc->root, k_event_candidates[e]);
        memset(&fmt, 0, sizeof(fmt));
        if (tracefs_parse_format(fmt_path, k_event_candidates[e], &fmt, err,
                                 sizeof(err)) != KM_OK) {
            fprintf(fp, ", \"readable\": false, \"fields\": []}");
            continue;
        }

        fprintf(fp, ", \"readable\": true, \"fields\": [");
        for (f = 0; f < fmt.field_count; f++) {
            fprintf(fp, "%s{\"name\": \"", first_field ? "" : ", ");
            json_escape(fp, fmt.fields[f].name);
            fprintf(fp, "\", \"offset\": %u, \"size\": %u, \"signed\": %d}",
                    (unsigned)fmt.fields[f].offset,
                    (unsigned)fmt.fields[f].size, fmt.fields[f].is_signed);
            first_field = 0;
        }
        fprintf(fp, "]}");
    }
    fprintf(fp, "},\n");
}

static void probe_kernel_config(FILE *fp, const char *release)
{
    char path[KM_TARGET_PATH_LEN];
    char *text = NULL;
    size_t i;
    int first = 1;

    snprintf(path, sizeof(path), "/boot/config-%s", release);
    text = read_all(path, NULL);
    if (!text) {
        snprintf(path, sizeof(path), "/lib/modules/%s/build/.config", release);
        text = read_all(path, NULL);
    }

    fprintf(fp, "  \"kernel_config\": {\"source\": \"%s\", \"values\": {",
            text ? path : "");
    if (text) {
        for (i = 0; i < sizeof(k_config_keys) / sizeof(k_config_keys[0]);
             i++) {
            const char *line = text;
            size_t klen = strlen(k_config_keys[i]);

            while (line && *line) {
                const char *nl = strchr(line, '\n');
                size_t linelen = nl ? (size_t)(nl - line) : strlen(line);

                if (linelen > klen + 1 &&
                    strncmp(line, k_config_keys[i], klen) == 0 &&
                    line[klen] == '=') {
                    char val[128];
                    size_t vlen = linelen - klen - 1;

                    if (vlen >= sizeof(val))
                        vlen = sizeof(val) - 1;
                    memcpy(val, line + klen + 1, vlen);
                    val[vlen] = '\0';
                    fprintf(fp, "%s\"%s\": \"", first ? "" : ", ",
                            k_config_keys[i]);
                    json_escape(fp, val);
                    fprintf(fp, "\"");
                    first = 0;
                    break;
                }
                line = nl ? nl + 1 : NULL;
            }
        }
        free(text);
    }
    fprintf(fp, "}},\n");
}

static void probe_security(FILE *fp)
{
    char *v;
    int first = 1;

    fprintf(fp, "  \"security\": {");
    v = read_all("/proc/sys/kernel/unprivileged_bpf_disabled", NULL);
    if (v) {
        char *nl = strchr(v, '\n');

        if (nl)
            *nl = '\0';
        fprintf(fp, "\"unprivileged_bpf_disabled\": \"");
        json_escape(fp, v);
        fprintf(fp, "\"");
        first = 0;
        free(v);
    }
    v = read_all("/sys/kernel/security/lockdown", NULL);
    if (v) {
        char *nl = strchr(v, '\n');

        if (nl)
            *nl = '\0';
        fprintf(fp, "%s\"lockdown\": \"", first ? "" : ", ");
        json_escape(fp, v);
        fprintf(fp, "\"");
        first = 0;
        free(v);
    }
    fprintf(fp, "%s\"selinux\": %s, \"apparmor\": %s}",
            first ? "" : ", ",
            access("/sys/fs/selinux", F_OK) == 0 ? "true" : "false",
            access("/sys/module/apparmor", F_OK) == 0 ? "true" : "false");
}

static int cmd_probe(int argc, char **argv)
{
    char profile[KM_TARGET_PATH_LEN] = "";
    char out[KM_TARGET_PATH_LEN] = "";
    char name[KM_TARGET_NAME_LEN] = "";
    struct utsname un;
    struct tracefs_location loc;
    FILE *fp;
    int i;
    long page_size;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc)
            km_strlcpy(profile, argv[++i], sizeof(profile));
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
            km_strlcpy(out, argv[++i], sizeof(out));
        else {
            fprintf(stderr, "用法: kmscope target probe --profile P [--out F]\n");
            return 2;
        }
    }
    if (!profile[0]) {
        fprintf(stderr, "错误: 缺少 --profile\n");
        return 2;
    }

    /* 从 profile 取 name（只用于记录；解析失败不致命） */
    {
        struct json_doc doc;

        memset(&doc, 0, sizeof(doc));
        if (json_parse_file(&doc, profile) == 0) {
            const char *s = json_string(
                json_member(json_root(&doc), "name"), "");
            km_strlcpy(name, s, sizeof(name));
        }
        json_destroy(&doc);
    }
    if (!name[0]) {
        const char *base = strrchr(profile, '/');

        base = base ? base + 1 : profile;
        km_strlcpy(name, base, sizeof(name));
        {
            char *dot = strrchr(name, '.');
            if (dot)
                *dot = '\0';
        }
    }

    if (!out[0]) {
        size_t len = strlen(profile);

        km_strlcpy(out, profile, sizeof(out));
        if (len > 5 && strcmp(out + len - 5, ".json") == 0)
            out[len - 5] = '\0';
        strncat(out, ".probe.json", sizeof(out) - strlen(out) - 1);
    }

    memset(&un, 0, sizeof(un));
    uname(&un);
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        page_size = 4096;

    memset(&loc, 0, sizeof(loc));
    tracefs_locate(&loc);

    fp = fopen(out, "w");
    if (!fp) {
        fprintf(stderr, "无法写入 %s: %s\n", out, strerror(errno));
        return 1;
    }

    fprintf(fp, "{\n  \"schema_version\": 1,\n  \"profile\": \"");
    json_escape(fp, name);
    fprintf(fp, "\",\n  \"uname\": {\"release\": \"");
    json_escape(fp, un.release);
    fprintf(fp, "\", \"machine\": \"");
    json_escape(fp, un.machine);
    fprintf(fp, "\", \"sysname\": \"");
    json_escape(fp, un.sysname);
    fprintf(fp, "\"},\n  \"page_size\": %ld,\n", page_size);
    fprintf(fp, "  \"privileged\": %s,\n",
            geteuid() == 0 ? "true" : "false");
    fprintf(fp, "  \"btf\": {\"path\": \"/sys/kernel/btf/vmlinux\", "
                "\"readable\": %s},\n",
            access("/sys/kernel/btf/vmlinux", R_OK) == 0 ? "true" : "false");
    fprintf(fp, "  \"tracefs\": {\"root\": \"");
    json_escape(fp, loc.root);
    fprintf(fp, "\", \"available\": %s},\n", loc.found ? "true" : "false");

    probe_events(fp, &loc);
    probe_symbols(fp);
    probe_kernel_config(fp, un.release);
    fprintf(fp, "  \"ringbuf\": {\"kernel_ge_5_8\": %s},\n",
            version_ge(un.release, 5, 8) ? "true" : "false");
    probe_security(fp);
    fprintf(fp, "\n}\n");
    fclose(fp);
    give_to_sudo_user(out);

    printf("已写入: %s\n", out);
    printf("  内核 %.32s / %s / 页大小 %ld\n", un.release, un.machine,
           page_size);
    if (geteuid() != 0)
        printf("提示: 非 root 运行，tracefs/kallsyms 可能不可读（空值=未读到）\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* target gen                                                          */
/* ------------------------------------------------------------------ */

static int name_in_list(const char *name, const char *const *list, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (strcmp(name, list[i]) == 0)
            return 1;
    }
    return 0;
}

/*
 * 生成某个 tracepoint 的布局宏。
 *
 * declared : eBPF 程序 ctx 结构体真实声明的字段（决定 EXPECTED 的范围）
 * needed   : 需要额外生成 OFF/SIZE 宏的字段（BPF 侧按宏读取）
 *
 * EXPECTED 只收录 declared 中的字段，不能把目标内核 format 的全部字段
 * 都写进去：BPF 程序不声明 node 等后续字段，把它们纳入期望表会让
 * 运行期核对去验证程序根本没用到的字段，内核增减字段时就变成假失败。
 */
static int emit_event_macros(FILE *fp, const struct json_node *probe,
                             const char *tag, const char *event,
                             const char *const *declared,
                             size_t declared_count,
                             const char *const *needed, size_t needed_count,
                             int *missing)
{
    char path[160];
    const struct json_node *ev;
    const struct json_node *fields;
    size_t n;
    size_t i;
    size_t k;
    int first = 1;
    int complete = 1;

    snprintf(path, sizeof(path), "events.%s", event);
    ev = json_get(probe, path);
    if (!ev || !json_bool(json_member(ev, "exists"), 0))
        return 0;

    fields = json_member(ev, "fields");
    n = json_array_size(fields);
    if (n == 0)
        return 0;

    /* BPF 声明的字段必须全部存在，否则不生成残缺的 EXPECTED */
    for (i = 0; i < declared_count; i++) {
        int found = 0;

        for (k = 0; k < n; k++) {
            const struct json_node *f = json_array_at(fields, k);

            if (strcmp(json_string(json_member(f, "name"), ""),
                       declared[i]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "警告: %s format 缺少 BPF 声明字段 '%s'\n", event,
                    declared[i]);
            *missing = 1;
            complete = 0;
        }
    }
    if (!complete)
        return 1;

    fprintf(fp, "#define KM_FMT_%s 1\n", tag);
    fprintf(fp, "#define KM_%s_EXPECTED ", tag);
    for (i = 0; i < n; i++) {
        const struct json_node *f = json_array_at(fields, i);
        const char *name = json_string(json_member(f, "name"), "");

        if (!name_in_list(name, declared, declared_count))
            continue;
        fprintf(fp, "%s{\"%s\", %u, %u}", first ? "" : ", ", name,
                (unsigned)json_uint(json_member(f, "offset"), 0),
                (unsigned)json_uint(json_member(f, "size"), 0));
        first = 0;
    }
    fprintf(fp, "\n");

    for (i = 0; i < needed_count; i++) {
        const char *field = needed[i * 2];
        const char *macro = needed[i * 2 + 1];
        int found = 0;

        for (k = 0; k < n; k++) {
            const struct json_node *f = json_array_at(fields, k);

            if (strcmp(json_string(json_member(f, "name"), ""), field) == 0) {
                fprintf(fp, "#define KM_%s_%s_OFF %u\n", tag, macro,
                        (unsigned)json_uint(json_member(f, "offset"), 0));
                fprintf(fp, "#define KM_%s_%s_SIZE %u\n", tag, macro,
                        (unsigned)json_uint(json_member(f, "size"), 0));
                found = 1;
                break;
            }
        }
        if (!found)
            *missing = 1;
    }

    return 1;
}

static int cmd_gen(int argc, char **argv)
{
    char profile[KM_TARGET_PATH_LEN] = "";
    char probe_path[KM_TARGET_PATH_LEN] = "";
    char out_dir[KM_TARGET_PATH_LEN] = "";
    char transport[16] = "auto";
    char name[KM_TARGET_NAME_LEN] = "";
    char mode[16] = "native";
    char word_size_s[16] = "8";
    char mcpu[8] = "v3";
    char tarch[16] = "x86";
    char build_dir[KM_TARGET_PATH_LEN] = "";
    int word_size;
    struct json_doc pdoc;
    struct json_doc prdoc;
    const struct json_node *proot = NULL;
    const struct json_node *prroot = NULL;
    const char *btf = NULL;
    const char *vmlinux = NULL;
    const char *source = NULL;
    char input[KM_TARGET_PATH_LEN] = "";
    char input_kind[32] = "";
    int i;
    int strict;
    int ringbuf;
    int fmt_missing = 0;
    char vmlinux_h[KM_TARGET_PATH_LEN];
    char features_h[KM_TARGET_PATH_LEN];
    char target_cmake[KM_TARGET_PATH_LEN];
    char toolchain_cmake[KM_TARGET_PATH_LEN];
    char manifest[KM_TARGET_PATH_LEN];
    const struct json_node *symbols;
    const struct json_node *rb;
    FILE *fp;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc)
            km_strlcpy(profile, argv[++i], sizeof(profile));
        else if (strcmp(argv[i], "--probe") == 0 && i + 1 < argc)
            km_strlcpy(probe_path, argv[++i], sizeof(probe_path));
        else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc)
            km_strlcpy(out_dir, argv[++i], sizeof(out_dir));
        else if (strcmp(argv[i], "--transport") == 0 && i + 1 < argc)
            km_strlcpy(transport, argv[++i], sizeof(transport));
        else {
            fprintf(stderr, "用法: kmscope target gen --profile P "
                            "[--probe F] [--out-dir D] "
                            "[--transport auto|ringbuf|perf]\n");
            return 2;
        }
    }
    if (!profile[0]) {
        fprintf(stderr, "错误: 缺少 --profile\n");
        return 2;
    }

    memset(&pdoc, 0, sizeof(pdoc));
    if (json_parse_file(&pdoc, profile) != 0) {
        fprintf(stderr, "无法读取 profile %s: %s\n", profile,
                json_error(&pdoc));
        json_destroy(&pdoc);
        return 1;
    }
    proot = json_root(&pdoc);
    km_strlcpy(name, json_string(json_member(proot, "name"), "board"),
               sizeof(name));
    km_strlcpy(mode, json_string(json_member(proot, "mode"), "native"),
               sizeof(mode));
    snprintf(word_size_s, sizeof(word_size_s), "%lld",
             (long long)json_uint(json_member(proot, "word_size"), 8));
    word_size = atoi(word_size_s);
    km_strlcpy(mcpu,
               json_string(json_get(proot, "bpf.mcpu"), "v3"),
               sizeof(mcpu));
    km_strlcpy(tarch,
               json_string(json_get(proot, "bpf.target_arch"), "x86"),
               sizeof(tarch));
    km_strlcpy(build_dir,
               json_string(json_member(proot, "build_dir"), ""),
               sizeof(build_dir));
    if (!build_dir[0])
        snprintf(build_dir, sizeof(build_dir), "build-target/%s", name);

    btf = json_string(json_get(proot, "kernel.btf"), "");
    vmlinux = json_string(json_get(proot, "kernel.vmlinux"), "");
    source = json_string(json_get(proot, "kernel.source"), "");

    if (btf && btf[0] && access(btf, R_OK) == 0) {
        km_strlcpy(input, btf, sizeof(input));
        km_strlcpy(input_kind, "btf", sizeof(input_kind));
    } else if (vmlinux && vmlinux[0] && access(vmlinux, R_OK) == 0) {
        km_strlcpy(input, vmlinux, sizeof(input));
        km_strlcpy(input_kind, "vmlinux", sizeof(input_kind));
    } else if (source && source[0]) {
        snprintf(input, sizeof(input), "%s/vmlinux", source);
        if (access(input, R_OK) == 0)
            km_strlcpy(input_kind, "source/vmlinux", sizeof(input_kind));
        else
            input[0] = '\0';
    }
    if (!input[0] && strcmp(mode, "native") == 0 &&
        access("/sys/kernel/btf/vmlinux", R_OK) == 0) {
        km_strlcpy(input, "/sys/kernel/btf/vmlinux", sizeof(input));
        km_strlcpy(input_kind, "host-btf", sizeof(input_kind));
    }
    if (!input[0]) {
        fprintf(stderr, "错误: 找不到目标内核输入（btf / vmlinux / "
                        "source/vmlinux）\n");
        json_destroy(&pdoc);
        return 1;
    }

    if (!probe_path[0]) {
        size_t len = strlen(profile);

        km_strlcpy(probe_path, profile, sizeof(probe_path));
        if (len > 5 && strcmp(probe_path + len - 5, ".json") == 0)
            probe_path[len - 5] = '\0';
        strncat(probe_path, ".probe.json",
                sizeof(probe_path) - strlen(probe_path) - 1);
    }

    memset(&prdoc, 0, sizeof(prdoc));
    if (access(probe_path, R_OK) == 0 &&
        json_parse_file(&prdoc, probe_path) == 0)
        prroot = json_root(&prdoc);
    else
        fprintf(stderr, "警告: 未找到可读的 %s，能力宏按保守值生成\n",
                probe_path);

    if (!prroot && (strcmp(mode, "cross") == 0 || word_size == 4)) {
        fprintf(stderr, "错误: 交叉或 32 位目标必须提供 probe.json\n");
        json_destroy(&prdoc);
        json_destroy(&pdoc);
        return 1;
    }

    if (!out_dir[0])
        snprintf(out_dir, sizeof(out_dir), "build/targets/%s", name);
    if (km_mkdir_p(out_dir) != 0) {
        fprintf(stderr, "无法创建 %s: %s\n", out_dir, strerror(errno));
        json_destroy(&prdoc);
        json_destroy(&pdoc);
        return 1;
    }
    /* target.cmake 里的路径必须是绝对路径：CMake 子目录会按自身基准解析相对路径 */
    if (out_dir[0] != '/') {
        char cwd[KM_TARGET_PATH_LEN];
        char abs_dir[KM_TARGET_PATH_LEN * 2];

        if (getcwd(cwd, sizeof(cwd))) {
            snprintf(abs_dir, sizeof(abs_dir), "%s/%s", cwd, out_dir);
            km_strlcpy(out_dir, abs_dir, sizeof(out_dir));
        }
    }

    snprintf(vmlinux_h, sizeof(vmlinux_h), "%s/vmlinux.h", out_dir);
    snprintf(features_h, sizeof(features_h), "%s/build_features.h", out_dir);
    snprintf(target_cmake, sizeof(target_cmake), "%s/target.cmake", out_dir);
    snprintf(toolchain_cmake, sizeof(toolchain_cmake), "%s/toolchain.cmake",
             out_dir);
    snprintf(manifest, sizeof(manifest), "%s/manifest.json", out_dir);

    printf("生成 vmlinux.h ← %s (%s)\n", input, input_kind);
    {
        char *args[8];

        args[0] = "bpftool";
        args[1] = "btf";
        args[2] = "dump";
        args[3] = "file";
        args[4] = input;
        args[5] = "format";
        args[6] = "c";
        args[7] = NULL;
        if (run_redirect(args, vmlinux_h) != 0) {
            fprintf(stderr, "错误: bpftool 失败（读取 BTF 可能需要 root）\n");
            json_destroy(&prdoc);
            json_destroy(&pdoc);
            return 1;
        }
    }

    symbols = prroot ? json_get(prroot, "kallsyms.symbols") : NULL;
    rb = prroot ? json_member(prroot, "ringbuf") : NULL;
    ringbuf = prroot ? json_bool(json_member(rb, "kernel_ge_5_8"), 0) : 0;
    if (strcmp(transport, "auto") != 0)
        ringbuf = strcmp(transport, "ringbuf") == 0;
    strict = (strcmp(mode, "cross") == 0 || word_size == 4);

    fp = fopen(features_h, "w");
    if (!fp) {
        fprintf(stderr, "无法写入 %s\n", features_h);
        json_destroy(&prdoc);
        json_destroy(&pdoc);
        return 1;
    }

    fprintf(fp, "/* 由 kmscope target gen 生成，不要手改。 */\n");
    fprintf(fp, "#ifndef KMSCOPE_BUILD_FEATURES_H\n");
    fprintf(fp, "#define KMSCOPE_BUILD_FEATURES_H\n\n");
    fprintf(fp, "#define KM_TARGET_NAME \"");
    json_escape(fp, name);
    fprintf(fp, "\"\n#define KM_WORD_SIZE %d\n", word_size);
    fprintf(fp, "#define KM_HAVE_RINGBUF %d\n", ringbuf ? 1 : 0);
    fprintf(fp, "#define KM_HAVE_SHEAF %d\n",
            symbols ? json_bool(json_member(symbols, "__kfree_rcu_sheaf"),
                                0) : 0);
    fprintf(fp, "#define KM_HAVE_BULK_FREE %d\n",
            symbols ? json_bool(json_member(symbols, "kmem_cache_free_bulk"),
                                0) : 0);
    fprintf(fp, "#define KM_HAVE_PAGE_FAIL %d\n",
            symbols &&
                    (json_bool(json_member(symbols,
                                           "__alloc_frozen_pages_noprof"), 0) ||
                     json_bool(json_member(symbols,
                                           "__alloc_pages_noprof"), 0) ||
                     json_bool(json_member(symbols, "__alloc_pages"), 0))
                ? 1
                : 0);
    fprintf(fp, "#define KM_HAVE_BTF_RUNTIME %d\n",
            prroot ? json_bool(json_get(prroot, "btf.readable"), 0) : 0);
    fprintf(fp, "#define KM_TRANSPORT_NAME \"%s\"\n\n",
            ringbuf ? "ringbuf" : "perf");

    if (prroot) {
        static const char *const alloc_needed[] = {"ptr", "PTR",
                                                    "bytes_req", "SIZE"};
        static const char *const free_needed[] = {"ptr", "PTR"};
        /*
         * 与 bpf/mem_events.bpf.c 的 ctx 结构体逐一对应。
         * 只声明到这为止：内核后续追加的字段（如 node）不属于程序读取范围。
         */
        static const char *const kmalloc_fields[] = {
            "common_type",        "common_flags", "common_preempt_count",
            "common_pid",         "call_site",    "ptr",
            "bytes_req",          "bytes_alloc",  "gfp_flags",
        };
        static const char *const kfree_fields[] = {
            "common_type", "common_flags", "common_preempt_count",
            "common_pid",  "call_site",    "ptr",
        };
        static const char *const cache_free_fields[] = {
            "common_type", "common_flags", "common_preempt_count",
            "common_pid",  "call_site",    "ptr",
            "name",
        };

        if (!emit_event_macros(fp, prroot, "KMALLOC", "kmem/kmalloc",
                               kmalloc_fields,
                               sizeof(kmalloc_fields) /
                                   sizeof(kmalloc_fields[0]),
                               alloc_needed, 2, &fmt_missing) ||
            !emit_event_macros(fp, prroot, "KFREE", "kmem/kfree",
                               kfree_fields,
                               sizeof(kfree_fields) / sizeof(kfree_fields[0]),
                               free_needed, 1, &fmt_missing) ||
            !emit_event_macros(fp, prroot, "CACHE_FREE",
                               "kmem/kmem_cache_free", cache_free_fields,
                               sizeof(cache_free_fields) /
                                   sizeof(cache_free_fields[0]),
                               free_needed, 1, &fmt_missing))
            fmt_missing = 1;
        if (fmt_missing && strict) {
            fprintf(stderr, "错误: format 缺少必需字段，无法保证 32 位/交叉"
                            "布局\n");
            fclose(fp);
            json_destroy(&prdoc);
            json_destroy(&pdoc);
            return 1;
        }
    }

    fprintf(fp, "\n#endif /* KMSCOPE_BUILD_FEATURES_H */\n");
    fclose(fp);

    fp = fopen(target_cmake, "w");
    if (!fp) {
        fprintf(stderr, "无法写入 %s\n", target_cmake);
        json_destroy(&prdoc);
        json_destroy(&pdoc);
        return 1;
    }
    fprintf(fp, "# 由 kmscope target gen 生成，不要手改。\n");
    fprintf(fp, "set(KMSCOPE_TARGET_NAME \"");
    json_escape(fp, name);
    fprintf(fp, "\" CACHE STRING \"\" FORCE)\n");
    fprintf(fp, "set(KMSCOPE_VMLINUX_H \"%s\" CACHE FILEPATH \"\" FORCE)\n",
            vmlinux_h);
    fprintf(fp, "set(KMSCOPE_BUILD_FEATURES_H \"%s\" CACHE FILEPATH \"\" "
                "FORCE)\n", features_h);
    fprintf(fp, "set(KMSCOPE_BPF_MCPU \"%s\" CACHE STRING \"\" FORCE)\n", mcpu);
    fprintf(fp, "set(KMSCOPE_TARGET_ARCH \"%s\" CACHE STRING \"\" FORCE)\n",
            tarch);
    fclose(fp);

    if (strcmp(mode, "cross") == 0) {
        const char *prefix = json_string(json_get(proot, "toolchain.prefix"),
                                         "");
        const char *sysroot = json_string(json_get(proot, "toolchain.sysroot"),
                                          "");
        const char *arch = json_string(json_member(proot, "arch"), "");

        fp = fopen(toolchain_cmake, "w");
        if (fp) {
            fprintf(fp, "set(CMAKE_SYSTEM_NAME Linux)\n");
            fprintf(fp, "set(CMAKE_SYSTEM_PROCESSOR \"%s\")\n", arch);
            fprintf(fp, "set(CMAKE_C_COMPILER \"%sgcc\")\n", prefix);
            if (sysroot[0])
                fprintf(fp, "set(CMAKE_SYSROOT \"%s\")\n", sysroot);
            fprintf(fp, "set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)\n");
            fprintf(fp, "set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)\n");
            fprintf(fp, "set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)\n");
            fclose(fp);
        }
    }

    fp = fopen(manifest, "w");
    if (fp) {
        fprintf(fp, "{\n  \"schema_version\": 1,\n  \"target\": \"");
        json_escape(fp, name);
        fprintf(fp, "\",\n  \"profile\": \"");
        json_escape(fp, profile);
        fprintf(fp, "\",\n  \"probe\": \"");
        json_escape(fp, prroot ? probe_path : "");
        fprintf(fp, "\",\n  \"kernel_input\": \"");
        json_escape(fp, input);
        fprintf(fp, "\",\n  \"kernel_input_kind\": \"%s\",\n", input_kind);
        fprintf(fp, "  \"features\": {\"word_size\": %d, \"ringbuf\": %s, "
                    "\"transport\": \"%s\", \"format_macros\": %s}\n}\n",
                word_size, ringbuf ? "true" : "false",
                ringbuf ? "ringbuf" : "perf",
                fmt_missing ? "false" : "true");
        fclose(fp);
    }

    give_to_sudo_user(out_dir);

    printf("已生成: %s\n", out_dir);
    printf("  能力宏: word=%d transport=%s sheaf=%d bulk=%d page_fail=%d\n",
           word_size, ringbuf ? "ringbuf" : "perf",
           symbols ? json_bool(json_member(symbols, "__kfree_rcu_sheaf"), 0)
                   : 0,
           symbols ? json_bool(json_member(symbols, "kmem_cache_free_bulk"), 0)
                   : 0,
           symbols &&
                   (json_bool(json_member(symbols,
                                          "__alloc_frozen_pages_noprof"), 0) ||
                    json_bool(json_member(symbols,
                                          "__alloc_pages_noprof"), 0) ||
                    json_bool(json_member(symbols, "__alloc_pages"), 0))
               ? 1
               : 0);
    printf("\n下一步构建:\n");
    if (strcmp(mode, "cross") == 0)
        printf("  cmake -S . -B %s -DCMAKE_TOOLCHAIN_FILE=%s "
               "-DKMSCOPE_TARGET_CMAKE=%s\n", build_dir, toolchain_cmake,
               target_cmake);
    else
        printf("  cmake -S . -B %s -DKMSCOPE_TARGET_CMAKE=%s\n", build_dir,
               target_cmake);
    printf("  cmake --build %s -j\n", build_dir);

    json_destroy(&prdoc);
    json_destroy(&pdoc);
    return 0;
}

/* ------------------------------------------------------------------ */
/* target build                                                        */
/* ------------------------------------------------------------------ */

static int cmd_build(int argc, char **argv)
{
    char profile[KM_TARGET_PATH_LEN] = "";
    char name[KM_TARGET_NAME_LEN] = "board";
    char build_dir[KM_TARGET_PATH_LEN] = "";
    char target_cmake[KM_TARGET_PATH_LEN];
    char toolchain[KM_TARGET_PATH_LEN];
    struct json_doc doc;
    const struct json_node *root;
    int i;
    int cross;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc)
            km_strlcpy(profile, argv[++i], sizeof(profile));
        else {
            fprintf(stderr, "用法: kmscope target build --profile P\n");
            return 2;
        }
    }
    if (!profile[0]) {
        fprintf(stderr, "错误: 缺少 --profile\n");
        return 2;
    }

    memset(&doc, 0, sizeof(doc));
    if (json_parse_file(&doc, profile) != 0) {
        fprintf(stderr, "无法读取 profile: %s\n", json_error(&doc));
        json_destroy(&doc);
        return 1;
    }
    root = json_root(&doc);
    km_strlcpy(name, json_string(json_member(root, "name"), "board"),
               sizeof(name));
    km_strlcpy(build_dir,
               json_string(json_member(root, "build_dir"), ""),
               sizeof(build_dir));
    if (!build_dir[0])
        snprintf(build_dir, sizeof(build_dir), "build-target/%s", name);
    cross = strcmp(json_string(json_member(root, "mode"), "native"),
                   "cross") == 0;
    snprintf(target_cmake, sizeof(target_cmake),
             "build/targets/%s/target.cmake", name);
    snprintf(toolchain, sizeof(toolchain), "build/targets/%s/toolchain.cmake",
             name);

    {
        char *args[10];
        int n = 0;

        args[n++] = "cmake";
        args[n++] = "-S";
        args[n++] = ".";
        args[n++] = "-B";
        args[n++] = build_dir;
        if (cross) {
            char buf[KM_TARGET_PATH_LEN + 32];

            snprintf(buf, sizeof(buf), "-DCMAKE_TOOLCHAIN_FILE=%s", toolchain);
            args[n++] = strdup(buf);
        }
        {
            char buf[KM_TARGET_PATH_LEN + 32];

            snprintf(buf, sizeof(buf), "-DKMSCOPE_TARGET_CMAKE=%s",
                     target_cmake);
            args[n++] = strdup(buf);
        }
        args[n] = NULL;
        if (run_wait(args) != 0) {
            fprintf(stderr, "cmake 配置失败\n");
            json_destroy(&doc);
            return 1;
        }
        for (n = 0; args[n]; n++)
            if (strncmp(args[n], "-D", 2) == 0)
                free(args[n]);
    }

    {
        char jobs[16];
        char *args[6];

        snprintf(jobs, sizeof(jobs), "%d",
                 (int)sysconf(_SC_NPROCESSORS_ONLN));
        args[0] = "cmake";
        args[1] = "--build";
        args[2] = build_dir;
        args[3] = "-j";
        args[4] = jobs;
        args[5] = NULL;
        if (run_wait(args) != 0) {
            fprintf(stderr, "编译失败\n");
            json_destroy(&doc);
            return 1;
        }
    }

    printf("构建完成: %s/kmscope\n", build_dir);
    json_destroy(&doc);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 入口                                                                */
/* ------------------------------------------------------------------ */

int cli_target(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "用法: kmscope target <config|probe|gen|build> [参数]\n"
                "  config  交互生成 profiles/<name>.json\n"
                "  probe   采集目标事实（需要 root 才能读 tracefs/kallsyms）\n"
                "  gen     生成 vmlinux.h / build_features.h / target.cmake\n"
                "  build   按 profile 调用 cmake 构建\n");
        return 2;
    }
    if (strcmp(argv[1], "config") == 0)
        return cmd_config(argc - 1, argv + 1);
    if (strcmp(argv[1], "probe") == 0)
        return cmd_probe(argc - 1, argv + 1);
    if (strcmp(argv[1], "gen") == 0)
        return cmd_gen(argc - 1, argv + 1);
    if (strcmp(argv[1], "build") == 0)
        return cmd_build(argc - 1, argv + 1);
    fprintf(stderr, "未知 target 子命令: %s\n", argv[1]);
    return 2;
}
