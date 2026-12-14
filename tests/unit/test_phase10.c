/*
 * test_phase10.c - 阶段 10 单元测试：会话持久化
 *
 * 设计依据：设计文档 V1.1 §18.3（会话内容）、§17.3（错误处理）
 *
 * 为什么必须测
 * ==========
 * 会话文件是"事后追溯"的唯一依据。它一旦写坏，整场采集的价值就归零：
 *   - 半截 JSON 会让 report 解析失败
 *   - 目录不可写时若不报错，使用者会以为数据已保存
 *   - 路径穿越（name 含 ../）可能写到会话目录之外
 *
 * 因此重点验证：原子写、失败可见、路径安全、读写往返一致。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"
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

#define CHECK_EQ_U64(a, b, msg)                                       \
    do {                                                              \
        uint64_t _a = (uint64_t)(a);                                  \
        uint64_t _b = (uint64_t)(b);                                  \
        g_checks++;                                                   \
        if (_a != _b) {                                               \
            g_failures++;                                             \
            fprintf(stderr, "  [失败] %s: 期望 %llu，实际 %llu "      \
                    "(%s:%d)\n", msg,                                 \
                    (unsigned long long)_b, (unsigned long long)_a,   \
                    __FILE__, __LINE__);                              \
        }                                                             \
    } while (0)

/* 测试用临时根目录（每个测试独立，避免相互干扰） */
static void make_temp_root(char *out, size_t outlen)
{
    snprintf(out, outlen, "/tmp/kmscope_session_%d", (int)getpid());
}

/* 递归删除测试目录（仅用于测试清理，不是产品代码） */
static void remove_tree(const char *path)
{
    char cmd[600];

    /* 测试专用：路径固定可控，且只在 /tmp 下 */
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) {
        /* 清理失败不影响测试结论，只是留下临时文件 */
    }
}

/* ------------------------------------------------------------------ */

static void test_create_and_meta(void)
{
    char root[256];
    struct km_session *s = NULL;
    char err[256];
    const char *path;
    char *content;

    printf("会话：创建目录并写 meta.json\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    CHECK(session_create(root, &s, err, sizeof(err)) == 0, "创建会话");
    CHECK(s != NULL, "句柄非空");

    if (!s) {
        remove_tree(root);
        return;
    }

    /* 会话 ID 必须非空且长度合理 */
    CHECK(strlen(session_id(s)) > 10, "会话 ID 非空");

    /* 目录必须真的存在 */
    path = session_path(s);
    CHECK(strlen(path) > strlen(root), "会话目录在根目录之下");

    /* meta.json 必须已写出（create 阶段立即落盘） */
    {
        char metapath[600];
        FILE *fp;

        snprintf(metapath, sizeof(metapath), "%s/meta.json", path);
        fp = fopen(metapath, "rb");
        CHECK(fp != NULL, "meta.json 已创建");
        if (fp)
            fclose(fp);
    }

    /* 填写元数据后 finish，再读回核对 */
    {
        struct session_meta *m = session_meta_mutable(s);

        CHECK(m != NULL, "可取元数据");
        if (m) {
            km_strlcpy(m->kernel_release, "7.0.0-test",
                       sizeof(m->kernel_release));
            km_strlcpy(m->arch, "x86_64", sizeof(m->arch));
            km_strlcpy(m->hostname, "testhost", sizeof(m->hostname));
            m->cpu_count = 6;
            m->page_size = 4096;
            m->duration_seconds = 12.5;
            m->data_sources = KM_SESSION_SRC_HEAP | KM_SESSION_SRC_BUDDY;

            /* §11.3：指纹算法与版本必须随会话保存 */
            km_strlcpy(m->fingerprint_algorithm, "test_algo",
                       sizeof(m->fingerprint_algorithm));
            m->fingerprint_algorithm_version = 7;
            m->stack_max_depth = 24;
            km_strlcpy(m->symbol_source, "kallsyms",
                       sizeof(m->symbol_source));
        }
    }

    CHECK(session_finish(s) == 0, "finish 成功");
    CHECK_EQ_U64(session_write_failures(s), 0, "无写入失败");

    path = session_path(s); /* 指向内部缓冲，finish 后仍有效 */

    {
        struct km_session_reader *r = NULL;
        const struct session_meta *rm;

        CHECK(session_reader_open(path, &r, err, sizeof(err)) == 0,
              "可重新打开会话");
        rm = session_reader_meta(r);
        CHECK(rm != NULL, "读到元数据");
        if (rm) {
            CHECK(strcmp(rm->kernel_release, "7.0.0-test") == 0,
                  "内核版本往返一致");
            CHECK(strcmp(rm->arch, "x86_64") == 0, "架构往返一致");
            CHECK_EQ_U64(rm->cpu_count, 6, "CPU 数往返一致");
            CHECK_EQ_U64(rm->page_size, 4096, "页大小往返一致");
            CHECK(rm->schema_version == KMSCOPE_SCHEMA_VERSION,
                  "schema 版本一致");
            CHECK(rm->finished_at_utc[0] != '\0', "结束时间已填写");
            /*
             * 观测时长与数据源位标志的往返。
             *
             * 这两项曾被 reader 漏读，导致 report 把一份正常会话显示成
             * "观测时长 0.00 秒、没有任何数据源"——报告类工具最不该出现的
             * 静默错误，因此必须有回归断言。
             */
            CHECK(rm->duration_seconds > 12.4 && rm->duration_seconds < 12.6,
                  "观测时长往返一致（不被截成整数）");
            CHECK_EQ_U64(rm->data_sources,
                         KM_SESSION_SRC_HEAP | KM_SESSION_SRC_BUDDY,
                         "数据源位标志往返一致");

            /*
             * 指纹算法版本往返。
             *
             * 为什么必须测：这三个值是跨会话比较的"可比性前提"。
             * 若 reader 漏读，diff 会拿空字符串去比较，
             * 得出"算法相同"的错误结论。
             */
            CHECK(strcmp(rm->fingerprint_algorithm, "test_algo") == 0,
                  "指纹算法往返一致");
            CHECK_EQ_U64(rm->fingerprint_algorithm_version, 7,
                         "指纹算法版本往返一致");
            CHECK_EQ_U64(rm->stack_max_depth, 24, "栈深度上限往返一致");
            CHECK(strcmp(rm->symbol_source, "kallsyms") == 0,
                  "符号来源往返一致");
        }
        session_reader_close(r);
    }

    /* 读一个不存在的文件必须返回 NULL */
    {
        struct km_session_reader *r = NULL;

        if (session_reader_open(path, &r, err, sizeof(err)) == 0) {
            content = session_reader_read_file(r, "nonexistent.json", NULL);
            CHECK(content == NULL, "不存在的文件返回 NULL");
            session_reader_close(r);
        }
    }

    session_close(s);
    remove_tree(root);
}

static void test_write_read_json(void)
{
    char root[256];
    struct km_session *s = NULL;
    char err[256];
    char body[256];
    char *back;
    size_t back_len = 0;

    printf("会话：写 JSON 文件并原样读回\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    if (session_create(root, &s, err, sizeof(err)) != 0 || !s) {
        CHECK(0, "创建会话失败");
        remove_tree(root);
        return;
    }

    snprintf(body, sizeof(body), "{\"value\": 42, \"name\": \"测试\"}");

    CHECK(session_write_json(s, "stats.json", body) == 0, "写入 stats.json");
    CHECK(session_finish(s) == 0, "finish 成功");

    {
        struct km_session_reader *r = NULL;

        if (session_reader_open(session_path(s), &r, err, sizeof(err)) == 0) {
            back = session_reader_read_file(r, "stats.json", &back_len);
            CHECK(back != NULL, "读回 stats.json");
            if (back) {
                CHECK(back_len == strlen(body), "长度一致");
                CHECK(strcmp(back, body) == 0, "内容完全一致（含中文）");
                free(back);
            }
            session_reader_close(r);
        } else {
            CHECK(0, "无法打开会话");
        }
    }

    session_close(s);
    remove_tree(root);
}

static void test_path_traversal_rejected(void)
{
    char root[256];
    struct km_session *s = NULL;
    char err[256];

    printf("会话：拒绝路径穿越的文件名\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    if (session_create(root, &s, err, sizeof(err)) != 0 || !s) {
        CHECK(0, "创建会话失败");
        remove_tree(root);
        return;
    }

    /*
     * 这些名字都必须被拒绝。若某个通过，就可能写到会话目录之外，
     * 甚至覆盖系统文件——这是安全边界，不能只看"正常用法不会这样"。
     */
    {
        static const char *bad[] = {
            "../escape.json",
            "../../etc/passwd",
            "sub/dir.json",
            ".hidden",
            "",
            "with space.json",
            "semi;colon.json",
        };
        size_t i;

        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            uint64_t before = session_write_failures(s);
            int rc = session_write_json(s, bad[i], "{}");

            CHECK(rc != 0, "拒绝非法文件名");
            CHECK(session_write_failures(s) > before,
                  "非法文件名计入失败计数");
        }
    }

    /* 合法名字必须能写 */
    CHECK(session_write_json(s, "ok_name-1.json", "{}") == 0,
          "接受合法文件名");

    /*
     * 失败计数非 0 时 finish 必须返回失败，
     * 不能因为"文件都写完了"就报成功——那会让使用者以为数据完整。
     */
    CHECK(session_finish(s) != 0, "存在写入失败时 finish 返回非 0");

    session_close(s);
    remove_tree(root);
}

static void test_no_half_written_file(void)
{
    char root[256];
    struct km_session *s = NULL;
    char err[256];
    char big[4096];

    printf("会话：写入采用原子替换（不留半截文件）\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    if (session_create(root, &s, err, sizeof(err)) != 0 || !s) {
        CHECK(0, "创建会话失败");
        remove_tree(root);
        return;
    }

    memset(big, 'x', sizeof(big) - 1);
    big[0] = '{';
    big[1] = '"';
    big[2] = 'k';
    big[3] = '"';
    big[4] = ':';
    big[5] = '1';
    big[6] = '}';
    big[sizeof(big) - 1] = '\0';

    CHECK(session_write_json(s, "big.json", big) == 0, "写入大文件");

    /*
     * 关键：目录下不应残留 .tmp 文件。
     * 若 rename 失败或未执行，.tmp 会留在目录里，
     * 而 report 可能会误读它。
     */
    {
        char cmd[700];
        char listing[8192] = "";
        FILE *fp;
        size_t got;

        snprintf(cmd, sizeof(cmd), "ls -1 '%s' 2>/dev/null",
                 session_path(s));
        fp = popen(cmd, "r");
        CHECK(fp != NULL, "可列举目录");
        if (fp) {
            got = fread(listing, 1, sizeof(listing) - 1, fp);
            listing[got] = '\0';
            pclose(fp);

            CHECK(strstr(listing, ".tmp") == NULL, "无残留 .tmp 文件");
            CHECK(strstr(listing, "big.json") != NULL, "目标文件存在");
        }
    }

    session_finish(s);
    session_close(s);
    remove_tree(root);
}

static void test_unwritable_dir(void)
{
    char err[256];
    struct km_session *s = NULL;

    printf("会话：不可写目录必须报错（不静默）\n");

    /*
     * /proc 下不可能创建目录。若这里返回成功，
     * 说明我们的错误检查是坏的，使用者会在数据丢失后才发觉。
     */
    CHECK(session_create("/proc/kmscope_cannot_create", &s, err,
                         sizeof(err)) != 0,
          "不可写目录返回失败");
    CHECK(s == NULL, "失败时不返回句柄");
    CHECK(err[0] != '\0', "给出错误描述");

    if (s)
        session_close(s);
}

static void test_reader_errors(void)
{
    char err[256];
    struct km_session_reader *r = NULL;
    char root[256];

    printf("会话：读取不存在的会话\n");

    CHECK(session_reader_open("/nonexistent_kmscope_session", &r, err,
                              sizeof(err)) != 0,
          "不存在的目录返回失败");
    CHECK(r == NULL, "不返回句柄");
    CHECK(err[0] != '\0', "给出错误描述");

    /*
     * 一个不含 meta.json 的普通目录
     */
    make_temp_root(root, sizeof(root));
    remove_tree(root);
    CHECK(km_mkdir_p(root) == 0, "创建空目录");

    CHECK(session_reader_open(root, &r, err, sizeof(err)) != 0,
          "缺少 meta.json 返回失败");
    CHECK(r == NULL, "不返回句柄");

    remove_tree(root);
}

static void test_sources_text(void)
{
    char buf[128];

    printf("会话：数据源标志的文本化\n");

    session_sources_text(KM_SESSION_SRC_HEAP, buf, sizeof(buf));
    CHECK(strcmp(buf, "heap") == 0, "仅 heap");

    session_sources_text(KM_SESSION_SRC_HEAP | KM_SESSION_SRC_BUDDY, buf,
                         sizeof(buf));
    CHECK(strcmp(buf, "heap+buddy") == 0, "heap+buddy");

    session_sources_text(KM_SESSION_SRC_HEAP | KM_SESSION_SRC_BUDDY |
                             KM_SESSION_SRC_STACKS | KM_SESSION_SRC_CACHE_FREE,
                         buf, sizeof(buf));
    CHECK(strcmp(buf, "heap+buddy+stacks+cache_free") == 0, "全部");

    session_sources_text(KM_SESSION_SRC_CACHE_FREE | KM_SESSION_SRC_BULK_FREE,
                         buf, sizeof(buf));
    CHECK(strcmp(buf, "cache_free+bulk_free") == 0, "bulk_free 可文本化");

    session_sources_text(0, buf, sizeof(buf));
    CHECK(strcmp(buf, "none") == 0, "无数据源写 none 而非空串");
}

static void test_session_id_uniqueness(void)
{
    char ids[200][KM_SESSION_ID_LEN];
    int i;
    int all_unique = 1;
    int all_len_ok = 1;

    printf("会话：ID 生成\n");

    CHECK(session_generate_id(ids[0], sizeof(ids[0])) == 0, "生成 ID 成功");
    CHECK(strlen(ids[0]) > 10, "ID 长度合理");

    /*
     * 连续生成 200 次全部唯一。
     *
     * 这是针对一个真实 Bug 的回归测试：
     * 早期实现取 (tv_nsec / 1000000) % 1000，即只保留毫秒。
     * 同一进程在同一毫秒内连续调用会生成完全相同的 ID
     * （秒相同 + 毫秒相同 + pid 相同），短时间连续开两个会话
     * 就会写进同一个目录。
     *
     * 只测"两次不同"是不够的——那是概率测试，快机器上可能碰巧通过。
     * 循环 200 次才能在每次运行中稳定复现该问题。
     */
    for (i = 1; i < 200; i++) {
        if (session_generate_id(ids[i], sizeof(ids[i])) != 0) {
            all_unique = 0;
            break;
        }
        if (strlen(ids[i]) <= 10)
            all_len_ok = 0;
    }

    CHECK(all_len_ok, "200 个 ID 长度全部合理");

    if (i == 200) {
        int j;
        int k;

        for (j = 0; j < 200 && all_unique; j++) {
            for (k = j + 1; k < 200; k++) {
                if (strcmp(ids[j], ids[k]) == 0) {
                    fprintf(stderr, "  [定位] 第 %d 与第 %d 个 ID 相同: %s\n",
                            j, k, ids[j]);
                    all_unique = 0;
                    break;
                }
            }
        }
    }

    CHECK(all_unique, "连续生成 200 个 ID 全部唯一");

    /* 缓冲区太小必须失败而不是越界 */
    {
        char small[16];

        CHECK(session_generate_id(small, sizeof(small)) != 0,
              "缓冲区过小返回失败");
    }
}

static void test_session_create_twice(void)
{
    char root[256];
    struct km_session *a = NULL;
    struct km_session *b = NULL;
    char err[256];
    char path_a[KM_SESSION_PATH_LEN];
    char path_b[KM_SESSION_PATH_LEN];

    printf("会话：同一进程连续创建两个会话\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    err[0] = '\0';
    CHECK(session_create(root, &a, err, sizeof(err)) == 0, "第一个会话创建成功");
    CHECK(session_create(root, &b, err, sizeof(err)) == 0, "第二个会话创建成功");

    if (a && b) {
        km_strlcpy(path_a, session_path(a), sizeof(path_a));
        km_strlcpy(path_b, session_path(b), sizeof(path_b));

        CHECK(strcmp(path_a, path_b) != 0, "两个会话目录不同");

        /*
         * 目录名与 meta.json 里的 session_id 必须一致。
         * 若目录带 -1 后缀而 session_id 没跟着改，
         * 使用者拿 session_id 去找目录就会找不到。
         */
        {
            const char *base_a = strrchr(path_a, '/');
            const char *base_b = strrchr(path_b, '/');

            base_a = base_a ? base_a + 1 : path_a;
            base_b = base_b ? base_b + 1 : path_b;

            CHECK(strcmp(base_a, session_id(a)) == 0,
                  "第一个会话目录名与 session_id 一致");
            CHECK(strcmp(base_b, session_id(b)) == 0,
                  "第二个会话目录名与 session_id 一致");
        }

        /* 两个目录都必须真实存在且各自有 meta.json */
        {
            char mf[KM_SESSION_PATH_LEN + 32];
            FILE *fp;

            snprintf(mf, sizeof(mf), "%s/meta.json", path_a);
            fp = fopen(mf, "rb");
            CHECK(fp != NULL, "第一个会话的 meta.json 存在");
            if (fp)
                fclose(fp);

            snprintf(mf, sizeof(mf), "%s/meta.json", path_b);
            fp = fopen(mf, "rb");
            CHECK(fp != NULL, "第二个会话的 meta.json 存在");
            if (fp)
                fclose(fp);
        }
    }

    session_close(a);
    session_close(b);
    remove_tree(root);
}

static void test_mkdir_p(void)
{
    char root[256];
    char deep[512];

    printf("会话：递归创建目录\n");

    make_temp_root(root, sizeof(root));
    remove_tree(root);

    snprintf(deep, sizeof(deep), "%s/a/b/c", root);

    CHECK(km_mkdir_p(deep) == 0, "创建多层目录");
    CHECK(km_path_exists(deep) == KM_PATH_EXISTS, "最深目录存在");

    /* 重复创建必须成功（幂等） */
    CHECK(km_mkdir_p(deep) == 0, "重复创建幂等");

    remove_tree(root);
}

int main(void)
{
    printf("KERNEL-MEMORY-SCOPE 阶段 10 单元测试（会话持久化）\n");
    printf("=================================================\n\n");

    test_create_and_meta();
    test_write_read_json();
    test_path_traversal_rejected();
    test_no_half_written_file();
    test_unwritable_dir();
    test_reader_errors();
    test_sources_text();
    test_session_id_uniqueness();
    test_session_create_twice();
    test_mkdir_p();

    printf("\n-------------------------------------------------\n");
    printf("检查项: %d，失败: %d\n", g_checks, g_failures);

    if (g_failures == 0) {
        printf("结果: 全部通过\n");
        return 0;
    }

    printf("结果: 存在失败项\n");
    return 1;
}
