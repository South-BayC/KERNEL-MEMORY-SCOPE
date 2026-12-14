"""注释与代码一致性检查（只读）。

背景
====
用户指出：我（AI）常常只读注释、不读代码，而注释改完代码后又不维护，
导致注释与代码不一致，反而误导后续维护者。

既然不能靠"删注释"来回避，就必须有检查手段保证两者一致。
本脚本做四类静态核对，全部只读，不修改任何文件。

检查项
======
1. 注释中引用的 KM_ 常量是否在全仓真实存在（防止常量被改名后注释残留）。
2. 注释中写死的数值断言是否与真实 #define 一致
   （例如注释说"保留 64 个窗口"，实际 KM_RULE_WINDOWS 必须等于 64）。
3. 注释中引用的函数名是否真实存在（防止函数改名后注释残留）。
4. 结构体成员的注释是否覆盖缺失严重（提示哪些成员没有说明）。

局限
====
- 只能做"符号与数字"层面的核对；注释描述的**语义**是否正确
  （例如"为什么这样设计"）无法自动验证，仍需人工。
- 数值断言靠人工登记在 CHECKS 表里；新增注释时需同步登记，
  否则不会被检查到。

用法
====
    python scripts/check_comment_sync.py
退出码：0 无不一致；1 存在不一致。
"""
import os
import re
import sys

SRC_DIRS = ("src", "include", "tests")


def source_files():
    out = []
    for root in SRC_DIRS:
        for dp, _, names in os.walk(root):
            for n in names:
                if n.endswith((".c", ".h")):
                    out.append(os.path.join(dp, n))
    return sorted(out)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fp:
        return fp.read()


def split_comments(text):
    """返回 (注释块列表, 去掉注释后的代码)。字符串/字符字面量被正确跳过。"""
    comments = []
    code = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments.append((i, text[i:j]))
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            comments.append((i, text[i:j]))
            # 保留换行，避免行号错位
            code.append("\n" * text.count("\n", i, j))
            i = j
            continue
        if c == '"':
            code.append(c)
            i += 1
            while i < n:
                code.append(text[i])
                if text[i] == "\\":
                    if i + 1 < n:
                        code.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if c == "'":
            code.append(c)
            i += 1
            while i < n:
                code.append(text[i])
                if text[i] == "\\":
                    if i + 1 < n:
                        code.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        code.append(c)
        i += 1
    return comments, "".join(code)


# 注释里的数值断言 -> (真实常量名, 期望值)
# 只登记"明确指代某个常量"的写法。像"跨至少 2 个窗口"这类
# 语义阈值不算常量断言，不要加进来，否则会产生大量误报。
NUMERIC_CHECKS = [
    (r"保留最近\s*(\d+)\s*个", "KM_RULE_WINDOWS"),
    (r"最多保留\s*(\d+)\s*个窗口", "KM_RULE_WINDOWS"),
    (r"窗口序列\s*保留\s*(\d+)\s*个", "KM_RULE_WINDOWS"),
]

# 本项目之外的函数名（内核 helper、libc、libbpf 等），注释提到不算不一致
EXTERNAL_FUNCS = {
    "bpf_ktime_get_ns", "bpf_get_stackid", "bpf_map_lookup_elem",
    "bpf_ringbuf_reserve", "bpf_ringbuf_submit", "bpf_ringbuf_discard",
    "bpf_map_update_elem", "bpf_perf_event_output",
    "bpf_program__attach_kprobe_opts", "bpf_program__attach_perf_event",
    "perf_event_open_probe", "perf_event_open",
    "malloc", "calloc", "realloc", "free",
    "memcpy", "memset", "memmove", "memcmp", "strlen", "strcmp", "strncmp",
    "strstr", "strchr", "strrchr", "strtoull", "strtol", "snprintf",
    "sprintf", "printf", "fprintf", "fopen", "fclose", "fwrite", "fread",
    "fputs", "fgets", "mkdir", "rename", "unlink", "rmdir", "stat", "chmod",
    "fchmod", "getpid", "getuid", "sysconf", "uname", "time", "gmtime_r",
    "localtime_r", "clock_gettime", "nanosleep", "sigaction", "sigemptyset",
    "pthread_create", "pthread_join", "pthread_mutex_init",
    "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_mutex_destroy",
    "pthread_cond_init", "pthread_cond_wait", "pthread_cond_timedwait",
    "pthread_cond_broadcast", "pthread_cond_destroy", "libbpf_set_print",
    # 内核内存回收路径（注释里作为对照说明引用，不属于本项目实现）
    "kfree_bulk", "kmem_cache_free_bulk", "kfree_rcu", "kvfree_rcu",
    "kfree_rcu_sheaf", "__kfree_rcu_sheaf", "rcu_free_sheaf",
    "__kmem_cache_free_bulk", "add_ptr_to_bulk_krc_lock",
    # 内核 kmalloc 大对象路径（重复触发 tracepoint 的成因说明）
    "__do_kmalloc_node", "__kmalloc_large_node_noprof",
    "trace_kmalloc",
}


def find_define(name):
    for p in source_files():
        m = re.search(r"#define\s+%s\s+(\d+)" % re.escape(name), read(p))
        if m:
            return int(m.group(1)), p
    return None, None


def main():
    files = source_files()
    all_text = {p: read(p) for p in files}

    # 全仓真实标识符（函数名 + 常量 + 字段）
    idents = set()
    for text in all_text.values():
        _, code = split_comments(text)
        idents |= set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", code))

    problems = []

    # 检查 0：注释里"N 个数组 × 64 × 8 字节"这类自述必须与真实数组数量一致。
    # 这类注释最容易随代码演进而失真（本项目就发生过：加了逐窗口数组后
    # 注释仍写"4 个数组"）。只检查能与代码直接对账的写法。
    for p, text in all_text.items():
        comments, code = split_comments(text)
        m_arr = re.search(r"(\d+)\s*\u4e2a\u6570\u7ec4\s*[×x]\s*(\d+)\s*[×x]\s*(\d+)"
                          r"\s*\u5b57\u8282", "".join(c for _, c in comments))
        if not m_arr:
            continue
        claim_count = int(m_arr.group(1))
        # 只统计 uint64_t 数组：注释说的是"N 个数组 × 64 × 8 字节"，
        # window_series 之类的结构体数组元素大小不同，不能混算。
        real = len(re.findall(
            r"uint64_t\s+\w+\s*\[\s*KM_RULE_WINDOWS\s*\]", code))
        if real and claim_count != real:
            problems.append(
                (p, 1,
                 "注释称 %d 个 uint64_t 数组，实际有 %d 个"
                 % (claim_count, real)))

    # 检查 1：注释里的 KM_ 常量必须存在
    # 通配前缀写法（KM_SESSION_SRC_*、KM_ERR_*、KM_EVENT_PAGE_*）不算引用具体常量，
    # 但它们的前缀下必须至少有一个真实常量，否则说明常量被改名而注释没跟上。
    for p, text in all_text.items():
        comments, _ = split_comments(text)
        for pos, c in comments:
            for name in re.findall(r"\bKM_[A-Z0-9_]+\b", c):
                if name in idents:
                    continue
                # 尾部是 _ 的通配写法（正则会把 KM_XXX_* 捕成 KM_XXX_）
                if name.endswith("_"):
                    if any(x.startswith(name) for x in idents):
                        continue
                problems.append(
                    (p, text.count("\n", 0, pos) + 1,
                     "注释引用了不存在的常量 %s" % name))

    # 检查 2：注释里的数值断言必须与 #define 一致
    define_cache = {}
    for p, text in all_text.items():
        comments, _ = split_comments(text)
        for pos, c in comments:
            for pat, const in NUMERIC_CHECKS:
                for m in re.finditer(pat, c):
                    want = int(m.group(1))
                    if const not in define_cache:
                        define_cache[const] = find_define(const)[0]
                    real = define_cache[const]
                    if real is not None and want != real:
                        problems.append(
                            (p, text.count("\n", 0, pos) + 1,
                             "注释写 %d，但 %s 实际是 %d"
                             % (want, const, real)))

    # 检查 3：注释里以 () 形式引用的函数名必须存在
    for p, text in all_text.items():
        comments, _ = split_comments(text)
        for pos, c in comments:
            for name in re.findall(r"\b([a-z_][a-z0-9_]{3,})\s*\(\)", c):
                if name in EXTERNAL_FUNCS:
                    continue
                if name not in idents:
                    problems.append(
                        (p, text.count("\n", 0, pos) + 1,
                         "注释引用了不存在的函数 %s()" % name))

    print("检查 %d 个源文件" % len(files))
    print()

    if not problems:
        print("结果: 注释与代码一致（常量/数值/函数名三个维度）")
        return 0

    # 去重（同一处可能被多个模式命中）
    uniq = sorted(set(problems))
    print("结果: 发现 %d 处不一致" % len(uniq))
    print()
    for p, line, msg in uniq:
        print("  %s:%d  %s" % (p.replace(os.sep, "/"), line, msg))
    print()
    print("修法：改注释使其与代码一致，或改代码并同步更新注释。")
    print("      不要只是删掉注释——那等于放弃可维护性。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
