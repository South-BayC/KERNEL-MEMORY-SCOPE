"""会话兼容性检查：找出"历史会话里不存在、却用 0 兜底"的报告字段。

为什么要这个脚本
================
本项目在报告渲染里大量使用这样的写法：

    uint64_t n = json_uint(json_member(f, "total_allocated_bytes"), 0);

`json_uint(node, 0)` 在 `node == NULL`（字段不存在）时返回 0。
于是"旧会话没有这个字段"会被渲染成"这个值是 0"——
输出"分配 240 次，累计分配 0 字节"这种自相矛盾的数字。

这个错误已经复发过 4 次（series / count / window_growth / total_allocated_bytes）。
每次都是"哪一处报错就修哪一处"，因为缺少一个能自动发现同类问题的检查。

检查方法
========
1. 取历史基线：读 sessions/ 下**最早**那个会话的全部 JSON 文件，
   收集出现过的所有键名（扁平，不区分层级）。
2. 静态扫描报告代码，找出形如
       json_uint(json_member(X, "key"), 0)
       json_int(json_member(X, "key"), 0)
   （即用 0 兜底读取）的位置。
3. 若 `key` 不在历史基线里，说明它是后加的字段：
   旧会话没有它，用 0 兜底就会把"缺失"伪装成"零"。
4. 对这类 key，要求在源码里存在显式判空
   （`json_member(...)` 的返回值做过 `!= NULL` / `if (!x)` 检查），
   否则报告为**缺陷**。

局限（必须知道）
================
- 基线只能反映 sessions/ 里实际存在的会话。若基线会话太新
  （已经包含新字段），检查会漏报。所以优先选目录名最早的那个。
- 只覆盖 `json_uint/json_int/json_number` 的 0 兜底；
  `lookup_u64(...) == 0` 这种"取到才用"的写法本来就安全，不处理。
- 无法判断语义：某个字段即使历史存在，用 0 兜底也可能不合适
  （例如"数量"为 0 与"未记录"仍不同）。脚本只挡住最危险的一类。

用法
====
    python scripts/check_session_compat.py [会话目录]

不给会话目录时自动用 sessions/ 下目录名最早的一个。
找不到自动基线时视为“跳过”（退出码 0），干净仓库/首次构建不应因此失败；
显式指定的目录不存在才返回 2。
退出码：0 无缺陷或跳过；1 存在缺陷；2 显式指定的会话目录不存在。
"""
import json
import os
import re
import sys


def collect_keys(obj, keys):
    """递归收集 JSON 里所有对象键名。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(k)
            collect_keys(v, keys)
    elif isinstance(obj, list):
        for v in obj:
            collect_keys(v, keys)


def load_baseline(session_dir):
    """读一个会话目录下所有 JSON，返回键名集合。"""
    keys = set()
    files = sorted(os.listdir(session_dir))
    loaded = 0
    for name in files:
        if not name.endswith('.json'):
            continue
        path = os.path.join(session_dir, name)
        try:
            with open(path, encoding='utf-8') as fp:
                collect_keys(json.load(fp), keys)
            loaded += 1
        except (OSError, ValueError):
            continue
    return keys, loaded


def find_baseline_session(root='sessions'):
    """选目录名最早的有效会话（必须含 meta.json 与 ledger.json）。"""
    if not os.path.isdir(root):
        return None
    candidates = []
    for name in sorted(os.listdir(root)):
        d = os.path.join(root, name)
        if not os.path.isdir(d):
            continue
        # 与 integration_test.sh 的 list_sessions 保持同一判据
        if not os.path.isfile(os.path.join(d, 'meta.json')):
            continue
        if not os.path.isfile(os.path.join(d, 'ledger.json')):
            continue
        candidates.append(d)
    return candidates[0] if candidates else None


# 用 0 兜底读取：json_uint(json_member(X, "key"), 0) / json_int(...)
READ0_RE = re.compile(
    r'json_(?:u?int|number)\s*\(\s*json_member\s*\(\s*\w+\s*,\s*"(\w+)"\s*\)'
    r'\s*,\s*0(?:\.0)?\s*\)')


def has_null_guard(text, key):
    """该 key 是否在源码里有显式判空。

    接受四种写法：
        json_member(x, "key") != NULL
        const struct json_node *n = json_member(x, "key");  ... n != NULL / !n / n ? ...
        int has = json_bool_lenient(json_member(x, "has_<key 前缀>"), 0);
        （例如 cma_total_kb 由 has_cma_total 保护——这是采集侧定义的
          "有值/无值"布尔量，比判空更精确，因为它能表达"字段存在但无意义"）
    """
    if re.search(r'json_member\s*\([^)]*"%s"\s*\)\s*!=\s*NULL' % re.escape(key),
                 text):
        return True

    # 赋给变量后判空
    m = re.search(r'(\w+)\s*=\s*json_member\s*\(\s*\w+\s*,\s*"%s"\s*\)'
                  % re.escape(key), text)
    if m:
        var = m.group(1)
        if (re.search(r'%s\s*!=\s*NULL' % re.escape(var), text) or
                re.search(r'!\s*%s\b' % re.escape(var), text) or
                re.search(r'%s\s*\?\s*' % re.escape(var), text)):
            return True

    # 由同族 has_* 布尔量保护：cma_total_kb <- has_cma_total
    # 采集侧用 has_* 表达"该值是否可解释"，缺失时 has_*=false 就不会打印数值。
    for prefix in ('cma_total_kb', 'cma_free_kb'):
        if key == prefix:
            guard = 'has_' + prefix[:-3]  # cma_total_kb -> has_cma_total
            if re.search(r'json_bool_lenient\s*\(\s*json_member\s*\(\s*\w+\s*,'
                         r'\s*"%s"' % re.escape(guard), text):
                return True

    return False


def main():
    explicit = len(sys.argv) > 1
    session = sys.argv[1] if explicit else find_baseline_session()
    if not session or not os.path.isdir(session):
        if explicit:
            print('错误: 指定的会话目录不存在: %s' % session)
            return 2
        # 干净仓库（尚未产生任何会话）不是缺陷：跳过而不是 FAIL。
        print('跳过: sessions/ 下没有历史会话，无法做跨版本字段兼容校验')
        print('      （产生一次采集后重跑本检查即可）')
        return 0

    keys, loaded = load_baseline(session)
    print('历史基线会话: %s' % session)
    print('  读取 %d 个 JSON 文件，收集到 %d 个键名' % (loaded, len(keys)))
    print()

    targets = ['src/cli/cli_report.c']
    defects = []
    checked = 0

    for path in targets:
        if not os.path.isfile(path):
            continue
        text = open(path, encoding='utf-8').read()
        for m in READ0_RE.finditer(text):
            key = m.group(1)
            checked += 1
            if key in keys:
                continue  # 历史会话有这个字段，0 兜底不算缺陷
            if has_null_guard(text, key):
                continue  # 已显式判空，安全
            line = text.count('\n', 0, m.start()) + 1
            defects.append((path, line, key))

    print('检查 %d 处 0 兜底读取' % checked)
    print()

    if not defects:
        print('结果: 无缺陷')
        print('  （所有用 0 兜底的字段都在历史会话中存在，或已显式判空）')
        return 0

    print('结果: 发现 %d 处缺陷' % len(defects))
    print()
    print('以下字段在历史会话中不存在，却用 0 兜底——会把"未记录"渲染成"0"：')
    print()
    for path, line, key in defects:
        print('  %s:%d  "%s"' % (path, line, key))
    print()
    print('修法（二选一）：')
    print('  1. 取节点后判空，缺失时输出「未记录」而不是 0：')
    print('       const struct json_node *n = json_member(x, "key");')
    print('       if (!n) printf("未记录（旧版本会话）");')
    print('  2. 若该字段对本次输出无关，删掉这一处读取。')
    return 1


if __name__ == '__main__':
    sys.exit(main())
