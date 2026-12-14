"""静态一致性检查：核对结构体字段引用、结构体重复成员、括号配平。

为什么需要它：这份代码在 Windows 侧编写，没有 gcc 可编译。
字段名拼错（如 r->delta_ratio 写成 r->delata_ratio）在编译期才会暴露，
所以用脚本做一轮交叉核对，把明显的笔误提前挡掉。

**教训（已固化为检查项）**：曾经因为 `struct run_ctx` 里 `w_end_ns`
声明了两次导致编译失败（duplicate member）。当时的脚本只查"字段是否存在"，
对重复声明完全隐形。现在增加了 `结构体重复成员` 检查。
但要注意：这个脚本仍然抓不到**函数体内同作用域变量重复声明**、
类型不匹配、函数签名不一致——那些只能靠 gcc。
"""
import glob
import re
import sys

HEADERS = {
    'report_context': 'include/report_json.h',
    'report_fingerprint_entry': 'include/report_json.h',
    'buddy_risk_report': 'include/buddy_analyzer.h',
    'buddy_frame': 'include/buddy_analyzer.h',
    'buddy_series': 'include/buddy_analyzer.h',
    'buddy_zone_sample': 'include/buddy_analyzer.h',
    'window_series': 'include/report_json.h',
    'pti_ge4_summary': 'include/pagetypeinfo.h',
    'pti_ge4_zone': 'include/pagetypeinfo.h',
    'collector_stats': 'include/collector.h',
    'km_ledger_stats': 'include/ledger.h',
    'rule_finding': 'include/rule_engine.h',
    'rule_set': 'include/rule_engine.h',
    'quality_report': 'include/quality.h',
    'perf_cpu': 'include/perf.h',
    'perf_mem': 'include/perf.h',
    'perf_latency': 'include/perf.h',
}


def fields_of(struct_name):
    path = HEADERS.get(struct_name)
    if not path:
        return None
    text = open(path, encoding='utf-8').read()
    # 允许 struct tag 与 { 之间有空白/换行
    m = re.search(r'struct\s+%s\s*\{(.*?)\n\};' % struct_name, text, re.S)
    if not m:
        return None
    body = m.group(1)
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
    names = set(re.findall(r'^\s*(?:const\s+)?\w[\w\s\*]*?\b(\w+)\s*(?:\[[^\]]*\])?\s*;',
                           body, re.M))
    names |= set(re.findall(r'(\w+)\s*\[', body))
    # 匿名 enum/struct 的字段写在 } 之后，如 "} total_trend;"
    names |= set(re.findall(r'\}\s*(\w+)\s*;', body))
    return names


print('=== 结构体定义解析 ===')
cache = {}
for sname in HEADERS:
    fs = fields_of(sname)
    cache[sname] = fs
    print('  %-26s %s' % (sname, ('%d 个字段' % len(fs)) if fs else '[未解析到]'))

print()
print('=== 引用核对 ===')


def check(label, file, pattern, sname):
    text = open(file, encoding='utf-8').read()
    used = set(re.findall(pattern, text))
    fs = cache.get(sname)
    if not fs:
        print('  %-30s [跳过] 结构体未解析' % label)
        return 0
    miss = sorted(x for x in used if x not in fs)
    print('  %-30s 引用 %2d，缺失: %s' % (label, len(used),
                                          miss if miss else '无'))
    return len(miss)


bad = 0
bad += check('report_json: c->', 'src/report/report_json.c', r'\bc->(\w+)',
             'report_context')
bad += check('report_json: r->', 'src/report/report_json.c', r'\br->(\w+)',
             'buddy_risk_report')
# s-> 在本文件里既是 collector_stats（render_stats）、buddy_series（帧渲染），
# 又是 pti_ge4_summary（迁移类型首末汇总）
rj_text = open('src/report/report_json.c', encoding='utf-8').read()
s_union = ((cache.get('collector_stats') or set())
           | (cache.get('buddy_series') or set())
           | (cache.get('pti_ge4_summary') or set()))
s_used = set(re.findall(r'\bs->(\w+)', rj_text))
miss = sorted(x for x in s_used if x not in s_union)
print('  %-30s 引用 %2d，缺失: %s' % ('report_json: s-> (stats|series|migrate)',
                                     len(s_used), miss if miss else '无'))
bad += len(miss)
bad += check('report_json: l->', 'src/report/report_json.c', r'\bl->(\w+)',
             'km_ledger_stats')
# zs-> 同时用于 buddy_zone_sample 与 pti_ge4_zone
zs_union = ((cache.get('buddy_zone_sample') or set())
            | (cache.get('pti_ge4_zone') or set()))
zs_used = set(re.findall(r'\bzs->(\w+)', rj_text))
miss = sorted(x for x in zs_used if x not in zs_union)
print('  %-30s 引用 %2d，缺失: %s' % ('report_json: zs-> (zone|migrate)',
                                     len(zs_used), miss if miss else '无'))
bad += len(miss)

# report_json.c 里 f-> 同时用于 fingerprint entry / rule_finding / buddy_frame：
# 按三个结构体的并集核对，任一结构体里存在即视为合法
rj = open('src/report/report_json.c', encoding='utf-8').read()
f_used = set(re.findall(r'\bf->(\w+)', rj))
fe = cache.get('report_fingerprint_entry') or set()
rf = cache.get('rule_finding') or set()
bf = cache.get('buddy_frame') or set()
union = fe | rf | bf
miss = sorted(x for x in f_used if x not in union)
print('  %-30s 引用 %2d，缺失: %s' % ('report_json: f-> (entry|rule|frame)',
                                     len(f_used), miss if miss else '无'))
bad += len(miss)

bad += check('cli_collect: rpt.', 'src/cli/cli_collect.c', r'\brpt\.(\w+)',
             'report_context')
# win_series 是 window_series 数组，字段名同样要核对
bad += check('cli_collect: win_series[].', 'src/cli/cli_collect.c',
             r'\bwin_series\[\w+\]\.(\w+)', 'window_series')

print()
print('=== 结果 ===')
print('  花括号: ', end='')
badbrace = []
files = (glob.glob('src/**/*.c', recursive=True)
         + glob.glob('tests/**/*.c', recursive=True)
         + glob.glob('include/*.h'))


def fields_dup(struct_name):
    """返回结构体里重复声明的成员名。

    为什么必须查：重复成员是编译期硬错误（duplicate member），
    但它在只做"字段名是否存在"的检查里完全隐形——
    本工具的静态检查曾因此漏过一次真实编译失败。
    """
    path = HEADERS.get(struct_name)
    if not path:
        return []
    text = open(path, encoding='utf-8').read()
    m = re.search(r'struct\s+%s\s*\{(.*?)\n\};' % struct_name, text, re.S)
    if not m:
        return []
    body = re.sub(r'/\*.*?\*/', '', m.group(1), flags=re.S)
    body = re.sub(r'//[^\n]*', '', body)
    names = re.findall(r'^\s*(?:const\s+)?[\w\s\*]+?\b(\w+)\s*(?:\[[^\]]*\])?\s*;',
                       body, re.M)
    seen = {}
    for n in names:
        seen[n] = seen.get(n, 0) + 1
    return sorted(n for n, c in seen.items() if c > 1)


print()
print('  结构体重复成员: ', end='')
dup_report = []
for sname in HEADERS:
    d = fields_dup(sname)
    if d:
        dup_report.append((sname, d))
if dup_report:
    print()
    for sname, d in dup_report:
        print('    %-24s %s' % (sname, d))
else:
    print('无')


def braces_ok(p):
    s = open(p, encoding='utf-8').read()
    i = d = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == '/' and i + 1 < n and s[i + 1] == '/':
            j = s.find('\n', i)
            i = n if j < 0 else j
            continue
        if c == '/' and i + 1 < n and s[i + 1] == '*':
            j = s.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in ('"', "'"):
            q = c
            i += 1
            while i < n:
                if s[i] == '\\':
                    i += 2
                    continue
                if s[i] == q:
                    break
                i += 1
            i += 1
            continue
        if c == '{':
            d += 1
        elif c == '}':
            d -= 1
            if d < 0:
                return False
        i += 1
    return d == 0


for p in files:
    if not braces_ok(p):
        badbrace.append(p)
print('全部平衡 (%d 个文件)' % len(files) if not badbrace else badbrace)

dup_count = sum(len(d) for _, d in dup_report)
print('  字段笔误: %d 处' % bad)
print('  结构体重复成员: %d 处' % dup_count)

# 同一语义在多个文件各算一遍时，公式必须一致。
# 本项目踩过两次：窗口覆盖时长在 cli_collect.c 与 report_json.c 里
# 各写一份，第二次改动只改了一处，导致同一份报告输出 9 秒与 39 秒两个值。
#
# 现在的约束更强：两处都必须调用 window_covered_seconds_from()
# （window_tracker 里的唯一实现），不允许再出现手写公式。
_WINDOW_CALC_FILES = ('src/cli/cli_collect.c', 'src/report/report_json.c')
SHARED_FN = 'window_covered_seconds_from'
_inconsistent = False

print()
print('  窗口覆盖时长：必须共用同一实现')
for p in _WINDOW_CALC_FILES:
    text = open(p, encoding='utf-8').read()
    # 可直接调用共用函数，也可通过 window_tracker_covered_seconds 间接使用
    uses_shared = (SHARED_FN in text) or \
                  ('window_tracker_covered_seconds' in text) or \
                  ('window_tracker_tail_partial' in text)
    # 手写公式的痕迹：对两个 end_ns 做减法再除以 1e9
    manual = re.search(r'end_ns\s*-\s*\w*(first|prev)\w*_end', text)
    tag = 'shared' if uses_shared else 'MISSING'
    if manual:
        tag += ' + 手写公式'
    print('    %-20s %s' % (p.split('/')[-1], tag))
    if manual:
        print('    !! %s 仍有手写覆盖时长公式——'
              '改回共用实现，避免两处漂移' % p.split('/')[-1])
        _inconsistent = True
    if not uses_shared:
        print('    !! %s 未使用共用实现——'
              '覆盖时长会与另一处漂移' % p.split('/')[-1])
        _inconsistent = True

if not _inconsistent:
    print('    一致（均使用共用实现）')

print()
print('注意：本脚本不能替代编译，类型/签名/语义仍需 gcc 验证。')

# 退出码必须反映检查结果。
# 只打印告警而不返回非 0，会让"接进 CI/集成测试"变成摆设——
# 调用方看到 rc=0 就认为通过，缺陷照样溜过去。
_failed = ((bad > 0) or (dup_count > 0) or bool(badbrace) or
           _inconsistent)
sys.exit(1 if _failed else 0)
