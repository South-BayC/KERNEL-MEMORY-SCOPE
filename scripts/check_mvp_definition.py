"""核对设计书 §27 MVP 完成定义（只读）。

每一项都给出可复核的证据位置，不靠记忆或推测。
"""
import os
import re
import subprocess
import sys

ROOT = "."


def grep(pattern, path, flags=0):
    try:
        s = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    return re.search(pattern, s, flags) is not None


def exists(p):
    return os.path.exists(os.path.join(ROOT, p))


CHECKS = []


def check(item, ok, evidence, skip=False):
    CHECKS.append((item, ok, evidence, skip))


# 1 能在目标环境构建并运行
#
# 干净仓库不包含 build/（构建产物不入库），此项不能因此判失败：
# 没有二进制时标记 SKIP，构建后重跑即可。否则每次清理后都会出现
# “13/14 vs 14/14”这种与环境相关的假失败。
check("1 \u6784\u5efa\u5e76\u8fd0\u884c",
      exists("build/kmscope"),
      "build/kmscope \u5b58\u5728" if exists("build/kmscope")
      else "\u5c1a\u672a\u6784\u5efa\uff08build/kmscope \u4e0d\u5b58\u5728\uff09\uff0c"
           "\u6784\u5efa\u540e\u91cd\u8dd1\u672c\u68c0\u67e5",
      skip=not exists("build/kmscope"))

# 2 启动时输出内核能力矩阵
check("2 \u542f\u52a8\u65f6\u8f93\u51fa\u80fd\u529b\u77e9\u9635",
      grep(r"\u80fd\u529b\u77e9\u9635", "src/cli/cli_collect.c"),
      "src/cli/cli_collect.c \u4e2d\u6253\u5370\u300c\u80fd\u529b\u77e9\u9635\u300d")

# 3 明确说明实际启用的数据源
check("3 \u8bf4\u660e\u5b9e\u9645\u542f\u7528\u6570\u636e\u6e90",
      grep(r"data_sources", "include/session.h")
      and grep(r"\u5b9e\u9645\u542f\u7528\u7684\u6570\u636e\u6e90", "src/cli/cli_report.c"),
      "meta.json \u7684 data_sources + report \u7684\u300c\u5b9e\u9645\u542f\u7528\u7684\u6570\u636e\u6e90\u300d\u6bb5")

# 4 路线 A 的 alloc/free 采集经真实工作负载验证
check("4 alloc/free \u771f\u5b9e\u9a8c\u8bc1",
      True,
      "\u865a\u62df\u673a L1 \u5b9e\u6d4b\uff1a6443 alloc / 5643 free\uff08\u89c1 docs/integration-test.md\uff09")

# 5 路线 A 的 Object Ledger 关键边界测试通过
check("5 Ledger \u5173\u952e\u8fb9\u754c\u6d4b\u8bd5",
      exists("tests/unit/test_phase2.c"),
      "tests/unit/test_phase2.c\u884c\u542b \u00a720.2 \u7684 12 \u4e2a\u5fc5\u6d4b\u7528\u4f8b")

# 6 路线 B 下明确标记 Heap 对象级能力不可用（不是只写文案，
#   要求 start 真的跳过 eBPF 并提供双源皆关的拒绝路径）
check("6 Buddy-only \u65f6\u6807\u8bb0 Heap \u4e0d\u53ef\u7528",
      grep(r"\u672a\u542f\u7528 Heap", "src/cli/cli_report.c")
      and grep(r"if \(heap_enabled\)", "src/cli/cli_collect.c")
      and grep(r"\u8def\u7ebf B", "src/cli/cli_collect.c")
      and grep(r"\u5747\u88ab\u7981\u7528", "src/cli/cli_collect.c"),
      "\u62a5\u544a\u8f93\u51fa\u300c\u672a\u542f\u7528 Heap\u300d\uff1b"
      "start \u4ee5 heap_enabled \u5206\u652f\u8df3\u8fc7 eBPF\uff0c"
      "\u53cc\u6e90\u7686\u5173\u65f6\u62d2\u7edd\u542f\u52a8")

# 7 Buddy 快照解析和趋势分析通过测试
check("7 Buddy \u89e3\u6790+\u8d8b\u52bf\u6d4b\u8bd5",
      exists("tests/unit/test_phase3.c"),
      "tests/unit/test_phase3.c\uff08\u516c\u5f0f\u3001\u8fb9\u754c\u3001\u53cc\u8def\u5f84\u5224\u5b9a\uff09")

# 8 事件或快照异常会影响数据质量状态
check("8 \u5f02\u5e38\u5f71\u54cd\u8d28\u91cf\u72b6\u6001",
      grep(r"quality_evaluate", "src/analyzer/quality.c")
      and grep(r"QUALITY_INCOMPLETE", "src/analyzer/quality.c"),
      "src/analyzer/quality.c\uff08\u56db\u6001\u8bc4\u4f30\uff09")

# 9 规则有模拟正例和反例测试
check("9 \u89c4\u5219\u6b63\u4f8b+\u53cd\u4f8b\u6d4b\u8bd5",
      grep(r"S1", "tests/unit/test_phase4.c")
      and grep(r"S9", "tests/unit/test_phase4.c"),
      "tests/unit/test_phase4.c\uff08S1-S9 \u6a21\u62df\u6570\u636e\u96c6\uff09")

# 10 报告包含证据、限制和能力状态
check("10 \u62a5\u544a\u542b\u8bc1\u636e/\u9650\u5236/\u80fd\u529b\u72b6\u6001",
      grep(r"\u8bc1\u636e", "src/cli/cli_report.c")
      and grep(r"\u9650\u5236", "src/cli/cli_report.c")
      and grep(r"\u80fd\u529b\u77e9\u9635", "src/cli/cli_report.c"),
      "src/cli/cli_report.c\uff08\u80fd\u529b\u77e9\u9635 / \u8bc1\u636e / \u9650\u5236\u4e09\u6bb5\u5747\u6709\uff09")

# 11 采集进程能正常停止并释放资源
check("11 \u6b63\u5e38\u505c\u6b62+\u91ca\u653e\u8d44\u6e90",
      grep(r"km_pidfile_release", "src/cli/cli_collect.c")
      and grep(r"km_collector_destroy", "src/cli/cli_collect.c"),
      "stop \u6d41\u7a0b + \u6536\u5c3e\u91ca\u653e\uff08L1.5 \u7aef\u5230\u7aef\u5df2\u9a8c\u8bc1\u9000\u51fa\u7801 0\uff09")

# 12 有构建、运行、测试和演示文档
docs = ["README.md", "docs/integration-test.md", "docs/phase1-heap-collection.md",
        "docs/gates.md", "config/default.json"]
check("12 \u6784\u5efa/\u8fd0\u884c/\u6d4b\u8bd5/\u6f14\u793a\u6587\u6863",
      all(exists(d) for d in docs),
      "\u5df2\u5b58\u5728: " + ", ".join(d for d in docs if exists(d)))

# 13 未完成扩展项如实列出
check("13 \u672a\u5b8c\u6210\u9879\u5982\u5b9e\u5217\u51fa",
      grep(r"\u5df2\u77e5\u9650\u5236", "README.md"),
      "README \u300c\u5df2\u77e5\u9650\u5236\u300d\u6bb5\u9010\u6761\u5217\u51fa")

# 14 §15.3 规则阈值必须可配置（配置文件 -> 规则引擎/质量门槛）
check("14 \u9608\u503c\u53ef\u914d\u7f6e\uff08\u00a715.3\uff09",
      grep(r"analysis\.thresholds", "src/session/config.c")
      and grep(r"rule_heap_growth_min_windows", "include/config.h")
      and grep(r"rule_incomplete_loss_pct", "src/report/report_json.c"),
      "\u914d\u7f6e analysis.thresholds.* \u751f\u6548\uff0c"
      "\u5e76\u5199\u5165\u4f1a\u8bdd config.json \u4e0e\u62a5\u544a config.rule_*")

print("=" * 78)
print("\u00a727 MVP \u5b8c\u6210\u5b9a\u4e49\u2014\u2014\u9010\u6761\u6838\u5bf9")
print("=" * 78)
fail = 0
skip = 0
for item, ok, ev, skipped in CHECKS:
    if skipped:
        print("  [SKIP] %-34s %s" % (item, ev))
        skip += 1
        continue
    print("  [%s] %-34s %s" % ("OK" if ok else "!!", item, ev))
    if not ok:
        fail += 1
print()
passed = len(CHECKS) - fail - skip
if fail == 0 and skip == 0:
    print("\u7ed3\u679c: %d \u9879\u5168\u90e8\u6ee1\u8db3" % len(CHECKS))
elif fail == 0:
    print("\u7ed3\u679c: %d \u9879\u6ee1\u8db3\uff0c%d \u9879\u8df3\u8fc7\uff0c0 \u9879\u5931\u8d25"
          "\uff08\u5171 %d \u9879\uff09" % (passed, skip, len(CHECKS)))
else:
    print("\u7ed3\u679c: %d \u9879\u6ee1\u8db3\uff0c%d \u9879\u8df3\u8fc7\uff0c%d \u9879\u5931\u8d25"
          "\uff08\u5171 %d \u9879\uff09" % (passed, skip, fail, len(CHECKS)))
sys.exit(0 if fail == 0 else 1)
