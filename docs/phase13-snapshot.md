# 阶段 13：`snapshot --once`（Buddy 一次性快照）

设计依据：设计文档 V1.1 §12.2（快照结构）、§12.3（空闲页估算）、§18.1（CLI）。

## 为什么需要独立子命令

`start` 已经会周期性采集 Buddy 并做趋势分析，但它需要 root、加载 eBPF、
并持续运行。很多现场问题只需要回答一个更小的问题：

> 此刻这台机器的 Buddy 空闲块分布是什么样？

`snapshot --once` 就是这条最小路径：只读 `/proc/buddyinfo`，不需要 root，
不接触 eBPF，一次输出后立即退出。它**不做趋势判断**，也不声称碎片化——
那需要多次采样，属于 `start` 的职责。

## 用法

```text
kmscope snapshot --once [--format text|json] [--out <路径>]
```

| 参数 | 说明 |
|---|---|
| `--once` | 必填。当前只支持一次性快照；省略时返回 2，避免误以为会后台采样 |
| `--format` | `text`（默认）或 `json`；其他值返回 2 |
| `--out` | 写入文件（自动创建父目录）；省略时输出到标准输出 |

退出码：

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 读取 `/proc/buddyinfo`、解析或写入失败 |
| 2 | 参数错误 |

## 文本输出示例

```text
Buddy 空闲页快照
================
  数据源            : /proc/buddyinfo
  生成时刻 (UTC)    : 2026-11-27T03:20:00Z
  单调时钟          : 123456789 ns
  页大小            : 4096 字节
  解析              : 3 行（异常 0 行，Order 不一致 0）
  Zone 数           : 3

  Node  Zone        O0     O1     O2     O3     O4     等效页数     空闲(MiB)
  ------------------------------------------------------------------------
  0     DMA         4      1      1      0      0      10           0.04
  0     DMA32       755    522    322    100    4      3951         15.43
  0     Normal      405    282    203    60     2      2293         8.96

  合计              : 等效页数 6254，空闲 24.43 MiB

  口径说明
    - Order k 的每个空闲块含 2^k 个基础页
    - 等效页数 = Σ N_k × 2^k；乘以页大小才是字节数
    - 本表是 /proc/buddyinfo 的瞬时值，不构成碎片化结论；
      判断碎片化需要多次采样与趋势分析（见 kmscope start）
```

`O0`/`O1`/… 是 Order 编号。之所以不写 `Order 0`，是为了在 11 个 Order
时仍能在一屏内放下；完整含义由表下的口径说明给出。

## JSON 输出示例

以下为结构示例（数值与前文文本示例无关，仅用于说明字段关系）：

```json
{
  "schema_version": 1,
  "tool": "kmscope",
  "tool_version": "0.1.0",
  "generated_at_utc": "2026-11-27T03:20:00Z",
  "source": "/proc/buddyinfo",
  "timestamp_ns": 123456789,
  "page_size": 4096,
  "parse": {
    "lines": 3,
    "bad_lines": 0,
    "order_mismatch": 0
  },
  "zones": [
    {
      "node": "0",
      "zone": "DMA",
      "orders": [
        { "order": 0, "free_blocks": 4 },
        { "order": 1, "free_blocks": 1 },
        { "order": 2, "free_blocks": 1 }
      ],
      "equivalent_pages": 10,
      "free_bytes": 40960
    }
  ],
  "totals": {
    "equivalent_pages": 10,
    "free_bytes": 40960
  },
  "limitations": [
    "本快照是 /proc/buddyinfo 的瞬时值，不构成碎片化结论",
    "判断碎片化需要多次采样与趋势分析（kmscope start）",
    "等效页数按 Order k = 2^k 个基础页估算，不代表分配一定成功"
  ]
}
```

字段说明：

- `parse.bad_lines > 0` 表示有行无法解析，表格与 `zones` 不完整；
  文本模式会额外打印“有 N 行无法解析”。
- `equivalent_pages = Σ N_k × 2^k`，`free_bytes = equivalent_pages × page_size`。
- `orders` 用对象数组而非裸数组：即使将来数据源出现稀疏/乱序 Order，
  也不会把 `N_k` 错配到错误的阶数。
- `limitations` 恒输出，机器消费者不需要自己补全口径。

## 实现位置

| 文件 | 职责 |
|---|---|
| `src/util/procfs.c` | 读取并解析 `/proc/buddyinfo`（阶段 0 已实现） |
| `include/snapshot_report.h` / `src/report/snapshot_report.c` | 纯渲染：文本 / JSON |
| `src/cli/cli_collect.c` | `cmd_snapshot()` 参数解析、读取、输出 |
| `src/util/fsutil.c` | `km_ensure_parent_dir()` / `km_write_text_file()`（与 `caps --out` 共用） |
| `tests/unit/test_phase13.c` | 43 项断言 |

渲染与解析分离的原因：渲染可以用合成快照做单元测试，不依赖真实 `/proc`；
解析器已经由 `test_phase0` 覆盖，两者各自独立回归。

## 已知限制

- 只读 `/proc/buddyinfo`，不读取 `/proc/pagetypeinfo`，因此不区分
  MOVABLE/UNMOVABLE 页块类型。
- 不读取 CMA：CMA 可用性判定属于 `caps` / 报告章节，见设计文档 §12.6。
- 单次快照不能判断碎片化趋势；`total` 变化也不构成因果结论。
- 页大小来自 `sysconf(_SC_PAGESIZE)`；异常时回退 4096 字节，
  不影响块数统计，只影响字节换算。
