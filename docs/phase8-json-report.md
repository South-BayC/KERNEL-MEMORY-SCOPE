# JSON 报告

对应设计文档 V1.1 §17.1（数据模型原则）、§18.3（会话内容）、§18.4（报告结构）、§16.4（诊断输出结构）。

## 为什么需要它

文本报告给人看，JSON 给程序看。没有 JSON 时：

- 无法被脚本消费，只能 `grep` 文本，字段一改就失效
- 无法做多次会话的自动对比
- 无法接入可视化或告警

```bash
sudo ./build/kmscope start --duration 20 --stacks \
    --exclude vmwgfx --json build/session.json

python3 -m json.tool build/session.json > /dev/null   # 语法校验
```

## 结构

```
{
  schema_version, tool, tool_version, generated_at_utc, clock_source,
  target      { kernel_release, arch, hostname, cpu_count, page_size }
  config      { 实际生效的平坦配置：*_enabled / 阈值 / analysis_window_ms /
                format / loaded_from_file / exclude_patterns[] }
  stats       { kernel / transport / userspace }      ← 分层，不合并
  ledger      { counters / anomalies / resources / invariant }
  windows     {
    count, seconds_per_window, total_seconds, skipped_earlier,
    lost_cumulative_last_window_only,     ← 说明丢失计数只在末窗口有值
    series[] {                            ← §14.3 的逐窗口数据
      end_ns, alloc, free, active_objects, active_bytes,
      lost_cumulative, fp_active_bytes_total,
      buddy_available, quality_state }
  }
  buddy       {
    enabled, sample_count, parse_failures,
    risk{ level, ... , rationale, limitation },
    frames[] {                       ← §18.3 要求的原始快照序列
      timestamp_ns, page_size, complete, zones_dropped,
      zones[] { node, zone, max_order, complete, blocks[0..max_order] }
    }
  }
  "stacks": {
    enabled, alloc_with_stack, alloc_without_stack,
    fingerprint_memory_bytes, fingerprint_total,
    active_objects_total, active_bytes_total,   ← 全部指纹合计（含未展开部分）
    overflow_alloc_events,                       ← >0 表示有分配因路径数达上限未入账
    fingerprints[] {                             ← §11.4 的 10 个字段齐备
      stack_id, active_objects, active_bytes,
      alloc_count, free_count, max_object_size,
      total_allocated_bytes, total_freed_bytes, first_seen_ns, last_seen_ns,
      has_window_growth, window_growth,          ← 无定义时为 null
      has_symbolization_rate, symbolization_rate, ← 无定义时为 null
      excluded, stack }
  }
  quality     { state, has_loss_ratio, loss_ratio, reasons[] }
  rules       { count, suppressed, findings[]{ evidence, limitations,
                                               suggested_checks } }
  page_fail   { measured, attach_ok, symbol, synthetic, total,
                unattributed_failures, covered_seconds,
                order_histogram{}, samples[] }   ← 未启用时 measured=false
  performance { cpu_seconds, wall_seconds, cpu_ratio, memory_bytes,
                latency_ns{ avg, min, max, buckets } }
}
```

`buddy.frames` 为什么必须落盘：只保存 `risk` 汇总时，趋势算法一改，
旧会话就无法用同一份数据重算，「证据可复核」就落空了。
无帧时该字段输出 `[]` 而不是省略——省略会让消费者无法区分
"没有帧"与"该版本不支持落盘"。

## 六条实现纪律

### ① `null` 表示"无定义"，`0` 表示"测得零"

这两者绝不能混：

| 情形 | 输出 | 含义 |
|---|---|---|
| `has_loss_ratio=false` | `"loss_ratio": null` | 没有样本，损失率无定义 |
| `has_loss_ratio=true, loss_ratio=0` | `"loss_ratio": 0.000000` | 测得零丢失 |

若两者都输出 `0`，消费者无法区分"很干净"和"没数据"。

同理适用于 `delta_ratio`、`total_ratio_pct`、`cpu_ratio`。

### ② NaN / Inf 必须转成 `null`

JSON 标准不允许 `NaN` / `Infinity` 字面量，输出会让整个文档被解析器拒绝。
`0/0` 产生 NaN，`x/0` 产生 Inf，两者都转 `null`。

### ③ 指纹要区分"输出条数"与"总条数、总字节"

```
"fingerprint_total": 83,          ← 会话中实际记录的指纹总数
"active_bytes_total": 1234567,    ← 全部指纹的活动字节合计
"active_objects_total": 287,      ← 全部指纹的活动对象合计
"fingerprints": [ ... ]           ← 只输出活动字节前 10 条
```

只报 `fingerprint_total`（条数）不够：消费者知道有 83 条，但不知道
未列出的 73 条占多少内存，也就无法判断这份摘要覆盖了 99% 还是只覆盖 10%。

实测一次 15 秒会话：83 个指纹、287 个活动对象、46012 字节，只输出前 10 条。

### ④ 被过滤的指纹带标记，而不是消失

`--exclude` 命中的条目仍出现在 `fingerprints[]` 里，但 `"excluded": true`。
消费者能自己决定是否统计，也能知道"有东西被过滤了"。

### ⑤ 配置必须是"实际生效"的

`cfg` 在采集过程中可能被降级（例如指纹初始化失败会把 `enable_stacks` 置 0）。
报告写的是降级后的真实值，不是用户命令行里的意图值。

### ⑥ 写文件失败必须返回非 0

失败码按原因区分，便于给出可操作提示：

| 返回 | 原因 |
|---|---|
| `-1` | 参数为空 |
| `-2` | 渲染失败（内存不足） |
| `-3` | 打不开文件（权限不足 / 父目录不存在） |
| `-4` | 写入失败 |
| `-5` | 刷新或关闭失败（磁盘满） |

`-5` 单独存在的原因：`ENOSPC` 往往在 `fclose` 的 flush 阶段才暴露，
只检查 `fputs` 会得到"写成功"的假象，而文件实际是截断的。

**不自动创建父目录**：路径写错时静默建出一堆目录，比直接报错更难排查。

## 两个"谎报"陷阱（已防住）

这两个都是**清零结构体的默认值恰好等于一个"好消息"**，属于最危险的一类 bug。

### 陷阱 1：质量状态

`quality_report.state` 的枚举 0 是 `QUALITY_COMPLETE`。
若规则引擎失败、结构体保持清零，直接输出就等于**谎报"数据完全可靠"**。

处置：`json_diag_ok == 0` 时显式写入 `QUALITY_UNAVAILABLE`
并附理由"规则引擎未成功执行"。

### 陷阱 2：Buddy 风险

`buddy_risk_report.level` 的 0 是 `BUDDY_RISK_NONE`，含义是"未发现风险"。
若数据不足却保持 0，会**谎报"没有碎片化风险"**。

处置：帧数不足时写 `BUDDY_RISK_INSUFFICIENT`，
并在 `rationale` / `limitation` 里说明"为什么没有结论"。

## 越界读防御

报告模块在采集**结束后**运行。此时任何崩溃都意味着整场会话的数据白丢，
因此所有来自调用方的计数值都夹紧到数组真实容量：

| 字段 | 容量来源 |
|---|---|
| `exclude_count` | `sizeof(exclude_patterns)/sizeof([0])` |
| `quality.reason_count` | `sizeof(reasons)/sizeof([0])` |
| `rules.count` | `sizeof(findings)/sizeof([0])` |
| `evidence/limit/suggest_count` | `KM_RULE_MAX_*` |
| `fingerprint_count` | 指针为空时强制为 0 |

截断不静默：质量理由被截断时输出"（理由过多已截断）"。

## 口径约定

- 时间：`*_ns` 纳秒、`*_seconds` 秒，键名自带单位
- `total_ratio_pct` 是**百分数**（`-4.5` 表示 -4.5%），
  与用小数表示的 `delta_ratio` 口径不同，靠后缀区分
- `clock_source` 明确写出所有时长基于 `CLOCK_MONOTONIC`，
  `generated_at_utc` 只作记录，不作为时间基准
- 内核地址不作为跨会话稳定 ID：指纹只给 `stack_id` 与符号文本
- `total_trend`（`stable` / `decreasing` / `increasing`）必须输出：
  它是"碎片化"与"内存被消耗"的唯一区分依据（§12.5）
- `stacks.overflow_alloc_events` 恒输出：`0` 表示统计完整；
  `>0` 表示有分配事件因路径数达上限未入账，指纹摘要已被截断

## 测试

`tests/unit/test_phase8.c` 覆盖以下用例：

| 用例 | 验证 |
|---|---|
| 结构完整性 | `test_phase8` 断言的 12 个顶层键全部存在；文档实际输出 16 个（另含 `tool_version` / `generated_at_utc` / `clock_source` / `page_fail`） |
| 字符串转义 | 引号 / 反斜杠 / 换行的转义，且负向断言能区分"已转义" |
| NaN/Inf | 值位置不出现 `nan` / `inf`，无定义项为 `null` |
| 无定义 vs 零 | `null` 与 `0.000000` 双向验证 |
| 指纹总数 | `fingerprint_total` / `active_*_total` 与输出条数分开 |
| 空指针 | `count>0` 但指针 `NULL` 时不崩溃，输出 `[]` |
| 过滤标记 | `excluded: true/false` |
| 规则三类列表 | `evidence` / `limitations` / `suggested_checks` |
| 括号平衡 | 跳过字符串内容后 `{}` `[]` 完全配对 |
| 空指针防御 | 各入口返回失败而非崩溃 |
| 失败原因码 | 父目录不存在返回 `-3` |
| 写出成功 | 首 `{`、末换行（按文件实际长度定位）、含 `schema_version` |
| **Buddy 原始序列** | `frames` 数组可解析、帧数与序列一致；无序列时输出 `[]` |
| **迁移类型首末汇总** | `migrate_types` 的 `available` / `min_order` / 首末 Zones 类型值可回读；不可用时 `available:false` + 原因，仍是合法 JSON |
| **逐窗口序列** | `series` 的窗口数、alloc、时间戳正确；质量为文本；无序列时输出 `[]` |

**注意**：`nan` / `inf` 的断言必须落在值位置（`: nan`），
不能全文搜索——`fingerprint` 这类键名本身就含 `inf`，全文搜索即使真的输出了 `inf`
也可能被无关命中顶掉，断言形同虚设。
