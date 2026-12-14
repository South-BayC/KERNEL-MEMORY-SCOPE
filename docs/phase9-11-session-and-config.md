# 阶段 9-11：会话持久化、报告重放与配置

对应设计文档 V1.1 §18.1（CLI）、§18.2（配置文件）、§18.3（会话内容）、
§18.4（报告结构）、§4.1（P0 交付要求）。

## 为什么这一阶段最重要

在此之前，`kmscope start` 的工作模式是「采集 → 打印 → 数据丢弃」：

```
sudo ./build/kmscope start --duration 20
（打印一大段报告）
（进程退出，所有数据消失）
```

这有三个致命问题：

| 问题 | 后果 |
|---|---|
| 数据不可存档 | 事后无法复查，出现争议时没有原始记录 |
| 采集与分析耦合 | 必须在目标机上、用 root、当场看完所有输出 |
| 无法对比 | 两次采集的差异只能靠肉眼比对终端输出 |

设计书 §4.1 把「会话」列为 P0 必须交付项，正是因为这个——
**它是「一次性观测脚本」与「可用诊断工具」的分界线。**

## 新增能力

### 1. 会话自动保存（§18.3）

每次 `start` 结束自动保存到 `sessions/<会话ID>/`：

```
sessions/20261122-153045-123-4567/
├── meta.json       会话 ID、时间、内核、架构、工具版本、schema 版本、数据源、
│                   三个时长（运行/采集/事件跨度）
├── config.json     实际生效的采集配置（含各阈值）
├── capability.json 启动时的能力探测结果（§18.3 要求）
├── stats.json      分层采集统计
├── ledger.json     账本统计与自洽性检查
├── windows.json    逐窗口序列（alloc/free、活动量、指纹字节、质量）
├── buddy.json      Buddy 原始快照序列（逐帧 Node/Zone/Order）与风险判定
├── stacks.json     指纹与热点
├── quality.json    质量状态与判定依据
├── rules.json      规则结果（证据/限制/建议）
├── perf.json       工具自身开销
└── page_fail.json  页面分配失败采样（未启用时 measured=false）
```

目录权限 0700、文件 0600（§19.3）；文件系统不支持 `chmod` 时降级但仍写数据——
数据完整性优先于权限收紧。

`meta.json` 在采集**开始前**就落盘，因此采集中途被 kill 也能看到会话存在。

### 2. `report --session`（§18.4）

从会话文件重放报告，**不需要 root，不接触内核**：

```bash
kmscope report --session sessions/20261122-153045-123-4567
kmscope report --session <dir> --format json
```

这让「在目标机采集、在开发机分析」成为可能。

文本输出按 §18.4 的 12 段顺序组织：

| 段 | 内容 | 数据来源 |
|---|---|---|
| 1–2 | 会话概览、目标系统 | `meta.json` |
| 3 | **能力矩阵** | `capability.json` |
| 4 | 实际启用的数据源 | `meta.json` 的 `data_sources` |
| 5 | 数据质量（状态 + 判定依据） | `quality.json` |
| 6 | Heap 生命周期统计（分层采集 + 账本） | `stats.json`、`ledger.json` |
| 6' | **逐窗口趋势**（活动对象/字节、alloc/free、指纹字节、质量） | `windows.json` 的 `series` |
| 7 | **分配路径热点** | `stacks.json` |
| 8 | **Buddy 趋势**（首末帧逐 Order 对比） | `buddy.json` 的 `frames` |
| 9 | **CMA 状态** | `capability.json` 的 `cma` 段 |
| 10–12 | 规则结论 / 证据与限制 / 建议方向 | `rules.json` |

未显式给 `--format` 时，若会话来自配置文件（`config.json` 的
`loaded_from_file=true`），采用同一文件里的 `format` 字段；否则按默认 `text`。
`config.json` 是**平坦结构**（与报告 `config` 段同一套键名），不随是否使用
`--config` 而变化。

### 3. `analyze --session`

对会话数据给出可复核的判读：

| 检查项 | 依据 |
|---|---|
| 采集链路完整性 | `submit_fail` / `queue_drop` 是否为 0 |
| 账本自洽性 | 不变式 `active_bytes == alloc - free` |
| 账本异常影响 | `duplicate_alloc` / `unmatched_free` 对活跃对象数的偏差 |
| 质量状态含义 | COMPLETE / DEGRADED / INCOMPLETE / UNAVAILABLE 各自的约束 |

**report 与 analyze 的分工**（重要）：

- `report` 忠实重放，不加新判断——它要能作为客观记录被引用
- `analyze` 明确是「我的解读」，允许基于会话数据推理

若把两者混在一起，report 的输出就失去了作为原始记录的价值。

### 4. JSON 配置文件（§18.2）

```bash
kmscope start --config kmscope.json
```

```json
{
  "collector": {
    "enable_heap": true,
    "enable_buddy": true,
    "enable_cma": false,
    "ring_buffer_bytes": 16777216,
    "user_queue_capacity": 131072,
    "enable_stacks": true
  },
  "sampling": {
    "buddy_interval_ms": 500,
    "analysis_window_ms": 10000
  },
  "analysis": {
    "enable_fingerprint": true,
    "enable_cross_layer_rules": true
  },
  "output": {
    "session_dir": "./sessions",
    "format": "json"
  }
}
```

各字段的实际效果：

| 字段 | 是否生效 | 说明 |
|---|---|---|
| `collector.enable_heap` | 是 | 关闭后不采集 alloc/free |
| `collector.enable_buddy` | 是 | 关闭后不启动 Buddy 快照线程 |
| `collector.enable_cma` | **否（明确告知忽略）** | CMA 专项分析属 P2，启动时 stderr 提示 |
| `collector.ring_buffer_bytes` / `user_queue_capacity` | 是 | 受范围与 2 的幂校验 |
| `collector.enable_cache_free` / `enable_bulk_free` / `enable_stacks` | 是 | `--cache-free` / `--bulk-free` 对应前两项 |
| `sampling.buddy_interval_ms` | 是 | 100–600000 ms |
| `sampling.analysis_window_ms` | 是 | 1000–3600000 ms |
| `analysis.enable_cross_layer_rules` | 是 | 关闭后不输出 `RULE-CROSS-001` |
| `analysis.enable_fingerprint` | 部分 | 与栈采集绑定；与 `enable_stacks` 冲突时启动即失败 |
| `output.session_dir` / `format` | 是 | 命令行优先；`format` 也会被 `report` 复用 |

命令行 > 配置文件 > 代码默认值。所有未生效项都在启动时向 stderr 明确说明
（§18.2「对不支持的功能必须告知是忽略、禁用还是启动失败」）。

## 三个关键设计决策

### ① 未知字段视为错误（而非静默忽略）

§18.2 要求「校验类型、范围和未知字段策略」。选择**严格失败**：

```
错误: 配置文件无效 —— cfg.json: 存在未知配置字段（可能是拼写错误）：
      collector.enable_stack
  提示：用 --config-lenient 可忽略未知字段
```

**为什么不能静默忽略**：若 `enable_stack` 少了 `s` 却被放过，
使用者会以为栈采集已启用，实际没有。而本项目的栈采集直接决定
能否按分配路径定位内存来源——**这个沉默的失败会在很久以后才被发现**。

提供 `--config-lenient` 让使用者显式选择宽松模式。

### ② 原子写（临时文件 + rename）

```
写入 sessions/xxx/stats.json
  → 先写 sessions/xxx/stats.json.tmp
  → fclose（检查 flush 错误）
  → rename 到 stats.json
```

**为什么必须原子**：若写到一半被 Ctrl-C 或磁盘满打断，
留下的是半截 JSON。之后 `report` 解析失败，而使用者看到的是
「会话损坏」，很难判断是采集问题还是保存问题。

`fclose` 必须单独检查——`ENOSPC`（磁盘满）常在 flush 阶段暴露，
只检查 `fwrite` 会得到「写成功」的假象而文件是截断的。

### ③ 指纹与栈的跨字段校验

```
错误: analysis.enable_fingerprint=true 但 collector.enable_stacks=false：
  指纹聚合依赖调用栈，无栈时所有对象会归入「无栈」类别。
  请同时设置 collector.enable_stacks=true，或关闭 enable_fingerprint。
```

**为什么需要**：这两个开关单独看都合法，组合起来却产出无用数据
（所有指纹都是「无栈」，热点列表毫无信息量）。这类矛盾必须在启动时拦住。

## 自行实现的 JSON 解析器

没有引入 cJSON/jansson，而是写了 `src/util/json.c`（约 700 行）。

**理由**：
1. 内核诊断工具不应为了读一个配置文件就增加部署依赖
2. 只需要「读」——写入已由 `report_json.c` 用 strbuf 直接拼接，那条路径更可控

**关键设计：arena 分配器**

所有节点与字符串从同一组内存块分配，`json_destroy()` 一次释放。

```
为什么不用逐节点 free：
  树形结构的释放很容易漏掉某个分支，漏一次就是泄漏。
  会话文件会被反复解析（report/analyze 每次都读），任何泄漏都会累积。
  arena 让释放变成 O(1) 且不可能漏。
```

**严格遵循 RFC 8259**，明确拒绝：

| 拒绝项 | 原因 |
|---|---|
| 尾逗号 | 配置文件里的笔误不应被宽容 |
| 单引号 | 同上 |
| 注释 | JSON 标准不允许 |
| `NaN` / `Infinity` | 会污染后续计算（NaN 参与任何比较都是 false，阈值判断会静默失效） |
| 前导零 `01` | 文法非法 |
| 孤立 UTF-16 代理对 | 会产生畸形 UTF-8 |

**深度限制 64 层**，防止损坏文件导致栈溢出。

**整数精度**：JSON 只有 double，超过 2^53 时返回默认值而非静默截断。

## 测试

| 测试 | 项数 | 覆盖 |
|---|---|---|
| `test_phase9`（JSON 解析器） | 约 110 | 基本类型、转义、代理对、非法输入、错误行号、深度限制、重复解析、空指针 |
| `test_phase10`（会话） | 约 60 | 创建/读写往返、**路径穿越拒绝**、原子写无残留、不可写目录报错、**ID 唯一性 200 次回归**、**同进程双会话目录不冲突** |
| `test_phase11`（配置） | 约 70 | 默认值、未知字段、类型错误、范围错误、**跨字段校验**、语法错误行号、往返一致 |

### 两个值得单独说明的测试

**路径穿越拒绝**（`test_path_traversal_rejected`）：

```
../escape.json      → 拒绝
../../etc/passwd    → 拒绝
sub/dir.json        → 拒绝（不允许子目录）
.hidden             → 拒绝
```

若某个通过，就可能写到会话目录之外。这是安全边界，
不能只看「正常用法不会这样」。

**不可写目录必须报错**（`test_unwritable_dir`）：

```c
CHECK(session_create("/proc/kmscope_cannot_create", ...) != 0, ...);
```

若这里返回成功，说明错误检查是坏的，使用者会在数据丢失后才发觉。

## 使用示例

```bash
# 采集并自动保存会话
sudo ./build/kmscope start --duration 30 --stacks

# 输出：
#   会话目录: ./sessions/20261122-153045-123-4567
#   ...
#   会话已保存: ./sessions/20261122-153045-123-4567（12 个文件）
#     查看报告: kmscope report --session ./sessions/20261122-153045-123-4567

# 之后不需要 root 就能重放
./build/kmscope report --session ./sessions/20261122-153045-123-4567

# JSON 格式（便于脚本处理）
./build/kmscope report --session <dir> --format json | python3 -m json.tool

# 分析判读
./build/kmscope analyze --session <dir>

# 用配置文件采集
sudo ./build/kmscope start --config kmscope.json
```

## 自我修正记录：会话 ID 撞名

这个 Bug 由使用者发现，值得完整记录——它暴露了一个比"算错"更严重的问题：
**注释在说谎。**

### 问题

```c
/*
 * 加入秒以下的纳秒低位与 pid：
 * 同一秒内启动两次（如脚本循环）不能撞名。
 * 只取纳秒的高位，避免名字过长。
 */
snprintf(out + used, outlen - used, "-%03u-%d",
         (unsigned)((ts.tv_nsec / 1000000) % 1000),   /* ← 这是毫秒 */
         (int)getpid());
```

注释写"纳秒"，代码取的是 `tv_nsec / 1000000`，即**毫秒**。

后果：同一进程在同一秒、同一毫秒内连续创建两个会话，ID 完全相同。
`test_phase10` 里"两次生成必须不同"的断言在快机器上几乎必然失败
（两次调用间隔远小于 1 毫秒）。

### 为什么"只测两次不同"不够

那是概率测试：慢机器上可能偶然通过，快机器上必挂。
测试必须能**每次运行都复现**问题，否则它会变成"时好时坏"的噪声，
最终被人忽略或加 `sleep` 掩盖。

改为循环生成 200 个 ID 并做两两比对。

### 修复

三层保证，缺一不可：

| 机制 | 覆盖的场景 |
|---|---|
| 完整 9 位纳秒 | 跨重启、跨进程 |
| PID | 跨进程（同纳秒） |
| 进程内原子序号 `__sync_fetch_and_add` | 时钟粒度粗到同一纳秒、NTP 回拨 |

只用纳秒是不够的：虚拟化平台上的 `CLOCK_REALTIME` 粒度可能粗于微秒，
两次调用读到同一个值完全可能；NTP 校时还会让时钟回拨。

### 顺带修掉的第二个问题

`session_create` 原本用 `km_mkdir_p(s->dir)` 建目录，而它对 `EEXIST`
返回**成功**——无法区分"目录是我刚建的"与"目录已存在"。

若真的撞名（跨进程 pid 复用 + 同纳秒），后一个会话会写进前一个的目录，
两边数据混在一起，而 `report` 会照常解析，看不出异常。

改为：叶子目录用 `mkdir()` 并检查 `EEXIST`，冲突时追加 `-1`/`-2` 重试。
成功后用目录的 basename 回写 `s->id`，保证 `meta.json` 里的 `session_id`
与实际目录名始终一致——否则使用者拿 `session_id` 去找目录会找不到。

### 教训

1. **注释必须与代码同步**。"纳秒"和"毫秒"一字之差，读代码的人会信注释。
2. **概率性断言要改成确定性断言**。循环 200 次 > 断言两次不同。
3. **`EEXIST` 不能当成功**。需要"这个目录是不是我建的"这个信息时，
   `mkdir -p` 的语义是错的。

## 仍未完成

| 项 | 说明 |
|---|---|
| `snapshot --once` | 独立的 Buddy 一次性快照命令 |
| 会话对比 | 两次会话的自动 diff（P2 范畴） |

`status` / `stop` 已在阶段 12 补齐（pid 文件 + SIGTERM，不做 daemon 化），
实现与取舍见 [`phase12-status-stop.md`](phase12-status-stop.md)。
`snapshot --once` 不影响现有功能的可用性，留待后续阶段。
