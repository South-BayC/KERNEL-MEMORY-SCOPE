# 集成测试脚本（`scripts/integration_test.sh`）

## 它回答什么问题

单元测试回答"每个模块自己算得对不对"，`check_env.sh` 回答"这台机器能不能跑"，
`stress_test.sh` 回答"高负载下稳不稳"。三者之间还缺一层：

> **命令行对外承诺的行为，在真实环境里是否仍然成立？**

具体就是：退出码对不对、该生成的文件是否齐全、账本与指纹的合计是否仍然相等、
输出的 JSON 是否真的能被解析。这些问题单元测试覆盖不到（它们不经过 `main()`、
不读真实 `/proc`、不写真实目录），只能靠集成测试。

## 与另外两个脚本的分工

| 脚本 | 回答的问题 | 是否判定 |
|---|---|---|
| `check_env.sh` | 这台机器**能不能**跑（内核、BTF、tracefs、权限） | 只给结论，不跑功能 |
| `stress_test.sh` | 高负载下**稳不稳**（吞吐、RSS、延迟分布） | **只测量，不判定** |
| `integration_test.sh` | 命令**行为对不对**（退出码、文件、等式、JSON） | **只判硬契约** |

三者不重叠：本脚本不测吞吐、不设性能阈值、不推断泄漏。

## 两层设计

### L0：不需要 root（默认）

| 分组 | 检查内容 |
|---|---|
| 基础命令 | `version` / `help` 退出码与关键字；未知子命令返回 2；`caps` 文本与 JSON、非法 `--format` |
| 快照 | `snapshot --once` 文本含 Zone 表；JSON 的 `zones` 是数组且 `orders` 结构完整；缺 `--once`、非法格式各返回 2 |
| 进程控制 | pid 文件不存在时 `status` / `stop` 返回 3；`stop --timeout 0` 返回 2 |
| 错误路径 | `report` / `analyze` 缺 `--session` 返回 2；`report` 非法格式返回 2；目录不存在返回 1；`diff` 缺 `--b` 返回 2、非法格式返回 2、目录不存在返回 1 |
| 会话回放 | `report` 文本含三段时长（运行 / 采集 / 事件跨度）、数据源，以及 §18.4 的四个关键段（能力矩阵 / 分配路径热点 / Buddy 页面趋势 / CMA 状态）；`report --format json` 可解析，且会话含 `capability.json` 时 JSON 必须有 `capability` 段；`analyze` 成功；`diff` 自比对所有数值差值为 0；有第二个有效会话时再做一次跨会话结构校验 |
| 单元测试 | `ctest` 全部通过（可用 `--no-ctest` 跳过）；宿主构建与目标构建各自通过 |
| 路线 B | 配置 `enable_heap=false` 时 `start` 成功且**不加载 eBPF**；`meta.json` 的 `data_sources` 仅含 `buddy` 且 `collect_seconds` / `event_span_seconds` 均非 0；`buddy.json` 有帧；`stats.json` 的 Heap 计数为 0；`quality` 为 `DEGRADED` 且**时间对齐/运行连续性确实被评估**（`alignment_measured` / `continuity_measured` 为 true，漏采 0）；`report --format text` 声明「未启用 Heap」；**不出现**与已关闭 Heap 矛盾的警告（「Heap 采集很可能失败」「账本处理延迟: 无样本」）；`enable_heap=false` 且 `enable_buddy=false` 时返回 2 且不创建会话目录 |
| 稳定性 | 连续 3 次 `start`/`stop` 每次都清理 pid 文件（第 2 次不会被自己的残留挡成 BUSY）；被 `SIGKILL` 后残留的 pid 文件在下一次 `start` 时被自动接管（§17.3 / §20.1） |

会话不是随便挑的：`list_sessions` 只接受**同时存在 `meta.json` 与 `ledger.json`**
的目录。正在写入或中途失败的目录会让 `diff` 正确地返回 1，那是数据问题，
不该被记成工具缺陷。

### L1：真实采集（`--with-ebpf`，需要 root）

| 分组 | 检查内容 |
|---|---|
| 采集 | `start --duration N --stacks` 退出码 0；结束后 pid 文件已清理 |
| 文件完整性 | 12 个文件齐全：`meta/config/capability/stats/ledger/windows/buddy/stacks/quality/rules/perf/page_fail`；**每个 JSON 都必须能被 `json.load` 解析（含合法 UTF-8）**；`buddy.json` 含原始 `frames`；`windows.json` 含逐窗口 `series`；`page_fail.json` 未启用时 `measured=false`；目录 0700、文件 0600 |
| 自洽性 | 账本不变式成立；指纹活动对象/字节与账本一致（见下）；`stacks.enabled == true`；质量状态是已知值；**栈获取率/时间对齐/连续性三个新增维度均被评估**；`windows.skipped_earlier` 存在 |
| 回放 | 新会话的 `report` / `analyze` / 自比对 `diff` 全部成功且差值为 0 |
| 端到端 | 后台 `start` → `status` 识别运行中 → `stop` 正常停止 → 进程退出码 0 → `status` 回到 3 |

**指纹合计与账本的等式有一个前提**：`overflow_alloc_events == 0`。
路径数超过上限时指纹会少记，这是设计里的"有界丢失"，不是数据不一致。
因此脚本在溢出为 0 时要求严格相等，溢出非 0 时只要求
`指纹合计 ≤ 账本合计`——把已知机制误报成缺陷，比漏报更糟。

## 判定纪律

1. **只断言"必须成立"的关系**：退出码、文件存在、等式、JSON 可解析。
   不对"应该多快""应该有几十条事件"下判断。
2. **缺依赖记 SKIP，不记 FAIL**：没有 `python3` 时 JSON 断言跳过，
   而不是把环境缺失伪装成功能缺陷。
3. **每步都有超时**（默认 60 秒），失败时保留 `stdout` / `stderr` 原文，
   避免只看到一句 `FAIL` 却不知道原因。
4. **不删除任何文件**：产物全部保留，作为可复核证据。

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 全部通过（允许 SKIP） |
| 1 | 存在 FAIL |
| 2 | 用法或环境错误（参数非法、找不到 `build/kmscope`） |
| 3 | 指定了 `--with-ebpf` 但不是 root |

退出码 3 与 FAIL 计数是分开的：非 root 不是"测试失败"，
而是"这一层根本没执行"，用 3 明确区分。

## 产物

```
build/itest/<UTC时间戳>-<pid>/
├── results.tsv            每步名称 / 状态 / 说明（可用表格工具直接打开）
├── NN-<步骤名>.out        该步 stdout
├── NN-<步骤名>.err        该步 stderr
├── python.log             全部 JSON 断言的输出
├── caps.json / buddy.json / diff-*.json
├── sessions/               L1 采集产生的会话
├── sessions-buddy/         L0.7 路线 B（Buddy-only）产生的会话
├── sessions-stab/          L0.8 稳定性用例（重复启停）产生的会话
└── sessions-bg/            L1.5 status/stop 端到端用的会话
```

`NN` 是递增序号，与 `results.tsv` 的行顺序一一对应。

## 已知限制

- **需要 `python3`** 才能做 JSON 与等式断言；没有时这些步骤是 SKIP，
  脚本仍会跑完，但"JSON 合法"这一类结论此时**没有**被验证。
- **L1 会真实加载 eBPF**，在共享机器上会产生可观测开销；默认只跑 10 秒。
- **L1 产物属于 root**（用 sudo 运行时），后续以普通用户清理需要 sudo。
- **不验证性能**：吞吐、延迟、CPU 占用由 `stress_test.sh` 负责。
- **不验证诊断结论的正确性**：只验证"同一份数据自比对差值为 0"，
  不判断"这次采集是否真的存在泄漏"——那需要负载与对照组，属于人工分析。
- **会话选择依赖目录命名**：按目录名排序取最新，与 `kmscope` 生成 ID 的
  时间戳前缀一致；手工改名的目录可能排错位置。
- **L0.7 的"普通用户"路径无法在 root 下验证**：以 `sudo` 运行整个脚本时，
  Buddy-only 用例仍能验证"不加载 eBPF"，但 pid 文件会命中 `/run`；
  非 root 回退路径需要以普通用户手工跑一次 `start/status/stop`。
  **这一格已于 2026-12-07 以普通用户补测**（见下「非 root 手工验证」）。

## 运行示例

```bash
# 只跑 L0（不需要 root，秒级完成）
./scripts/integration_test.sh

# 指定会话，跳过 ctest
./scripts/integration_test.sh --session sessions/<会话目录> --no-ctest

# 追加真实采集（10 秒）
sudo ./scripts/integration_test.sh --with-ebpf

# 采集 30 秒，单步超时 90 秒
sudo ./scripts/integration_test.sh --with-ebpf --duration 30 --timeout 90
```

没有执行权限时用 `bash scripts/integration_test.sh`。

## 验证记录

**2026-12-08（§4.3 P2 页面分配失败事件，实测校准后）**

`--page-fail` 的探针实现与测试口径经多轮真机对照后确定，关键结论
（均为实测，不是推断）：

| 现象 | 数据 | 结论 |
|---|---|---|
| `bpf_program__attach_kprobe_opts()` | `entry_seen=1` | 只能用 CPU 0，其余核漏采 |
| `kprobe_multi`（fprobe） | `entry_seen=0` | `__alloc_pages_noprof` 无 ftrace 插桩，探不到 |
| `perf_event_open(cpu=0..N-1)` 逐 CPU | `entry_seen=12`/12（成对） | **可用**，6 核全覆盖 |

另一条同样重要的实测结论：**这台机器空闲时 `__alloc_pages_noprof`
仅约 1~2 次/秒**，5 秒窗口完全可能为 0。因此集成测试必须先施加
**缺页压力**（反复申请匿名内存并逐页触碰）再断言 `entry_seen > 0`，
否则"系统当时空闲"会被误判成"探针失效"。

反例记录（避免重复踩坑）：用 `dd` + `sync` 写文件制造负载**无效**，
实测反而让 `entry_seen` 从 12 降到 6——写普通文件走 page cache/shmem
路径，不经过 buddy 页分配器。缺页才是 buddy 分配器的主入口。

**2026-12-09（改为「探针自证」+ 收集器启动自检，待真机验证）**

仅靠外部负载断言 `entry_seen > 0` 有两个缺陷：一是空闲机器整段窗口可能为 0
（误判探针失效），二是真出现 0 时分不清"没失败 / 探针没注册 / 符号没被调用"。
因此改为：收集器在附加完成后**自己制造页分配**并回读计数，同时在会话里留下三项证据。

| 证据 | 位置 | 含义 |
|---|---|---|
| `rodata_enabled` | `page_fail.json` 的 `diagnostics` | 加载时 `.rodata` 中 `collect_page_fail` 回读值；为 0 时程序会被裁成空函数，收集器直接拒绝启动 |
| `kprobe_listed` / `kprobe_expected` | 同上 | 内核 `kprobes/list` 中匹配该符号的条目数 / 按附加 CPU 数推算的应有条数（入口与返回各一条，即 CPU 数 × 2，供对照）；附加"成功"但未注册时恒为 0 |
| `selftest_entry` / `selftest_exit` | 同上 | 启动自检期间入口/返回探针的触发次数；为 `null` 表示自检未能核对（读不到计数） |

自检走两条互补路径，任意一条命中即可：

1. **管道页框**（主路径，32 轮）：`pipe()` → 写 32 KiB → 读空 → `close()`。
   管道缓冲区页由 `fs/pipe.c` 的 `alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT)`
   逐页分配，直连 buddy order-0 路径，不经过 slab，也不受 THP 策略影响。
2. **大映射缺页**（辅助路径，2 轮）：`mmap(32 MiB)` 按 2 MiB 对齐 →
   每 4 KiB 触碰一次 → `munmap()`。覆盖大页分配与每个 2 MiB 区间的
   页表页分配（`pagetable_alloc` → `alloc_pages`）。

为什么主路径换成管道：6.16+ 内核里匿名缺页与管道页框都汇入
`__alloc_frozen_pages_noprof`，旧探测点 `__alloc_pages_noprof` 对它们
完全收不到（实测管道 + 匿名映射合计 1.7 万次分配，入口计数为 0）。
管道页框是确定的 order-0 分配点，不依赖缺页路径与 THP 配置。
若两条路径合计仍为 0，启动日志会分别打印「管道页框 +N，匿名映射 +M」，
用来判断是触发方式不对，还是探测点选错了层级。

自检产生的是真实且成功的分配，只增加入口/返回计数，不产生失败事件，
因此不污染失败统计。集成测试据此把 `entry_seen > 0` 从"依赖外部负载时序"
改为确定性断言，并追加 `selftest_entry > 0` 与 `kprobe_listed > 0`
（`kprobe_listed` 为 `null` 表示内核探针表不可读，此时跳过该项；
不按条目数严格等于 CPU 数断言，是因为 `kprobes/list` 用 `%pS`
显示最近符号，别名场景下可能不出现被探测的名字）。

**2026-12-09（二）分配器入口符号修正（由探针自证定位）**

现象：`rodata_enabled=1`、`kprobe_listed=12`、`entry_seen=18`，
`entry_missed=12`（正好等于 3 次栈满清空 × 当时的栈深 4 帧），
但自检的管道页框 + 匿名映射合计 1.7 万次分配，`selftest_entry` 仍为 0。

定位依据是上游源码，不是猜测：6.16 起 buddy 分配器的"心脏"改名为
`__alloc_frozen_pages_noprof`，`alloc_pages()` / `vma_alloc_folio()`
全部汇入它；`__alloc_pages_noprof` 只剩 `alloc_pages_node_noprof()`、
`__folio_alloc_noprof()` 等少量旧调用方。探针挂在旧符号上，
自然只能看到那 18 次。

同时修正 kretprobe 的配对判定：`depth == KM_PAGE_FAIL_DEPTH` 表示栈恰好压满，
是合法状态，原来用 `>=` 判损坏，导致线程第一次返回就不再弹栈、永久卡死
（上一轮 510/510 的 `entry_missed` 即由此产生）。改为 `depth > KM_PAGE_FAIL_DEPTH`
才算损坏；栈满时计数后清空重来，被丢弃的在途帧返回时逐个计入 `entry_missed`，
因此失配上界为 `entry_update_fail + KM_PAGE_FAIL_DEPTH × stack_overflow`。

符号按"最深且唯一"的顺序三选一，只挂一个（新符号是旧符号的下层，
同时挂会重复计数）：
`__alloc_frozen_pages_noprof`（6.16+）→ `__alloc_pages_noprof`（6.11~6.15）
→ `__alloc_pages`（5.x）。能力矩阵与 `caps` 通知同步采用该顺序。

**2026-12-09（三）按热路径符号重跑后的三个数据质量缺陷（已修复，复测见下节）**

改成 `__alloc_frozen_pages_noprof` 后探针确实生效：
`symbol=__alloc_frozen_pages_noprof`、`selftest_entry=410163`、
`entry_seen=4511 万`（同期 `kprobe_listed=12/12`）。但自设的失配上界断言暴露出
三个真实缺陷，不是探针问题：

| 现象（实测） | 根因 | 修法 |
|---|---|---|
| `entry_missed=2970 万`，其中 65% 的入口帧被丢弃 | 栈深 4 层在交换/回收压力下不够（`stack_overflow=734 万`） | `KM_PAGE_FAIL_DEPTH` 4→8，定义收敛到 `page_fail.h` 单一来源 |
| 暂存失配的失败**根本没被计数** | 出口探针"栈空就 return"，失败总数系统性偏小 | 成败判定与配对解耦：栈空也提交事件，`order` 用哨兵 `0xFFFFFFFF` 标记参数不可知 |
| 失配超出 `DEPTH × overflow` 归因 33.3 万次（约 0.73%） | 内核 BPF 递归保护：同 CPU 已有 BPF 程序执行时静默跳过本次 kprobe（`bpf_prog_active` 判断），对应返回未必同样被跳过 | 无法在 BPF 侧计数，改为在报告与断言里给出显式失配预算，并输出无法归因的残差 |

配套口径变化：

- `page_fail.json` 新增 `unattributed_failures`，满足
  `total == Σorder_histogram + unattributed_failures`；
- `diagnostics` 新增 `stack_depth`（BPF 侧编译期常量），
  消费者据此核算失配上界，不必翻源码；
- 参数不可知的失败只进总数与 1 秒时间轴，**不进 Order 直方图与样本环**——
  用 `order=0` 冒充会伪造出一个 Order 分布；
- 嵌套分配中入口探针被跳过时，LIFO 弹栈可能与外层请求配对，
  Order 直方图因此只作请求形态参考；失败总数由返回值确定，不受影响；
- 集成测试断言改为「归因项 + 5% 失配预算」，并新增两条：
  总数与「直方图 + 参数缺失」对账、`stack_overflow <= entry_seen / 2`
  （后者专防"失配自我放大"这一类回归，历史上 454/510 的溢出即由此产生）。
  5% 是失配预算而不是拟合值：残差来自我们自己的 tracepoint 程序占用的
  CPU 时间片，事件率越高占比越大，因此用比例而不是固定条数。

**2026-12-09（四）三项修复的真机复测（会话 `20261209-143437-501239563-12920-0`）**

同一台机器（内核 7.0.0-44-generic，6 核，仅 Node 0），4 进程 × 256 MiB 缺页负载：

| 指标 | 修复前 | 修复后 |
|---|---|---|
| `stack_overflow` | 7,343,006 | **732** |
| `entry_missed` | 29,705,203 | **363,790** |
| 失配占返回探针比例 | 65.4% | **0.81%** |
| `stack_depth` | 4 | **8** |
| `selftest_entry` / `selftest_exit` | 410163 / — | **482531 / 482529** |

失配归因逐项对账（本轮数据）：

- 归因项 `= entry_update_fail + 8 × stack_overflow = 0 + 5,856`；
- 残差 `= 363,790 − 5,856 = 357,934`；
- 同期 `exit_seen − entry_seen = 357,932`，与残差相差 2。

即 **98.4% 的失配可由「入口探针被内核 BPF 递归保护跳过」解释**，与
`kernel/trace/bpf_trace.c` 的 `bpf_prog_active` 判断一致；只有 1.6% 来自栈满丢弃。
栈深 4→8 使溢出次数下降约 1 万倍，说明上一轮 65% 的参数丢失主要来自栈深不足，
而不是探针失效。

同轮自动化结果：

| 运行 | 结果 |
|---|---|
| `cmake --build build -j` | 成功（BPF 对象已随栈深变化重编译） |
| `ctest --test-dir build --output-on-failure` | **17/17 通过** |
| `sudo ./scripts/integration_test.sh --with-ebpf` | **PASS=114 FAIL=0 SKIP=3**，退出码 0 |
| `kprobe_listed / expected` | 12 / 12 |

本轮 `total=0`（负载期间未出现返回 NULL 的分配），因此
`unattributed_failures=0`、`covered_seconds=0`、`timeline` 为空：
这是「没有失败事件」的正常表现，不是丢数据；失败事件路径的真机覆盖
由后续成因调查实验（主动制造高阶分配失败）验证。

**2026-12-10（五）成因调查实验：第一轮负载未触发失败（负结果）**

首轮实验（原始输出已清理），20 秒基线 + 20 秒压力，
压力侧保留 1024 MiB 并反复请求 Order 9 合并：

| 指标 | 基线 | 压力 |
|---|---|---|
| `page_fail.total` | 0 | **0** |
| THP 合并请求 `attempts/failures` | — | **355 / 0** |
| `entry_seen` | 141,622 | 34,143,843 |
| `stack_overflow` | 134 | 614 |

结论：**该负载没有制造出任何高阶分配失败**（355 次合并全部成功），
所以不能作为"失败事件路径已验证"的证据。原因是机器空闲内存约 4.4 GiB，
1024 MiB 的碎片化保留远不足以让 Order 9 缺口出现。

修复方向：脚本新增内核 `fail_page_alloc` 故障注入模式（`min-order=9`、
`probability=100%`，只影响 Order>=9，4 KiB 分配不受影响），并保留
"请求侧失败 vs 探针失败"的交叉验证。

**该模式在本机不可用**：`CONFIG_FAULT_INJECTION is not set`，
`/sys/kernel/debug/fail_page_alloc` 不存在，且这是编译期开关、运行时无法打开。
因此改为合成注入验证链路，见（六）。

**2026-12-10（六）合成注入：内核不支持故障注入时的链路验证**

本机既没有 `fail_page_alloc`，`thp` 模式又压不出 Order 9 失败，
真实失败路径无法在开发机上复现。为把"失败事件上报链路"从"仅单元测试"
推进到可重复验证，新增编译期合成注入（仪器验证专用）：

| 项 | 内容 |
|---|---|
| 构建 | `cmake -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9 -S . -B build` |
| 运行 | `sudo KM_EXP_LOAD=synthetic ./scripts/exp_page_fail.sh`（变量在 sudo 之后，前置赋值会被 sudo 丢弃） |
| 判定 | 基线轮 `total=0`；压力轮 `total>0`、`synthetic_injected == total`、Order 集中在 9 |

合成注入的做法：返回探针在判定返回值之前，若 `order >= 9` 且运行时开关
`inject_synthetic=1`，把成功返回改写为 NULL 并计入 `[7] synthetic_injected`。
编译期宏（默认 -1）与运行时 `--inject-synthetic` 构成双门禁，缺一不生效。

**2026-12-10 首次运行暴露的尾部丢记录缺陷**

| 项 | 基线轮 | 压力轮 |
|---|---|---|
| `total` | 0 | 64,290 |
| `synthetic_injected` | 0 | 65,247 |
| `submit_fail` | 0 | 0 |

压力轮出现 `synthetic_injected > total`（差 957）。根因不在脚本：
`km_collector_stop()` 销毁 kprobe 链接后直接 `ring_buffer__free()`，
没有排空缓冲区；而内核 `[7]` 在提交前自增、用户态 `total` 在记录被取出后
才累加，尾部未取出的记录就形成"内核已计数、用户态收不到"的差额。
该缺陷对真实失败模式同样成立——每个会话都会静默丢掉最后一批记录。

修复：停止时先排空 Ring Buffer 再释放（manual 与 skeleton 两个加载器一致）；
报告与实验脚本增加账目一致性判断，`synthetic_injected > total` 时明确标注
"记录未落盘、结果不可用于判定"，不再解释成"同期真实失败"。

**2026-12-11 复测**（输出 `build/exp_page_fail/20261211T135033Z`）：

| 项 | 基线轮 | 压力轮 |
|---|---|---|
| `total` | 0 | 63,694 |
| `synthetic_injected` | 0 | 63,694 |
| Order 分布 | 无 | 9：63,694 |
| `submit_fail` | 0 | 0 |
| 观测跨度 | 0 秒 | 21 秒 |

`total == synthetic_injected`，脚本判定"链路验证成立"（退出码 0），
`ctest` 仍为 17/17，尾部差额不再复现。同轮
`sudo ./scripts/integration_test.sh --with-ebpf` 为
**PASS=114 FAIL=0 SKIP=3**，退出码 0：尾部补采没有破坏事件守恒、
账本不变式与质量断言。

**能证明什么**：kretprobe 触发、order 参数解析、失败计数、栈溢出处理、
ringbuf 提交与背压、聚合、Order 直方图、样本环、时间桶、
`unattributed_failures` 对账、JSON 契约与 CLI 渲染，即
"记录 → 聚合 → JSON → 报告"全链路自洽。

**不能证明什么**（必须与结论同时出现）：

1. 真实失败时内核是否经过所挂入口符号——这是覆盖率问题，合成注入不触及；
2. 内存压力下 `bpf_prog_active` 递归保护的真实漏采比例——合成模式在空闲系统上运行；
3. 碎片化导致分配失败——合成注入从来不是因果证据（§12.5）。

合成模式下内核中的分配实际成功，请求侧 `MADV_COLLAPSE` 必然报告成功，
因此脚本**故意放弃"请求侧 vs 探针"交叉验证**：两侧不一致是该模式的设计
后果，不是缺陷。`page_fail.json` 顶层标 `synthetic=true`，CLI 报告在三态
判断之后、任何数字之前打印警告；默认构建不包含注入逻辑。

一句话：**合成注入验证的是仪器，不是被测对象；它不能替代目标设备上的
真实失败观测。**

**2026-12-08（§16.2 质量维度补齐后）**，Ubuntu（内核 7.0.0-44-generic，6 核 x86_64，仅 Node 0）：

| 运行 | 结果 |
|---|---|
| `cmake --build build -j` | 成功 |
| `ctest --test-dir build --output-on-failure` | **17/17 通过**（套件数不变，断言数增加） |
| `./scripts/integration_test.sh` | **PASS=72 FAIL=0 SKIP=2**，退出码 0 |
| `sudo ./scripts/integration_test.sh --with-ebpf` | **PASS=107 FAIL=0 SKIP=3**，退出码 0 |

（相比上一轮 71/105：L0 增加 1 项「Buddy-only 质量含时间对齐与连续性」；
L1 汇总包含 L0 全部用例，故同样 +1，另加 L1 自身的
「质量含栈获取率与时间对齐」1 项，总计 +2。）

本轮验收的关键断言：

- 路线 B（`enable_heap=false`）的 `quality.json` 中
  `alignment_measured` / `continuity_measured` 均为 `true`，
  `continuity_missed_ticks == 0`，`alignment_max_jitter_ms` 是数值而非 `null`；
- 路线 A（`--stacks` + Buddy）的 `quality.json` 中
  `stack_acquisition_measured` / `alignment_measured` / `continuity_measured`
  三者均为 `true`，证明三个新增维度**真的被评估过**，而不是只写了字段。

新增单元测试（套件数不变，断言数增加）：

- `test_phase4` 的 `test_alignment_and_continuity`：稳定推进不降级、
  抖动 > 标称 50% 降级、漏采 > 0 降级、少于 2 帧时标记未评估且不误报；
  另覆盖栈获取率 30%（降级）/ 90%（不降级）；
- `test_phase8`：报告 `quality` 段必须包含
  `alignment_measured`、`alignment_max_jitter_ms`、`continuity_measured`、
  `continuity_missed_ticks`、`stack_acquisition_measured`。

**2026-12-08（阈值可配置 + 稳定性用例 + 路线 B 矛盾警告修复后）**，Ubuntu（内核 7.0.0-44-generic，6 核 x86_64，仅 Node 0）：

| 运行 | 结果 |
|---|---|
| `cmake --build build -j` | 成功 |
| `ctest --output-on-failure` | **17/17 通过**（断言数增加，套件数不变） |
| `./scripts/integration_test.sh` | **PASS=71 FAIL=0 SKIP=2**，退出码 0 |
| `sudo ./scripts/integration_test.sh --with-ebpf` | **PASS=105 FAIL=0 SKIP=3**，退出码 0 |

（相比 67/101 那一轮，L0 增加 4 项：新 L0.8「稳定性」的
连续 3 次 start/stop 不残留 pid 文件、SIGKILL 后确实留下 pid 文件、
残留登记被下一次 start 自动接管，加 L0.7 新增的
「Buddy-only 无矛盾警告」；L1 同样继承这 4 项。）

本轮同时新增的单元测试（套件数不变，断言数增加）：

- `test_phase11` 的 `test_rule_thresholds`：默认阈值与规则引擎一致、
  `analysis.thresholds.*` 显式配置生效、越界值加载失败、拼错键名报错；
- `test_phase4` 的 `test_threshold_affects_quality`：同一份 3% 丢失在
  2% / 5% / 10% 门槛下分别为 INCOMPLETE / DEGRADED / DEGRADED；
- `test_phase8`：报告 `config` 段必须包含四个 `rule_*` 阈值字段。

路线 A 实测要点：11 个会话文件齐全（当时版本；现为 12 个），
账本不变式成立，指纹活动对象/字节与账本严格相等（`overflow=0`），
status/stop 端到端退出码 0。

### 非 root 手工验证（2026-12-07，uid=1000）

L0.8 的稳定性用例始终显式传 `--pid-file` 以隔离产物，
所以「普通用户走默认 pid 路径」这一格需要单独手工验证。实际执行：

```bash
./build/kmscope start --duration 8 --config config/buddy-only.json \
    --session-dir /tmp/km-user-check      # 不传 --pid-file
./build/kmscope status                    # 另一终端，同一用户
./build/kmscope stop
```

结果：

| 检查项 | 实测 |
|---|---|
| pid 回退路径 | `/run/user/1000/kmscope.pid` —— `/run` 不可写时正确退到 `$XDG_RUNTIME_DIR` |
| 是否加载 eBPF | 否，输出「Heap 采集未启用，跳过 eBPF 加载（路线 B）」 |
| Buddy 采集 | 8 帧、3 个 Zone、0 次解析失败 |
| 会话落盘 | 11 个文件（当时版本；现为 12 个，另含 `page_fail.json`） |
| 数据源声明 | `data_sources=buddy`，`quality=DEGRADED`（理由：Heap 事件源不可用） |
| `status` 后 | 返回 3（未运行），并显示原登记路径 |
| `stop` | 返回 0，pid 文件被清理 |

这次实测还暴露了一个缺陷并已修复：路线 B 下仍打印
「未找到可用的 kmem ... Tracepoint，Heap 采集很可能失败」
与「账本处理延迟: 无样本」，与「已进入路线 B」自相矛盾。
现已在 `heap_enabled` 为 0 时抑制这两句，并在 L0.7 增加断言
「Buddy-only 无矛盾警告」防止回归。

两个 SKIP 的成因（都属于环境限制，不是缺陷）：

- L0 的 `report JSON 含 capability 段`：所选会话是 11-26 采集的旧会话，
  没有 `capability.json`。脚本对此记 SKIP 而不是 FAIL；
- L1 的 `会话目录权限 0700` / `文件 0600`：运行目录在虚拟机共享目录
  （vboxsf/hgfs），`chmod` 不生效（探测结果 777）。脚本先探测文件系统
  是否支持 chmod，不支持则 SKIP——不把文件系统限制记成工具缺陷。

**补充：权限在原生文件系统上已验证生效。** 在 `/tmp`（ext4）做 40 秒采集后，
普通用户 `ls` 该会话目录返回「权限不够」，目录确为 0700。这补上了共享目录
无法验证的缺口，也说明 §19.3 的要求是真实生效的，不是写在代码里没起作用。

由此带来一个使用注意：`sudo` 采集的会话属主为 root，普通用户读不了。
`start` 结束时会自动打印移交命令（依据 `SUDO_USER` 环境变量）：

```
sudo chown -R <user>:<user> /tmp/kmscope-long/20261130-091420-...
```

L1 实测数据（10 秒、`--stacks`）的独立核对结果：

| 检查项 | 结果 |
|---|---|
| 会话文件数 | 11 个齐全（含 `capability.json`） |
| `buddy.json` 的 `frames` | 9 帧，逐帧 3 个 Zone、`blocks[]` 完整 |
| `windows.json` 的 `series` | 1 个窗口（10 秒 / 5 秒窗），字段齐全 |
| `capability.json` | 16 条能力条目，CMA 正确标为 `UNAVAILABLE` |
| `meta.json` 指纹算法段 | `bpf_get_stackid+BPF_F_FAST_STACK_CMP` v1，深度 32 |
| 账本不变式 | 成立 |
| 账本 vs 指纹合计 | 699 对象 / 102064 字节，**完全相等**，`overflow=0` |

### 40 秒多窗口验证（2026-11-30，`/tmp/kmscope-long`）

10 秒采集只产生 1 个窗口，无法验证 `window_growth` 与逐窗口趋势。
为此单独跑了一次 40 秒采集：

```
sudo ./build/kmscope start --duration 40 --stacks --session-dir /tmp/kmscope-long
```

结果（7 个完整窗口，40 秒 ÷ 5 秒）：

| 窗口 | 活动对象 | 本窗 alloc | 本窗 free | 活动字节 | 指纹字节 |
|---|---|---|---|---|---|
| 1 | 208 | 721 | 623 | 33164 | 33164 |
| 2 | 316 | 565 | 435 | 44208 | 44208 |
| 3 | 343 | 352 | 316 | 48440 | 48440 |
| 4 | 344 | 105 | 86 | 48512 | 48512 |
| 5 | 358 | 118 | 94 | 49520 | 49520 |
| 6 | 358 | 220 | 193 | 49520 | 49520 |
| 7 | 363 | 115 | 87 | 49943 | 49943 |

核对结论：

- **`window_growth` 已产生具体数值**：示例 `stack_id=15480` 的
  `window_growth=5776`（不是 `null`），`has_window_growth=10/10`；
- **逐窗 `active_objects` 与 `fp_active_bytes_total` 同源**
  （208/33164 → 363/49943），说明"按路径归集"与账本同源；
- **首末差与增长窗口数自洽**：208 → 363（+155），
  6 个相邻窗口对中 5 个为增长（第 5→6 窗持平不计）；
- 该会话同时验证了 40 秒长会话下窗口滑动未丢数据：
  `count=7` 且 `series` 长度也是 7。

另外两项必须记录的实测数据：

| 指标 | 值 |
|---|---|
| 栈采集成功率 | 2093 / 2126 = **98.4%** |
| 账本处理延迟 | 平均 **1.46 µs**，80.8% 样本 < 1 µs |
| CPU 占墙钟比例 | 0.069 s / 39.5 s = **0.18%** |
| 符号表加载 | 202562 个代码符号 |

### 末窗口丢失缺陷（已修）

上述 40 秒采集只记录 **7 个窗口**（40 ÷ 5 = 8），5 秒采集更是 **0 个窗口**。
根因：窗口只在"事件跨越边界"时才记录（`consumer_thread` 的边界检查），
导致最后一个不完整窗口被整个丢弃——这是**静默的数据丢失**，
而不是"观测时长不足"。

修法：消费线程退出前补记最后一个窗口，条件是窗口内确有 alloc/free 事件
（全是空窗口时不补，避免无事件会话造出全零窗口）。结束时刻取
`last_event_ns` 而非墙上时钟，避免把停止响应延迟算进观测窗口。

集成测试新增断言「`series` 长度必须等于 `count`」，对旧版本会话
（无 `series` 字段）判 SKIP 而非 FAIL。

#### 该缺陷不只是"少一个窗口"，它会让诊断结论漏报

修复后同一台机器重新采集，`RULE-HEAP-001` 首次被触发：

```
[RULE-HEAP-001] 对象账面持续增长
  摘要: 账面活动对象在连续 7 个窗口内增长（382 → 906，Δ=524）
  证据: 窗口数 8，每个窗口 5 秒，总观测 40 秒
       活动对象 382 → 906（Δ=524）
       活动字节 57356 → 117268（Δ=59912）
```

修复前的 7 窗口采集**没有这条结论**。原因：最后那个窗口承载了
`382 → 906` 的终点值（该窗口峰值 921），丢掉它会让增长序列的终点变小，
连续增长计数可能被打断，从而低于 `heap_growth_min_windows = 3` 的门槛。

手工核对（8 窗口 × 5 秒 = 40 秒 ≥ 10 秒门槛；7 次相邻比较全部增长）：

| 校验项 | 计算 | 结果 |
|---|---|---|
| 观测时长门槛 | 8 × 5 = 40 秒 ≥ 10 秒 | 通过 |
| 连续增长窗口数 | 7 次相邻比较全部增长 | ≥ 3，触发 |
| 对象差额 | 906 − 382 = 524 | 与报告一致 |
| 字节差额 | 117268 − 57356 = 59912 | 与报告一致 |

**结论**：末窗口丢失会让"持续增长"变成"增长不足"，把本该报出的
RULE-HEAP-001 静默吞掉。这类缺陷比报告数字错更危险——报告至少能被核对，
而"少了一条结论"读者根本无从察觉。

### 跨多窗口推进缺陷（已修）

修复末窗口后重新审查窗口推进逻辑，发现同类的第二处问题：

```c
// 修复前：推进 N 个窗口，但只记录 1 个
window_push(ctx, ..., start + dur);          // 只记一次
while (ts >= start + dur)
    start += dur;                            // 推进 N 次
```

当单个事件的时间戳跳跃多个窗口时（事件突发、消费线程滞后），
中间所有窗口被跳过且**完全不计入任何统计**——连"丢了多少"都不知道。

修法：循环内逐窗口判断，最后一个窗口（事件真正所属的那个）才写入序列，
被跳过的中间窗口计入独立的 `observation_gaps` 计数器。

三个语义必须分开，混用会让报告失真：

| 指标 | 含义 |
|---|---|
| `count` | 实际写入序列的窗口数 |
| `skipped_earlier` | 记录过、但被 64 窗口容量挤掉 |
| `observation_gaps` | **从未观测到**（时间戳跳跃） |

`windows.json` 另输出 `gap_events_merged_into_next_window: true`
声明有界近似：被跳过窗口内的事件计数已并入其后那个窗口，
因为事件处理完毕后无法回溯还原逐窗口分配。

边界正确性用纯算法复现验证过（不依赖编译）：

| 场景 | 写入窗数 | gap | 循环步数 | 不变量 |
|---|---|---|---|---|
| ts 在首窗内 | 0 | 0 | 0 | ✓ |
| ts 恰在首边界 | 1 | 0 | 1 | ✓ |
| ts 跳 2 窗 | 1 | 1 | 2 | ✓ |
| ts 跳 10 窗 | 1 | 9 | 10 | ✓ |
| ts 跳 100 窗 | 1 | 99 | 100 | ✓ |

不变量：`写入窗数 + gap 数 == 循环步数`，且写入的窗口必须紧邻 ts 所属窗口。

### 覆盖时长口径不一致（已修，缺陷 8 + 9）

修完末窗口后，报告里出现两个互相矛盾的数字：

```
观测时间跨度 : 39.008 秒          ← 账本记录（真实）
窗口聚合     : 8 个窗口 × 5 秒     ← 8 × 5 = 40 秒（捏造）
```

末窗口是补记的不完整窗口（实际只覆盖 4.008 秒），按满窗口算高估 2.54%。

**缺陷 8**：把 `total_seconds` 改为按真实时间段计算。

**缺陷 9（改缺陷 8 时引入）**：`cli_collect.c` 的文本输出写成了
`5 + (last_end − prev_end)`——那是末窗口**自身**的跨度，得到 9 秒。
正确应用 `first_end`：`5 + (39.008 − 5) = 39.008`。

| 公式 | 结果 | 与账本（39.008 s） |
|---|---|---|
| `count × spw` | 40 秒 | 高估 2.54% |
| `spw + (last − prev_end)` | **9 秒** | 低估 30 秒 |
| `spw + (last − first_end)` | **39 秒** | 一致（取整误差 0.008 s） |

**根因**：同一语义（窗口覆盖时长）在 `cli_collect.c` 与 `report_json.c`
各写了一份，第二次改动只改了一处。`check_static.py` 已新增检查：
两文件必须调用同一个共用实现，出现手写公式立即失败。

### 抽离为 window_tracker 模块（结构性修复）

上面 4 个缺陷（6/7/8/9）都发生在 `cli_collect.c` 的 static 函数里，
单元测试完全无法触及——这是它们反复逃过检查的根本原因。

已抽离为独立模块：

| 文件 | 职责 |
|---|---|
| `include/window_tracker.h` | 接口：窗口序列、容量滚动、覆盖时长、空洞计数 |
| `src/analyzer/window_tracker.c` | 实现，纯计算无副作用 |
| `tests/unit/test_phase15.c` | 12 组用例覆盖上述全部行为 |

设计要点：

- **指纹快照通过回调注入**（`window_fp_tick_fn`），窗口模块不依赖
  指纹实现，因此可独立单测；
- **空窗口在模块内部拒绝提交**，调用方无法误造全零窗口；
- **覆盖时长只有一份实现**（`window_covered_seconds_from`），
  采集侧与报告侧共用，`check_static.py` 强制校验不再出现手写公式；
- `rule_engine.h` 的 `window_active_objects[64]` 与
  `KM_WINDOW_CAPACITY` 的一致性由 `cli_collect.c` 的编译期断言保证
  （负数组长度技巧），避免静默截断或越界。

这样缺陷 6/7/8/9 对应的行为现在都有单元测试覆盖，
同类错误会在 `ctest` 阶段就被拦住，而不是等到真实采集。

#### 重构过程中又抓到两个真实缺陷

抽离后立即写测试，测试当场暴露了原实现里两个从未被发现的错误：

| 缺陷 | 表现 | 影响 |
|---|---|---|
| `close` 不推进 `start_ns` | 直接调用后再 `advance`，同一时间段被重走一遍 | 凭空产生 gap、窗口序号重复 |
| `covered_seconds` 在 `count==0` 时返回一个窗口长度 | "没有窗口"被报成"覆盖 5 秒" | 直接误导读者 |

第二条尤其典型：它把 `(0,0,dur)` 传进 `window_covered_seconds_from`，
而该函数在 `last<=first` 时返回 `full`。两种"空"语义被混用了。

经过四轮修正后的最终不变量：

1. `start_ns` 永远等于下一个窗口的起点（`close` 与 `advance` 共同维护）
2. `seq` 每跨一个窗口就 +1，**无论空与否**（它代表时间轴，不代表数据）
3. `cur_alloc/cur_free` 只在有事件的 `close` 时被消费，不会被丢弃
4. `count == 0` 时覆盖时长为 **0**

最终实测：`test_phase15` 62 项断言全通过，`ctest` 16/16，
40 秒采集输出「8 个窗口，覆盖 39 秒」与账本跨度 39.010 秒一致。

反向验证：把 `report_json.c` 改回 `prev_end` 后，检查准确报出
「report_json.c 使用了 prev_end 计算覆盖时长」，恢复后回到 0。

**最终实测确认**（2026-11-30 134810 采集）：

```
观测时间跨度 : 39.097 秒
窗口聚合     : 8 个窗口，覆盖 39 秒（末窗口不完整，按实际事件时间计）
```

两个数字一致（差 0.097 秒为取整误差），缺陷 8、9 均已修复。
对照组（8 个完整窗口、末事件正好在 40 秒边界）输出 `覆盖 40 秒` 且不标注
「末窗口不完整」，确认判据不会误报。

`window_growth` 在该会话中输出 `null` 且 `has_window_growth=false`，
`symbolization_rate` 为 100%——与设计一致：10 秒采集只够 1 个窗口，
单窗口内无法计算"跨窗口增长"。

2026-11-29（上一版代码）：

| 运行 | 结果 |
|---|---|
| `./scripts/integration_test.sh` | PASS=42 FAIL=0 SKIP=1 |
| `sudo ./scripts/integration_test.sh --with-ebpf` | PASS=70 FAIL=0 SKIP=0 |

L1 实测中，指纹活动对象与活动字节均与账本**严格相等**，
`overflow_alloc_events = 0`，账本不变式成立——说明"按分配路径归集 +
按分配时栈扣减"在真实采集链路上自洽，而不只是单元测试里的构造数据。
该结论在 2026-11-29 与 2026-11-30 两轮独立采集上都成立。

## 验证记录（续）：`/proc/pagetypeinfo` 迁移类型分布

### 背景

设计书 §12.1 把 `/proc/pagetypeinfo` 列为「存在且解析实现经过验证时」的
可选数据源。本机（Ubuntu，内核 7.0.0-44-generic，仅 Node 0）该文件存在，
因此实现了独立解析器 `src/util/pagetypeinfo.c`，并接入
`kmscope snapshot --once`、`kmscope start` 的 Buddy 趋势与能力探测
`kmscope caps`。

### 为什么单独做这一层

`/proc/buddyinfo` 只能回答「每个 Order 有多少空闲块」，回答不了
「这些空闲块属于哪种迁移类型」。Movable 的大块再多也满足不了
Unmovable 请求——这正是 §12.5 里 C_m 理论限制的关键。迁移类型分布
用来解释「为什么大块很多，高阶分配仍可能失败」。

### 真机实测（2026-12-06，`sudo kmscope snapshot --once`）

```
解析 : 18 行（可疑 0，列数不符 0）
Zone 数 : 3
已分配块统计 : 3 行（第二张表，未纳入本表）
```

Zone 为 DMA / DMA32 / Normal，各 6 种迁移类型
（Unmovable / Movable / Reclaimable / HighAtomic / CMA / Isolate），
共 18 行，与 `3 × 6` 一致。`caps` 中 `Buddy pagetypeinfo` 为 **AVAILABLE**。

### 解析过程中抓到的真实缺陷

| # | 缺陷 | 发现方式 | 影响 |
|---|---|---|---|
| 1 | 表头列数超上限时 `column_count` 被截断 | 自查 | 正确的 17 列数据行被误判「列数不符」而全部丢弃 |
| 2 | `hdr.orders[i]` 可能越界读 | 自查 | 数值贴到错误的 Order，比丢数据更糟 |
| 3 | 类型名遇数字即截断 | 单测 | 含数字的类型名导致整行数值错位 |
| 4 | 无表头时仍返回「成功但空」 | 单测 | 上层无法区分「文件为空」与「格式不认识」 |
| 5 | `snapshot_report` 新增字段后旧调用点未初始化 | 接入自查 | `if (report->pti)` 读栈垃圾，未定义行为 |
| 6 | JSON 不可用路径静默丢弃原因 | 接入自查 | 两种输出格式不一致，消费者无法判断 |
| 7 | **第二张表被当成格式错误** | **真机数据** | `complete=false`，能力探测误降级为 DEGRADED |

第 7 条只能由真实文件暴露：`/proc/pagetypeinfo` 末尾还有第二张表
`Number of blocks type ...`（已分配块数）。它与第一张表的差别是
zone 名后直接跟数字、没有 `, type <name>`。最初夹具都只含第一张表，
所以单测全绿却漏了它。

修复后：第二张表被识别并跳过、不计入 `bad_line_count`；`complete`
只反映第一张表（空闲页分布）的完整性；文本与 JSON 都显式输出
「已分配块统计：N 行（第二张表，未纳入本表）」，不静默省略。
反向保护：第二张表模式下仍无法识别的行照样计入 `bad`，防止真损坏被吞掉。

### 校验

- `test_phase16`：96 项断言，0 失败（含真实双表夹具、反向保护用例、
  非权限错误仍保留路径与 errno，以及 Order>=N 迁移类型汇总用例）
- `test_phase8`：218 项断言，0 失败（含 `migrate_types` 的 JSON 结构、
  首末值回读与 `available:false` 路径）
- `ctest`：17/17
- 静态检查四件套 rc=0；87 个 `.c/.h` 括号平衡；printf 格式符 0 处不匹配

### `start` 的迁移类型首末对比

`start` 在每次 Buddy 采样成功后，顺带解析一次 `/proc/pagetypeinfo`，
汇总每个 Zone / 迁移类型在 **Order>=4** 上的块数与等效页数：

- 只保留 **首份与末份** 汇总：完整分布约 38 KB/帧，512 帧会膨胀到
  约 19 MB；趋势只需要首末对比，这样额外内存约 15 KB（§19.1）。
- 读取失败时只记录首例原因并停止重试（持续性失败，如非 root），
  不影响 Buddy 基础快照。
- `buddy.json` 增加 `migrate_types` 段（`available` / `min_order` /
  `first` / `last`），`kmscope report` 的 Buddy 段据此输出
  「块数 / 等效页 首帧 → 末帧」。
- 仍不做因果结论：没有分配失败证据时，只能说明"哪种迁移类型的
  高阶块在减少"，不能断言碎片化已导致分配失败（§12.5）。

### 真机实测（2026-12-07，`sudo kmscope start --duration 12`）

会话 `20261207-022954-974871114-4546-0`，11 个文件（当时版本；现为 12 个）。

```
迁移类型汇总 : available=true  min_order=4  sample_count=11
               parse_failures=0   first.complete=true  last.complete=true
采样覆盖     : 848827113698 → 858838710792 ns（Δ≈10.01 s，共 11 帧）
Zone × 类型  : 3 × 6 = 18 组，与 snapshot 表同口径
首末差异     : Normal/Movable     491 → 493 块（+2），151520 → 151568 页（+48）
               Normal/Reclaimable   4 →   5 块（+1），   720 →    752 页（+32）
               其余 16 组无变化（DMA / DMA32 全部持平）
```

12 秒采集得到 11 帧，属预期：Buddy 线程先等待一个采样间隔再做首次读取，
第 12 秒到点时主线程已请求停止。首帧因此不是 t=0，而是 t≈1 s。

可确认的四点：

1. **与帧数自洽**：`sample_count` 与 `buddy.json` 的 `frames` 长度都是 11，
   每帧一次汇总，没有漏采也没有重复采样。
2. **时间戳来源一致**：首帧与末帧相差 10.01 s，正好是 10 个 1 s 间隔；
   说明迁移汇总复用了 Buddy 帧的时间戳，不是另起时钟。
3. **数值同量级**：DMA32/Movable 654 块 ≈ 648720 页，与同一时刻
   `snapshot --once` 的分布处于同一量级；首末只有 Normal 小幅增加，
   没有出现负数或回绕——64 位有符号差值计算正确。
4. **读失败不再静默**：非 root 运行时该段输出 `available:false` + errno 原因，
   Buddy 基础快照照常可用（已在上一轮普通用户实测确认）。

开销：只保留首末两份汇总，全程额外内存约 15 KB，与采样次数无关；
`/proc/pagetypeinfo` 每次采样多读一次（约 38 KB 文本），未观察到
对 Buddy 采样间隔的影响。

### 一个被真实数据打出的测试缺陷

加入 `migrate_types` 后 `test_phase8` 出现 1 项失败：「写出成功」用例用
固定 4096 字节缓冲读取整份报告，再判断"缓冲末字节是换行"，报告总长
一旦超过 4096，判断的就不是文件末字节。属测试自身假设过长，不是产品缺陷。
已改为 `fseek(SEEK_END)` + `ftell` 按真实长度定位末字节，头部仍读入
缓冲核对 `schema_version`，避免以后报告再变长时重复假失败。

### 权限说明

`/proc/pagetypeinfo` 默认仅 root 可读。普通用户运行 `snapshot` 时会
明确输出「不可用（无读权限（errno=13）；该文件可能仅 root 可读，可尝试 sudo）」，
而不是静默省略整段；`caps` 对应标注「文件存在但当前用户无读权限（需 root）」。
用 `sudo` 重跑即可看到真实分布。

---

**2026-12-13（目标构建测试口径缺陷，已修）**

现象：在 `build-target/vm-native`（注入目标能力头）跑 `ctest`，
`unit_phase1` 失败 2 项 —— `test_layout_match` 与
`test_layout_expected_tables`；宿主构建 `build/` 全部通过。
因此 README 的「17/17」当时只在宿主构建成立，不能作为发布依据。

根因有两处，缺一不可：

| 层 | 事实 |
|---|---|
| 测试夹具 | 阶段 1 的 format 夹具按 x86_64 9 字段写死；7.x 内核的 `kmem/kmalloc` 多出 `node`，核对报「缺少字段 node」 |
| 生成器口径 | `target gen` 把目标 format 的**全部**字段写进 `KM_KMALLOC_EXPECTED`，而 `bpf/mem_events.bpf.c` 的 ctx 结构体只声明到 `gfp_flags`；期望表去核对程序根本没读取的字段 |

为什么不是采集主链路故障：运行期 `km_layout_check()` 只遍历期望表中的字段，
内核多出字段不会让核对失败；采集、账本、规则结论均不受影响。
但它属于**发布验收口径缺陷**：目标构建的测试从未被纳入验收。

修复：

1. `target gen` 只为 BPF ctx 声明字段生成 `EXPECTED`；声明字段缺失时打印
   具体字段警告，`strict` 模式仍直接失败，且不再生成残缺表；
2. `test_phase1` 的 layout 夹具改为**按当前构建的期望表生成**，新增
   「内核末尾多出无关字段必须容忍」用例；字段数锚点只在非目标构建生效，
   另加「必需字段齐备 / 字段不重叠 / 与 BPF 偏移宏一致」三条不变量。

实测（2026-12-13，7.0.0-44-generic）：

| 构建 | 结果 |
|---|---|
| `build/` | 无 warning/error，`ctest` 17/17 |
| `build-target/vm-native/` | 无 warning/error，`ctest` 17/17 |
| 重新生成的 `build_features.h` | kmalloc 期望表 9 字段，以 `gfp_flags` 结尾（无 `node`） |

**发布验收口径（新增）**：两个构建目录都要各跑一遍
`ctest --output-on-failure`；只跑 `build/` 不能作为发布依据。

**同日修复的时间口径缺陷**：`collect_seconds` 原来在主循环退出时就收口，
而退出到 `km_collector_stop()` 之间仍有事件产生并入队，实测出现
`event_span 5.087s > collect 5.064s`。现将收口移到
detach + 队列排空 + 线程 join 之后，实测
`collect 5.175 / wall 6.003 / span 5.010`，
「事件跨度 ≤ 采集时长」成为构造性保证，而不是经验值。

**同日修复的集成测试同步问题**：L0.5 仍断言 `report` 文本含「观测时长」，
而报告概览已改为「运行时长 / 采集 / 事件跨度」。该断言即便通过，
也可能只是命中规则段里的「观测时长不足」，测的不是会话时长。
现改为断言三段时长标题；Buddy-only 用例也从只看兼容字段
`duration_seconds` 改为同时断言 `collect_seconds` 与 `event_span_seconds`，
避免“窗口在跑但没有事件”被当成有效观测。

**L1 回归抓到的真实缺陷（已修）**：`quality.json` 在偏移 623 处出现
非法 UTF-8（`E5 9C` 后直接是引号），`json.load` 直接抛
`UnicodeDecodeError`，导致「质量状态是已知值」「质量含栈获取率与时间对齐」
两条断言失败。根因是 `quality_report.reasons[8][160]` 用 `vsnprintf`
按字节截断，正好切开一个 3 字节汉字；上一轮加长重复分配的理由后越过了
160 字节边界。修复分四层：

1. 理由缓冲区扩大到 256 字节（与规则证据缓冲区一致）；
2. 新增 `km_utf8_trim_incomplete()`，在 `vsnprintf` 后去掉末尾残缺字节，
   质量理由与规则证据/限制/建议四处统一调用；
3. `strbuf_append_json_escaped()` 只输出完整 UTF-8 序列，坏字节替换为 `?`，
   作为所有 JSON 输出的最后一道保证；
4. `test_phase0` 新增“截断 UTF-8 被替换”“残片清理”用例，锁定回归。

这不是测试口径问题：任何下游 `jq` / `python -m json.tool` 都会读不了
这份会话，属于违反 JSON 契约的产品缺陷。

---

**2026-12-14（部署包权限缺陷，已修）**

现象：`scripts/package.sh` 在共享目录（vboxfs）上执行后，`tar -tvzf` 显示
所有条目为 `0777`（`-rwxrwxrwx bin/kmscope`），而脚本里的
`chmod 0755/0644` 被文件系统忽略。部署后 root 执行的二进制是世界可写，
属于发布产物缺陷，且不会触发任何报错。

修复：

1. 暂存区改到 `/tmp`（`mktemp -d`），chmod 在原生文件系统上才生效；
2. 统一权限：目录 0755、普通文件 0644、`bin/kmscope` 0755；
3. 出包前用 `stat` 断言 `bin/kmscope == 755`，不满足直接拒绝生成，
   避免再次静默产出权限错误的包；
4. `trap` 清理暂存区，避免残留。

实测（2026-12-14，vm-native）：新包
`kmscope-vm-native-0.1.0-20261214T084509Z.tar.gz` 的 `bin/kmscope` 为
`-rwxr-xr-x`、其余文件 `-rw-r--r--`、目录 `drwxr-xr-x`；`.sha256` 与
Windows 侧 `Get-FileHash` 独立复算一致；包内 15 项，含
`target/profile.json` 与 `target/probe.json`，不含 `build/`、`sessions/`、
`参考文档/`。

