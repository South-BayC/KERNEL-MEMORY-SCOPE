# KERNEL-MEMORY-SCOPE

<p align="center">
  <img alt="C11" src="https://img.shields.io/badge/C-11-blue">
  <img alt="eBPF" src="https://img.shields.io/badge/eBPF-libbpf-orange">
  <img alt="Linux" src="https://img.shields.io/badge/Linux-5.8%2B%20%7C%20perf%20fallback-lightgrey">
  <img alt="Tests" src="https://img.shields.io/badge/tests-17%2F17-brightgreen">
  <img alt="License" src="https://img.shields.io/badge/license-GPL--2.0-blue">
</p>

Linux 内核内存全链路观测与智能诊断系统（`kmscope`）。

> 当前进度：**P0 核心功能已全部实现**。能力探测、eBPF Heap 采集、
> Object Ledger、Buddy 分析、规则引擎与质量系统、性能测量、调用栈指纹、
> 路径过滤、JSON 报告、**会话持久化、report/analyze、会话对比（diff）、
> 配置文件、status/stop、snapshot --once** 均已实现。
>
> 仓库只保留源码、测试与文档；`build/`、`build-target/`、`dist/`
> `sessions/` 是运行产物，按需生成。

## 验收状态（2026-12-14，x86_64 真机）

| 项目 | 结果 |
|---|---|
| 单元测试 | 宿主构建与目标构建各自 `ctest` **17/17**，无 warning/error |
| 集成回归 | L0+L1 **116 PASS / 0 FAIL / 2 SKIP**（SKIP：共享目录不支持 chmod） |
| 真实负载 60 秒（`--stacks --bulk-free`） | `duplicate_alloc=4`、`unmatched_free=84`（1.66%）、补采命中 721、提交/队列丢弃 0 |
| 部署包 | `scripts/package.sh` 按需生成 `dist/kmscope-<target>-<version>-<时间>.tar.gz`（权限 0755/0644，附 SHA-256） |
| 仍未验证 | ARM64 运行时；真实页面分配失败覆盖率（本机无 fault injection） |

60 秒会话的质量仍是 `DEGRADED`：规则只要存在 `duplicate>0` 或 `unmatched>0`
就降级。剩余量来自会话外释放与工具自身 kprobe 分配，不是链路丢失
（丢失率为 0）。

## 架构与数据流

内核事件 → 用户态账本 → 规则诊断 → 可回放会话，每一层都有自洽性校验：

```mermaid
flowchart LR
    subgraph K["内核态"]
        direction TB
        TP["tracepoint<br/>kmalloc / kfree"]
        KP["kprobe / kretprobe<br/>kfree_rcu sheaf · page-fail"]
        RB[("BPF Ring Buffer<br/>或 perf_event_array")]
        TP --> RB
        KP --> RB
    end

    subgraph U["用户态（C11）"]
        direction TB
        Q["有界事件队列"]
        L["Object Ledger<br/>哈希账本 + 复用缓存"]
        FP["路径指纹<br/>bpf_get_stackid → 符号化"]
        WT["窗口序列 + 质量模型"]
        RE["规则引擎<br/>证据 / 限制 / 建议"]
        S[("会话 JSON<br/>12 个文件")]
        R["report / analyze / diff / TUI"]
        Q --> L
        L --> FP
        L --> WT
        FP --> RE
        WT --> RE
        RE --> S
        S --> R
    end

    RB --> Q
```

三条硬约束，任一不成立都不输出结论：

| 约束 | 形式 |
|---|---|
| 事件守恒 | 取出事件 = 零地址 + 页失败 + 补采未命中 + 账本处理 |
| 字节不变式 | 活动字节 = 累计分配 − 累计释放 |
| 结论抑制 | 质量 `DEGRADED/INCOMPLETE` 时只给风险信号，不判定泄漏 |

## 关键实测结果

### 从 102 万次“重复分配”到个位数

约 100 万次 timerfd 创建/关闭，同一内核、同一负载脚本：

![duplicate_alloc 补采与去重前后](docs/assets/duplicate-ab.svg)

| 阶段 | `duplicate_alloc` | 说明 |
|---|---|---|
| 补采前 | **1,025,452** | `kfree_rcu` 的 SLUB sheaf 路径无 tracepoint |
| 启用 `--bulk-free` | **9** | 命中账本 999,604 次，降幅 99.9991% |
| 大对象双触发去重 | **3** | 剩余为真实地址复用；链路丢弃 0 |

### 页面分配失败调用栈（Order ≥ 4）

失败返回时内核没有 `struct page *`，但**调用者栈是真实可采的**。入口 kprobe 只对
`Order ≥ 4` 的请求抓栈，避免给高频低阶分配增加 unwind 开销：

```mermaid
flowchart LR
    A["入口 kprobe<br/>__alloc_frozen_pages_noprof"] -->|"Order ≥ 4"| B["bpf_get_stackid<br/>存进该 tid 的 LIFO 帧"]
    B --> C["返回 kretprobe<br/>返回 NULL 判失败"]
    C --> D["失败事件 40 B<br/>带 stack_id"]
    D --> E["会话落盘前<br/>kallsyms 符号化"]
    E --> F["page_fail.json<br/>samples[].stack"]
    F --> G["report 文本 / TUI 第 2 页"]
```

![页面失败调用栈链路验证](docs/assets/page-fail-stack.svg)

真机采集到的失败栈（THP 路径）：

```text
__alloc_frozen_pages_noprof+0x1 <- vma_alloc_folio_noprof+0x6d
<- vma_alloc_anon_folio_pmd+0x37 <- __do_huge_pmd_anonymous_page+0x2f
<- do_huge_pmd_anonymous_page+0xa0 <- __handle_mm_fault+0x720
<- handle_mm_fault+0x13d <- do_user_addr_fault+0x1d2
<- exc_page_fault+0x81 <- asm_exc_page_fault+0x27
```

边界写清楚：低阶失败不采栈，报告显示“未采集”；栈获取失败同样显示未采集，
不补空帧；上图的失败事件由合成注入制造（报告里带 `synthetic` 标记），
**只能证明链路正确，不能当作真实失败覆盖率**。

复现这套链路只需三步，不需要 `CONFIG_FAULT_INJECTION`：

```bash
# 1) 合成注入构建（宏只影响探针判定，不改变产品默认行为）
cmake -S . -B build-synth -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=1
cmake --build build-synth -j

# 2) 制造 Order-9 请求：256 MiB 匿名映射 + MADV_HUGEPAGE，逐页触碰后 DONTNEED
cat > /tmp/thp-hog.c <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>

int main(void)
{
    const size_t len = 256UL << 20;
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (madvise(p, len, MADV_HUGEPAGE) != 0)
        perror("madvise");
    for (int r = 0; r < 4; r++) {
        for (size_t i = 0; i < len; i += 4096)
            p[i] = (char)r;
        madvise(p, len, MADV_DONTNEED);
    }
    munmap(p, len);
    return 0;
}
EOF
gcc -O1 -Wall -o /tmp/thp-hog /tmp/thp-hog.c

# 3) 采集 12 秒，第 4 秒起跑负载；会话落在 sessions/ 便于复核
sudo ./build-synth/kmscope start --duration 12 --page-fail --stacks \
     --inject-synthetic --session-dir sessions &
sleep 4; /tmp/thp-hog; wait
```

产物里的 `synthetic: true` 与 `synthetic_injected == total` 是判读前提：
满足这两条才说明"本次观测期内没有混入真实失败"，否则数据不可用于链路结论。

### 工程指标

| 维度 | 实测 |
|---|---|
| 峰值吞吐 | **172,345 事件/秒**；60 秒处理 **10,303,257** 条 |
| 链路可靠性 | 内核提交失败 **0**；用户态队列丢弃 **0** |
| 账本规模 | 1,048,576 槽位 / **56.1 MiB**；活动字节不变式成立 |
| 处理延迟 | 90.3% < 1 µs；最大 1.33 ms（60 秒真实负载） |
| 失败调用栈 | Order-9 失败 **3,072** 条，样本环保留 **1,024/1,024** 全部带 `stack_id` 并符号化 **100%**（合成注入，仅链路验证） |
| 验收 | 17 套单测 × 2 构建；L1 116 项集成检查；部署包按需生成并附 SHA-256 |

### 诊断输出示例

```text
诊断结论
==================================================
  数据质量            : DEGRADED
  质量判定依据
    - 重复分配 4 次：已启用 --bulk-free 补采且链路无丢弃，残留多为真实地址复用
    - 未匹配释放 84 次：可能为会话外分配或未采集的分配路径（如 kmem_cache_alloc）
  事件丢失率          : 0.00%（工程质量指标，非统计学置信度）
  时间对齐            : 已评估（最大抖动 11.95 ms / 标称 1000.0 ms）
  采集连续性          : 已评估（漏采 0 次 / 最大间隔 1011.95 ms）
  调用栈获取成功率    : 99.96%
  窗口聚合            : 12 个窗口，覆盖 57 秒（末窗口不完整，按实际事件时间计）

  [RULE-QUALITY-001] 观测数据不完整
    严重度: warning
    质量  : DEGRADED
    证据:
      - 重复分配 4 次：已启用 --bulk-free 补采且链路无丢弃，残留多为真实地址复用
      - 未匹配释放 84 次：可能为会话外分配或未采集的分配路径（如 kmem_cache_alloc）
      - 丢失率 0.00%（基于已观测事件数）
    限制:
      - 质量状态是规则化判定，不是统计学置信概率（§16.3）
      - COMPLETE 不表示绝对无误，只表示当前观测范围内未发现已知关键问题
    建议检查方向:
      - 降低事件速率或增大 Ring Buffer / 队列容量后重测
```

注意它没有把 `DEGRADED` 说成“泄漏”，也没有把补充探测说成因果证据；
这是项目的措辞纪律：**只报告观测事实、限制与下一步检查方向**。

## 当前已实现

| 能力 | 状态 | 说明 |
|---|---|---|
| `kmscope caps` | ✅ | 能力矩阵探测，支持 text / json 输出 |
| `kmscope start` | ✅ | 路线 A：eBPF 采集 + 账本 + Buddy + 规则 + 栈热点 + **自动保存会话**；配置 `collector.enable_heap=false` 时进入路线 B（Buddy-only） |
| `kmscope report` | ✅ | **从会话文件重放报告**（不需 root，不接触内核） |
| `kmscope analyze` | ✅ | **从会话文件给出可复核判读** |
| `kmscope diff` | ✅ | **对比两次会话的账本与指纹指标**（text 对照表 / json 差异对象） |
| `kmscope --config` | ✅ | **JSON 配置文件**（类型/范围/未知字段全校验） |
| `kmscope status` | ✅ | **查询采集是否在运行**（读 pid 文件，不需 root） |
| `kmscope stop` | ✅ | **发送 SIGTERM 并等待退出**（发信号前核对进程名，防 pid 复用误杀） |
| `kmscope snapshot` | ✅ | **一次性读取 `/proc/buddyinfo`**，输出 Zone/Order 表；同时解析 `/proc/pagetypeinfo` 的迁移类型分布（Order>=4 汇总，通常需 root），支持 text / json |
| 单元测试 | ✅ | 17 套；宿主构建与目标构建**各自**跑 `ctest` 均应为 17/17（断言数以各测试程序输出为准） |

测试套件：

| 套件 | 覆盖 | 本轮变化 |
|---|---|---|
| `test_phase0` | 能力探测 | 新增能力矩阵重放 |
| `test_phase1` | Heap 采集与传输 | 布局夹具改为按当前期望表生成；新增“内核多出无关字段须容忍”用例 |
| `test_phase2` | 账本 12 个必测用例 + 诊断 | — |
| `test_phase3` | Buddy 公式与风险判定 | — |
| `test_phase4` | 规则引擎与质量（S1–S9 模拟数据） | 新增跨层开关 |
| `test_phase5` | 性能测量 | — |
| `test_phase6` | 调用栈与符号表（含扩容、溢出与无栈释放回归） | 新增 window_growth 与解析统计 |
| `test_phase7` | 路径过滤 | — |
| `test_phase8` | JSON 报告与按节渲染 | 新增 Buddy 原始序列、逐窗口序列、§11.4 字段、迁移类型首末汇总 |
| `test_phase9` | JSON 解析器 | — |
| `test_phase10` | 会话持久化（含 ID 唯一性 200 次回归、目录冲突重试、时长/数据源往返） | 新增指纹算法元数据往返 |
| `test_phase11` | 配置文件 | — |
| `test_phase12` | pid 文件（独占创建、残留接管、损坏不覆盖、归属校验、防注入） | — |
| `test_phase13` | Buddy 一次性快照渲染（文本/JSON、等效页、转义、异常行） | — |
| `test_phase14` | 会话对比与扁平键名扫描（缺失≠0、delta 为 null、JSON 可解析） | 新增可比性提示 |
| `test_phase15` | 窗口序列与覆盖时长（容量滚动、跨窗推进、观测空洞） | **新增模块** |
| `test_phase16` | `/proc/pagetypeinfo` 解析（真实双表夹具、可疑行、列数不符、权限错误）与 Order>=N 迁移类型汇总 | **新增模块** |

具体断言数请以 `./build/test_phaseN` 末尾的「检查项: N」与 `ctest` 输出为准；
本表不再抄写数字，避免代码改动后与文档脱节。

`caps` 覆盖的探测项：

- 目标系统信息：内核 release、架构、主机名、CPU 数、基础页大小、uid/euid
- BTF：`/sys/kernel/btf/vmlinux` 存在性、可读性、魔数校验（0xEB9F）
- tracefs：根目录定位、events 可读性、子系统/事件计数
- 候选 Tracepoint：目录存在 → `format` 可读 → 必需字段校验 → 布局完整性
- eBPF：CAP_BPF / CAP_SYS_ADMIN、`unprivileged_bpf_disabled`、
  最小 ARRAY map 与 RINGBUF map 的实际创建测试
- Buddy：`/proc/buddyinfo` 可读性与解析（多 Node/Zone/Order），
  `/proc/pagetypeinfo` 存在性
- CMA：`/proc/meminfo` 的 CmaTotal/CmaFree、`CONFIG_CMA`、debugfs 线索
- 汇总结论：是否具备路线 A 前置条件；否则给出 Buddy-only 可行性判断

## 构建

```bash
cd KERNEL-MEMORY-SCOPE

# 阶段 1 需要 vmlinux.h（从目标内核 BTF 生成，不入库）
./scripts/gen_vmlinux.sh

cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j"$(nproc)"
```

依赖：`gcc`、`clang`（编译 BPF）、`libbpf-dev`、`libelf-dev`、`bpftool`。

加载路径选择（默认 manual）：

```bash
cmake -S . -B build -DKMSCOPE_LOADER=skeleton   # 改用 bpftool skeleton
```

运行单元测试：

```bash
ctest --test-dir build --output-on-failure

# 目标构建会注入目标 format 生成的布局期望表（例如 7.x 的 kmalloc 含 node），
# 因此目标构建目录也必须单独跑一遍；布局测试按当前期望表生成夹具。
ctest --test-dir build-target/<target> --output-on-failure
```

### 目标板适配（交叉构建）

同一套代码可以面向不同板子构建，差异收敛为 `profiles/<name>.json`。
完整设计见 [`docs/portability-design.md`](docs/portability-design.md)。
**全流程由 `kmscope target` 完成，不依赖 Python。**（先完成上一节的构建。）

```bash
# 1) 交互生成目标 profile（native / cross、架构、工具链、内核来源）
./build/kmscope target config --name vm-native

# 2) 在目标板上探测事实（读 tracefs/kallsyms 需要 root）
sudo ./build/kmscope target probe --profile profiles/vm-native.json

# 3) 生成目标 vmlinux.h、能力宏与 CMake 配置（读 /sys/kernel/btf 需要 root）
sudo ./build/kmscope target gen --profile profiles/vm-native.json

# 4) 用目标配置构建（独立 build 目录）
./build/kmscope target build --profile profiles/vm-native.json

# 5) 打包部署物（binary + bpf.o + 目标配置 + sha256）
scripts/package.sh vm-native
```

强制走 perf 通道（验证 <5.8 回退路径）：

```bash
sudo ./build/kmscope target gen --profile profiles/vm-native.json --transport perf
```

对照说明：

- eBPF 字节码与宿主架构无关；用户态才需要交叉编译器；
- `vmlinux.h` 必须来自**目标内核**（BTF 或 `vmlinux`），不能复用宿主机的；
- 交叉模式会额外生成 `toolchain.cmake`，`target build` 会自动带上；
- 运行期仍以 `kmscope caps` 的实测能力为准，构建期只决定“能否编”。

### 终端交互界面

板端不需要 Python：界面与工具是同一个 C 二进制。

```bash
sudo ./build/kmscope tui        # 采集需要 root；只看报告可普通用户
```

菜单：

1. **快速体检**：10 秒采集（自动加 `--bulk-free`），结束后直接给结论与下一步；
2. 自定义采集：先进入**采集选项**（↑/↓ 选择，空格/回车切换开关或修改数值），
   可配置时长、`--stacks`、`--bulk-free`、`--cache-free`、`--page-fail`、
   `--diag-duplicate`、Ring Buffer、队列、排除路径；确认后进入实时仪表盘；
3. 最近会话：**会话诊断面板（六页）**，n/p 翻页、q 返回，详见下节；
4. **目标配置与构建**：profile 交互配置、probe、gen（可选强制 perf）、build，
   全部调用同一二进制的 `target` 子命令，无需 Python；
5. 停止采集；
6. Buddy 一次性快照；
7. 能力与环境（内核/BTF/tracefs/权限）；
8. 指标与结论说明。

#### 会话诊断面板

选中一个历史会话后进入六页诊断视图，全部直接读该会话的 JSON，不重新采集：

| 页 | 内容 | 数据来源 |
|---|---|---|
| 1 | 会话元数据、数据源、分配/释放配对、字节不变式 | `meta.json`、`ledger.json`、`quality.json` |
| 2 | 高阶页失败：失败总数、Order 直方图、进程（PID/GFP/NID）、失败调用栈 | `page_fail.json` |
| 3 | 活动对象路径 Top 5、窗口增长、栈获取成功率、指纹溢出 | `stacks.json` |
| 4 | 生命周期异常、质量四态与判定依据、队列/结构计数、Buddy 趋势 | `ledger.json`、`quality.json`、`stats.json`、`buddy.json` |
| 5 | 规则证据、限制、确定性建议与下一步命令 | `rules.json`、`meta.json` |
| 6 | A↔B 对比：账本与质量算差值，Buddy / 页面失败并排不算差值 | 两侧会话 JSON |

键位：`n`/`p` 翻页（`j`/`k`、方向键、空格同样可用），`q` 返回，第 6 页按 `a` 选基线会话。

缺失态是显式的，不拿 0 冒充：

- 未采集 → `未采集`（例如没开 `--page-fail`、`--stacks`）；
- 采集失败 → 显示具体原因，不显示空表；
- 失败调用栈只对 `Order >= 4` 采集，低阶显示“未采集（仅 Order>=4）”；
- 样本环满时提示“仅保留最近 N 条”；
- CMA 分配失败标注“未实现（仅能力探测）”。

##### 第 1 页实测数值（`20261215-043048-343307301-5425-0`，12.9 秒会话）

| 字段 | 值 |
|---|---|
| 运行 / 采集 / 事件跨度 | 12.9 s / 12.6 s / 12.1 s |
| `alloc` / `free` | 4,583 / 2,610 |
| 活动对象（字节） | 2,015（121,328） |
| 峰值活动对象 | 2,029 |
| 未匹配 / 重复 / 去重 / 复用 | 110 / 68 / 0 / 1,933 |
| 字节不变式 | ✓ 121,328 = 2,227,935 − 2,106,607 |
| 数据源 | `heap + buddy + stacks + page_fail`（未开 `--bulk-free` / `--cache-free`） |
| 数据质量 | `DEGRADED`（重复 68 与未匹配 110 导致，丢失率仍为 0.00%） |

##### 第 2 页原样输出（同一次会话）

```text
╭─ 会话诊断 ─────────────────────────────────────────────────────────────────╮
│ 会话 20261215-043048-343307301-5425-0                                      │
│ 第 2/6 页 · 高阶页失败                                                     │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 页面分配失败 ─────────────────────────────────────────────────────────────╮
│ 失败总数 3119   观测 13 秒   样本 1024 条                                  │
│ 样本环已满：更早的失败样本被覆盖，仅保留最近样本                           │
│  Order 1=12 Order 2=34 Order 3=1 Order 9=3072                              │
│ 参数缺失 0   入口 122002   入口漏配对 286   栈溢出 132                     │
│ 探针: 内核条目 12/12   启动自检入口 101544                                 │
│ 合成注入 3119 条：只验证记录与上报链路，不是真实失败证据                   │
│ 高阶页失败请求（Order>=4）:                                                │
│   PID 5428（pid:5428）  Order 9  ×1014                                     │
│        GFP 0x3d24ca   NID 0                                                │
│ 失败调用栈（最近样本）:                                                    │
│   Order 9 / pid 5428:                                                      │
│ __alloc_frozen_pages_noprof+0x1 <- vma_alloc_folio_noprof+0x6d <-          │
│ vma_alloc_anon_folio_pmd+0x37 <- __do_huge_pmd_anonymous_page+0x2f <-      │
│ do_huge_pmd_anonymous_page+0xa0 <- __handle_mm_fault+0x720 <-              │
│ handle_mm_fault+0x13d <- do_user_addr_fault+0x1d2 <- exc_page_fault+0x81   │
│ <- asm_exc_page_fault+0x27                                                 │
│   Order 9 / pid 5428:（栈与上一条相同，此处省略）                          │
│ 数据边界：只统计失败请求；成功的高阶分配不记录                             │
│ CMA 分配失败：未实现（仅能力探测，不做结论）                               │
╰────────────────────────────────────────────────────────────────────────────╯
n 下一页 · p 上一页 · q 返回
```

这屏能自证的三件事：

- `synthetic_injected == total == 3119`：本次**全部**是合成事件，没有混入真实失败；
- `Order 9 = 3072`、`入口 122002`、`入口漏配对 286`、`栈溢出 132` 四个数互不矛盾：
  高阶请求确实进了入口暂存，漏配对与栈溢出都有独立计数，不是"差额不明"；
- `探针: 内核条目 12/12` = 6 CPU × 2（入口 + 返回），覆盖全核才敢说"失败总数完整"。

`启动自检入口 101544` 的口径必须说清楚：它是**自检窗口内全系统的入口次数**，
不是自检自身独占的触发数（系统其他分配同样计入），不能当作"自检触发 10 万次"来引用。

##### 第 3 页原样输出（截取 Top 3，第 4、5 名是同一组 kprobe 注册路径）

```text
╭─ 会话诊断 ─────────────────────────────────────────────────────────────────╮
│ 会话 20261215-043048-343307301-5425-0                                      │
│ 第 3/6 页 · 活动对象路径                                                   │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 指纹汇总 ─────────────────────────────────────────────────────────────────╮
│ 路径 10   活动对象 2015   活动字节 121328   溢出 0                         │
│ 栈获取成功 4515 / 缺失 0（100.00%）                                        │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 活动字节 Top 5 ───────────────────────────────────────────────────────────╮
│ 1. 768 对象 / 55296 字节 / 窗口增长 +0                                     │
│ __kmalloc_cache_node_noprof+0x29f <- __get_vm_area_node+0xbc <-            │
│ __vmalloc_node_range_noprof+0xb8 <- __vmalloc_node_noprof+0x4e <-          │
│ objpool_init_percpu_slots+0x1fa <- objpool_init+0xff <-                    │
│ rethook_alloc+0xdc <- register_kretprobe+0xf1 <-                           │
│ __register_trace_kprobe.part.0+0xba <- create_local_trace_kprobe+0xf5 <-   │
│ perf_kprobe_init+0x33 <- perf_kprobe_event_init+0x43 <-                    │
│ perf_try_init_event+0x56 <- perf_init_event+0xfe <-                        │
│ perf_event_alloc+0x3da <- __do_sys_perf_event_open+0x34e <-                │
│ __x64_sys_perf_event_open+0x22                                             │
│ 2. 72 对象 / 10944 字节 / 窗口增长 +5472                                   │
│ __kmalloc_cache_noprof+0x2ac <- vmw_user_fence_create+0x76 [vmwgfx] <-     │
│ vmw_execbuf_fence_commands+0x89 [vmwgfx] <- vmw_execbuf_process+0x817      │
│ [vmwgfx] <- vmw_execbuf_ioctl+0x105 [vmwgfx] <- drm_ioctl_kernel+0xb7 <-   │
│ drm_ioctl+0x2ec <- vmw_generic_ioctl+0xc2 [vmwgfx] <-                      │
│ vmw_unlocked_ioctl+0x15 [vmwgfx] <- __x64_sys_ioctl+0xa5 <-                │
│ x64_sys_call+0x1250 <- do_syscall_64+0xd9 <-                               │
│ entry_SYSCALL_64_after_hwframe+0x76                                        │
│ 3. 135 对象 / 9720 字节 / 窗口增长 +792                                    │
│ __kmalloc_cache_noprof+0x2ac <- kernfs_fop_open+0x34d <-                   │
│ do_dentry_open+0x13e <- vfs_open+0x2a <- do_open+0x2b7 <-                  │
│ path_openat+0x119 <- do_file_open+0xe0 <- do_sys_openat2+0x7d <-           │
│ __x64_sys_openat+0x54 <- x64_sys_call+0x222a <- do_syscall_64+0xd9 <-      │
│ entry_SYSCALL_64_after_hwframe+0x76                                        │
╰────────────────────────────────────────────────────────────────────────────╯
n 下一页 · p 上一页 · q 返回
```

**Top 1 是采集器自己，这一条必须点名。** `perf_event_open → perf_kprobe_init →
register_kretprobe → rethook_alloc → objpool_init` 正是 kmscope 注册 kprobe 时
内核侧的分配，Top 4（768 × 8 字节的 vmalloc 页表）同源。也就是说
2,015 个活动对象、121,328 字节里约一半来自探针自身。

这不是隐藏的缺陷，而是**自查污染**：工具观测的对象包含它自己。它同时是最硬的
证据——能把这条路径一路符号化到 `objpool_init`，说明栈采集与符号表是真的在工作。
所以读这一页时，判断标准是"有没有出现**与探针无关**的路径在窗口内持续增长"：
上表第 2 名 `vmwgfx` 围栏对象的窗口增长 `+5472` 就是这类信号，第 1、3、4、5 名的
`窗口增长 +0 / +792` 则主要是采集期一次性建立的开销。

##### 第 6 页原样输出（A/B 为 `sessions/` 下两次真实采集会话）

```text
╭─ 会话诊断 ─────────────────────────────────────────────────────────────────╮
│ 会话 20261215-043048-343307301-5425-0                                      │
│ 第 6/6 页 · 历史会话对比                                                   │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 会话 A → B ───────────────────────────────────────────────────────────────╮
│ A 20261215-034536-806603409-5102-0                                         │
│ B 20261215-043048-343307301-5425-0                                         │
├────────────────────────────────────────────────────────────────────────────┤
│ 指标            A            B            Δ                                │
│ duplicate       88           68           -20                              │
│ unmatched       65           110          +45                              │
│ active_objects  1973         2015         +42                              │
│ active_bytes    120415       121328       +913                             │
│ quality      A DEGRADED / B DEGRADED                                       │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 页面侧（开关可能不同，不计算差值） ───────────────────────────────────────╮
│ page_fail    A 已采集 / B 已采集                                           │
│ fail_count   A 3103 / B 3119                                               │
│ buddy_risk   A none / B none                                               │
│ 质量状态不同不代表谁更好：时长、采样率与开关不同都会影响口径               │
╰────────────────────────────────────────────────────────────────────────────╯
n 下一页 · p 上一页 · a 选择基线 A · q 返回
```

B 比 A 多开了 `--stacks`，两次采集的时长与负载也不完全相同，因此只有账本与质量
指标计算差值；页面失败与 Buddy 只并排展示，**不给出"谁更好"的差值**。

实时仪表盘分五块：

- **设备**：主机、内核、架构、CPU、页大小、内存可用/总量、负载、uptime；
- **采集**：传输通道、窗口数、取出/入账速率、取出→入账/过滤丢弃条数、进度、采集进程 RSS；
- **对象账本**：alloc/free、活动/峰值、重复/未匹配/复用/去重、活动趋势线（按区间归一化并标出低→高）；
- **页面状态**：Order≥4 空闲块（含“较首帧”变化）与总空闲页；
- **当前判读**：根据当前数据给出“风险信号级”结论与下一步建议（措辞不越界）。

实际终端输出（2026-12-13，30 秒普通负载，文本回放）：

```text
KERNEL-MEMORY-SCOPE · 实时采集
──────────────────────────────────────────────────────────────────────────────
╭─ 设备 ─────────────────────────────────────────────────────────────────────╮
│ Southbay · 7.0.0-44-generic                                                │
│ x86_64 · 6 CPU · 4096 字节页                                               │
│ 内存 6.0 / 7.7 GiB 可用   负载 0.05   运行 57 小时                         │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 采集 ─────────────────────────────────────────────────────────────────────╮
│ 传输 ringbuf   窗口 5   取出 1114 条/秒   入账 704 条/秒                   │
│ 传输取出 32441 → 入账 20496（过滤/丢弃 11945）                             │
│ 采集 29.1 / 30 秒  [███████████████████░] 97.0%   采集进程 RSS 28 MiB      │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 对象账本 ─────────────────────────────────────────────────────────────────╮
│ alloc 10849   free 9647   活动 1078 (0.1 MiB)   峰值 1105                  │
│ 重复 661   未匹配 543   复用 4490   去重 6                                 │
│ 活动对象趋势 1→1080 ▁▁▂▂▂▃▃▃▄▄▄▅▅▅▅▅▆▆▆▆▆▆▇▇▇▇▇▇█▇                         │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 页面状态（Buddy） ────────────────────────────────────────────────────────╮
│ Order>=4 空闲块 1222   较首帧 +0   总空闲 451978 等效页（3 Zone）          │
│ 说明：Order>=4 是高阶连续页；它的变化只是风险信号，需失败证据才能归因      │
╰────────────────────────────────────────────────────────────────────────────╯
╭─ 当前判读 ─────────────────────────────────────────────────────────────────╮
│ 重复分配 661（占 alloc 6.09%）：多为延迟释放漏采或地址复用，不能据此判定泄 │
│ 漏                                                                         │
│ 未匹配释放 543（占 free 5.6%）：存在 alloc 漏采或会话外分配，账本覆盖不完  │
│ 整                                                                         │
│ 未启用 --bulk-free：kfree_rcu 延迟释放未补采，重复分配会偏高               │
│ 未启用 --stacks：只能看到总量，无法回答“哪条分配路径在涨”                  │
╰────────────────────────────────────────────────────────────────────────────╯

  活动对象 ≠ 泄漏；重复/未匹配说明采集覆盖不完整。
  Ctrl-C：有序停止并打印完整摘要。
```

> 回放自 2026-12-13 的 30 秒会话；当前版本的折行策略已改为优先在标点处断开。

数据来源：`start --live-status` 每秒写一次 JSON；设备/内存/负载由界面直接读
`/proc`（不额外增加采集线程）。采集结束后按 `quality.json` / `rules.json`
显示结论、证据、限制与建议命令。

**三个时长分开显示**：`运行 / 采集 / 事件跨度`。采集时长从 attach 前开始、
到停止完成（detach + 线程 join）收口，含附加与收尾开销；事件跨度是首末事件
时间差，**必然 ≤ 采集时长**（否则说明事件时间基或收口位置有问题）。

## 使用

```bash
# 文本能力矩阵（建议以 root 运行，否则 eBPF 相关项会显示权限不足）
./build/kmscope caps

# JSON 报告，写入文件
./build/kmscope caps --format json --out build/phase0/caps.json

# 启动采集：Heap 事件 + Object Ledger + Buddy 快照趋势
# 需要 root（eBPF 加载），Ctrl-C 或 --duration 到期停止
sudo ./build/kmscope start --duration 20

# 附加：重复分配诊断（采集 duplicate 的完整上下文）
sudo ./build/kmscope start --duration 20 --diag-duplicate

# 附加：补采延迟释放（验证 kfree_rcu/kvfree_rcu 是否是漏采的释放路径）
sudo ./build/kmscope start --duration 20 --diag-duplicate --bulk-free

# 采集调用栈并按分配路径聚合热点（开销较大）
sudo ./build/kmscope start --duration 20 --stacks

# 排除噪声路径（虚拟机图形驱动），只看真实业务分配
sudo ./build/kmscope start --duration 20 --stacks \
    --exclude vmwgfx --exclude ttm --exclude drm

# 用配置文件采集（参数写在文件里，便于复用与存档）
sudo ./build/kmscope start --config kmscope.json

# 按目标设备校准判定门槛（§15.3，写进 analysis.thresholds）
sudo ./build/kmscope start --config calibrated.json

# 路线 B：Buddy-only（关闭 Heap，不加载 eBPF，普通用户可运行）
./build/kmscope start --duration 30 --config buddy-only.json

# 额外写出 JSON 报告（供脚本 / 可视化消费）
sudo ./build/kmscope start --duration 20 --stacks --json build/session.json

# 后台采集（工具不 daemon 化，需要后台时自己交给 shell）
sudo nohup ./build/kmscope start --duration 300 >build/kmscope.log 2>&1 &

# 查询 / 停止（在另一个终端）
./build/kmscope status
sudo ./build/kmscope stop

# 一次性 Buddy 快照（不需要 root，不接触 eBPF）
./build/kmscope snapshot --once

# 快照 JSON，写入文件
./build/kmscope snapshot --once --format json --out build/buddy.json

# 从会话文件重放报告（不需要 root，不接触内核）
./build/kmscope report --session sessions/20261122-153045-123-4567

# 从会话文件做判读
./build/kmscope analyze --session sessions/20261122-153045-123-4567

# 对比两次会话（A 为基线，B 为改动后）
./build/kmscope diff --a sessions/20261122-153045-123-4567 \
                     --b sessions/20261122-161230-987-1234

# 对比并写出 JSON（可接 CI / 脚本）
./build/kmscope diff --a sessions/before --b sessions/after \
                     --format json --out build/diff.json

# 分级压力测试（只测量，不判定通过/失败；见 docs/stress-and-perf-baseline.md）
sudo ./scripts/stress_test.sh

# 只读环境摸底脚本
./scripts/check_env.sh

# 功能契约集成测试（只判退出码/文件齐全/等式/JSON 合法；见 docs/integration-test.md）
./scripts/integration_test.sh

# 追加真实 eBPF 采集（需要 root，默认 10 秒）
sudo ./scripts/integration_test.sh --with-ebpf

# 页面分配失败成因调查（对照实验；会自动选择 fault/thp 模式）
sudo ./scripts/exp_page_fail.sh

# 开发机无 CONFIG_FAULT_INJECTION 时，用合成注入验证上报链路
# （需先以 -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9 重新构建）
# 变量必须写在 sudo 之后：sudo 默认 env_reset，前置赋值会被丢弃
sudo KM_EXP_LOAD=synthetic ./scripts/exp_page_fail.sh

# 候选 Tracepoint 详细核查（保存每个 format 原文）
./scripts/check_tracepoints.sh

# 符号表规模检查（确定 KM_SYMTAB_MAX 是否足够）
./scripts/check_kallsyms.sh

# §26.2 交付材料清单（整理已有产物，不生成假数据）
./scripts/collect_deliverables.sh
```

### 阈值配置（§15.3：规则阈值必须可配置）

默认值只用于初始运行，**不是普适科学阈值**。按目标设备与负载实测校准后写进配置：

```json
{
  "analysis": {
    "thresholds": {
      "heap_growth_min_windows": 5,
      "buddy_min_declines": 3,
      "min_observation_seconds": 30,
      "incomplete_loss_pct": 8,
      "double_emit_gap_us": 100
    }
  }
}
```

| 字段 | 含义 | 默认 | 允许范围 |
|---|---|---|---|
| `heap_growth_min_windows` | 活动对象连续增长几个窗口才触发 RULE-HEAP-001 | 3 | 2–64 |
| `buddy_min_declines` | 高阶块连续下降几次才触发 RULE-BUDDY-001 | 2 | 2–64 |
| `min_observation_seconds` | 最短观测时长，低于它不做增长判定 | 10 | 1–86400 |
| `incomplete_loss_pct` | 丢失率门槛（百分数），超过则质量升为 INCOMPLETE | 5 | 1–100 |
| `double_emit_gap_us` | 大对象 alloc 重投递去重窗口（微秒），0 表示关闭 | 100 | 0–1000000 |

越界或拼错键名会在加载时**直接失败**（不静默夹紧）。生效后的门槛会写进
会话 `config.json` 与 JSON 报告的 `config.rule_*` 字段，事后可复核当时的判据。

### 路线 B：Buddy-only（无 Heap / 无需 root）

配置文件关闭 Heap、保留 Buddy：

```json
{
  "collector": {
    "enable_heap": false,
    "enable_buddy": true
  }
}
```

```bash
./build/kmscope start --duration 30 --config buddy-only.json
./build/kmscope report --session sessions/<会话目录> --format text
```

- 不加载 eBPF、不创建采集器，只做 `/proc/buddyinfo` 快照、趋势与高阶页风险
- 不产生 Object Ledger / 窗口序列 / 堆栈热点；`stats.json` 的 Heap 计数全为 0，
  `meta.json` 的 `data_sources` 只含 `buddy`
- 报告明确声明「未启用 Heap 采集：本会话不具备对象级生命周期观测能力」
  （会话 `config.json` 的 `output.format` 默认是 `json`，看人读声明需显式
  `--format text`；JSON 报告里对应 `quality.reasons` 与 `data_sources`）
- 普通用户可运行；pid 文件默认从 `/run/kmscope.pid` 回退到
  `$XDG_RUNTIME_DIR/kmscope.pid` 或 `/tmp/kmscope-<uid>.pid`
- 若同时关闭 Buddy，启动直接拒绝（返回码 2），不创建空会话目录
- `/proc/pagetypeinfo` 通常仅 root 可读，非 root 时迁移类型段输出
  `available=false` 与原因，Buddy 基础快照不受影响

### 源码静态检查（开发辅助，不参与构建/运行）

以下脚本**只用于开发期质量检查**，不进入构建链，也不需要部署到目标板；
目标板运行 `kmscope` 本体不依赖 Python。

```bash
# 结构体字段引用 / 重复成员（重复成员曾导致编译失败）
python3 scripts/check_static.py

# 旧会话缺字段被渲染成 0（无历史会话时跳过，不判失败）
python3 scripts/check_session_compat.py

# 注释与代码一致性：常量 / 数值 / 函数名
python3 scripts/check_comment_sync.py

# §27 MVP 完成定义逐条核对（14 项；未构建时第 1 项显示 SKIP）
python3 scripts/check_mvp_definition.py
```

前三个已接入 `integration_test.sh` 的 L0，每次跑集成测试都会自动执行。
干净仓库（没有 `build/`、没有 `sessions/`）不会因为缺产物而失败，只会显示 SKIP；
构建/采集一次后重跑即可得到完整核对结果。

`start` 运行结束后输出十余段报告（部分段按开关出现），并把全部数据保存到
`sessions/<会话ID>/`。启动时会先做一次能力探测，结果写入 `capability.json`，
`report` 的文本与 JSON 输出都会带「能力矩阵」段。核心七组如下：

1. **采集统计**：分层列出内核侧 / 传输层 / 用户态的每个计数，含零地址事件守恒校验
2. **Object Ledger 账本统计**：活动对象、字节、各类异常计数、自洽性自检
3. **重复分配诊断**（仅 `--diag-duplicate`）：gap 直方图与成因分类；
   `--bulk-free` 另补采 `kfree_rcu` 延迟释放事件（6.18+/7.0 走 SLUB sheaf，
   其余走 `kmem_cache_free_bulk`；两条路径互斥，同时挂载）
4. **Buddy 页面状态分析**：最新帧明细、高阶页风险判定（含判读依据）、逐 Order 趋势，
   以及 Order>=4 的迁移类型首末对比（`/proc/pagetypeinfo`，通常需 root）
5. **诊断结论**：数据质量四态、规则结果（证据 / 限制 / 建议检查方向）
6. **工具自身开销**：CPU、RSS、事件速率、账本处理延迟分布
7. **分配路径热点**（仅 `--stacks`）：按活动字节排序的完整调用链，支持 `--exclude` 过滤

会话目录包含 12 个文件：`meta.json`、`config.json`、`capability.json`、
`stats.json`、`ledger.json`、`windows.json`、`buddy.json`、`stacks.json`、
`quality.json`、`rules.json`、`perf.json`、`page_fail.json`。未启用的数据源
（如 `--stacks` / `--page-fail`）仍会写出文件，并用 `enabled=false` /
`measured=false` 显式标记。可用 `report` / `analyze` / `diff` 随时重放与对比。
目录权限为 0700、文件为 0600（文件系统不支持 chmod 时自动降级）。

`buddy.json` 保存逐帧原始快照（`frames[]`），`windows.json` 保存逐窗口序列
（`series[]`）——趋势结论因此可以被任何人用会话文件重新算一遍，而不是只能
相信采集时的内存结论。

**会话权限**：目录 0700、文件 0600（§19.3）。以 `sudo` 采集时会话属主是 root，
普通用户无法直接读取——这是设计生效，不是缺陷。采集结束时会自动提示移交命令：

```bash
sudo chown -R "$USER:$USER" /path/to/session
```

文件系统不支持 `chmod`（如虚拟机共享目录 vboxsf/hgfs）时自动降级，并在
集成测试中记 SKIP 而非 FAIL。

脚本默认把产物写到 `build/` 下，不写入源码目录。

## 能力状态语义

| 状态 | 含义 |
|---|---|
| `AVAILABLE` | 已探测并通过基本验证 |
| `DEGRADED` | 可用但存在限制（字段缺失、部分不可读等） |
| `UNAVAILABLE` | 明确不存在或不支持 |
| `UNKNOWN` | 无法确认（例如权限不足导致无法区分"不支持"与"无权"） |
| `FAILED` | 尝试启用时失败 |

判定纪律（设计文档 §7、§16、§21）：

- 不依据内核版本号臆测能力，一律以实测为准；
- BTF 存在不等于 CO-RE 可用，仍需加载时验证；
- 事件目录存在不等于字段语义符合预期；
- Ring Buffer map 创建成功不等于消费链路已打通；
- CMA 不可用不阻塞 MVP，但**不得**用 DMA 指标替代。

## 目录结构（当前实际）

```
KERNEL-MEMORY-SCOPE/
├── CMakeLists.txt
├── config/             # 配置样板：default.json（路线 A）/ buddy-only.json（路线 B）
├── profiles/           # 目标配置：target gen / target build 的输入
├── dist/               # 部署包与 SHA-256（scripts/package.sh 生成，仓库不预置）
├── include/            # 公共头文件（含 event.h 内核/用户态共享结构）
├── bpf/
│   ├── mem_events.bpf.c    # eBPF 采集程序
│   └── CMakeLists.txt      # clang -target bpf 编译规则
├── src/
│   ├── main.c          # CLI 分发
│   ├── cli/            # 全部子命令：caps / start / status / stop / snapshot / report / analyze / diff
│   ├── util/           # 通用工具、fs、strbuf、/proc 解析、perf、symtab、pidfile、pagetypeinfo
│   ├── capability/     # 能力探测与报告渲染
│   ├── transport/      # 有界事件队列
│   ├── collector/      # 加载路径 A/B、布局核对、事件校验
│   ├── ledger/         # Object Ledger 对象生命周期账本
│   ├── buddy/          # Buddy 页面状态趋势与高阶页风险分析
│   ├── analyzer/       # 质量模型、规则引擎、路径指纹聚合、窗口序列
│   ├── report/         # JSON 报告渲染
│   └── session/        # 会话持久化与配置文件
├── tests/unit/         # test_phase0 ~ test_phase16（17 套）
├── scripts/            # 只读探测、vmlinux.h 生成、压力测试、集成测试、静态检查
├── docs/               # 阶段说明与设计决策记录
└── 设计文档/           # 设计文档 V1.1
```

后续阶段按设计文档 §24 逐步增加模块，不为形式完整提前创建空目录。
§24 建议的 `docs/capability-matrix.md` / `docs/test-plan.md` 内容分别落在
`README.md`「能力状态语义」与 `docs/integration-test.md`，不另开同名空文件。

## 已知边界

- 仅支持 Linux；**未在 ARM64 上验证**。移植需用目标内核 BTF 重新生成
  `vmlinux.h`（`./scripts/gen_vmlinux.sh`）；`__TARGET_ARCH_*` 按
  `CMAKE_SYSTEM_PROCESSOR` 自动选择。`-mcpu` 是 **BPF 指令集版本**
  （v1–v4，不是宿主架构），老内核 verifier 不支持新指令时用
  `-DKMSCOPE_BPF_MCPU=v1|v2` 重新配置。ARM64 运行时行为未实测
- **栈采集成功率实测 99.96%（60 秒真实负载，5,146/5,148）**；早期会话约
  92%~96%。缺失部分不进入热点列表。缺失原因**未定位**
  （`STACK_TRACE` map 未满、`null_addr_alloc=0` 已排除，
  最可能是 `bpf_get_stackid` 在某些上下文返回 `-EFAULT`），
  因此未按原因分类统计——报告只声明"有 N 条未覆盖"
- **默认只覆盖 kmalloc/kfree**：不含 `kmem_cache_alloc` 系列、vmalloc、
  `free_large_kmalloc` 等路径；`--cache-free` / `--bulk-free` 可实验性补采
  `kmem_cache_free` 与 `kfree_rcu` 延迟释放，默认关闭
- **`--bulk-free` 的 sheaf 事件记录在入队时刻**：对象真正回到 slab 还要等
  一个 RCU 宽限期；用于地址配对是安全的（宽限期内不可能被重新分配），
  但"活动对象"会略偏低，不得把该事件当作"回收已完成"
- **kfree 事件无大小**：必须查 alloc 记录，不能按 0 计算释放量
- **`kfree(NULL)` 占比随负载变化（实测 16.5%~60%）**：这是内核真实行为（大量代码直接
  `kfree(p)` 不判空），不属于数据异常，但不会进入对象账本。
  报告已输出守恒校验：`事件数 = 零地址 + 页失败 + 补采未命中 + 账本处理`
- **地址复用检测有漏检**：直接映射缓存 16384 槽位，冲突时后者覆盖前者
- **`duplicate_alloc` 的成因已定位并闭合**：内核 6.18/7.0 起
  `kfree_rcu()` 的 slab 对象走 SLUB sheaf 快路径
  （`__kfree_rcu_sheaf` → `rcu_free_sheaf` → static 的
  `__kmem_cache_free_bulk`），全程无 tracepoint，也不调用导出的
  `kmem_cache_free_bulk`。金丝雀实测：12000 次延迟释放对应 12321 次 sheaf
  入队、206 次捆排空（与 `sheaf_capacity=60` 精确吻合）、仅 3 次走导出批量
  符号。`--bulk-free` 同时挂 `__kfree_rcu_sheaf` 与
  `kmem_cache_free_bulk`（老内核/回落）；sheaf 返回 false 的极少回落会被
  两个探针各报一次，第二次只计入"补采未命中"，不影响账本。
  **A/B 实测（约 100 万次 timerfd 创建/关闭）**：`duplicate_alloc`
  从 1,025,452 降到 9（−99.9991%），补采命中账本 999,604 次，
  链路零丢弃、两轮守恒严格成立。未启用 `--bulk-free` 时数据质量仍标记为
  DEGRADED，不得据此输出泄漏结论。
- **大对象 tracepoint 双触发（已修复）**：内核对
  `size > 2 * 页大小` 的 kmalloc 会触发两次 tracepoint
  （`__kmalloc_large_node_noprof()` 内部一次，`__do_kmalloc_node()`
  返回后又一次；v6.12 起各版本一致）。账本按「同址 + 同大小 +
  同 PID/TID + 间隔 ≤ 去重窗口」识别为重投递，单独计入
  `double_emit_dropped`，不再误报 `duplicate_alloc`。窗口由
  `analysis.thresholds.double_emit_gap_us` 配置（默认 100us，0 关闭），
  并在采集摘要与报告中显式输出。
  **实测（2026-12-13，47 万对象）**：`double_emit_dropped=9`、
  诊断"疑似双触发"归零、`duplicate_alloc` 从 9 降到 3，
  链路零丢弃、守恒成立
- **`--bulk-free` 下的缓冲需求**：补采会把全系统 `kfree_rcu` 调用都采一遍，
  事件速率可达 18 万条/秒。默认 8 MiB Ring Buffer 与 65536 队列可能打满，
  表现为 `kernel_submit_fail_count` / `userspace_queue_drop_count` 非零，
  并因 free 丢失而**假性抬高** `duplicate_alloc`（实测曾到 2725）。
  高事件速率场景请显式加大：`--ring-buffer 67108864 --queue 524288`。
  但这组参数同时放大内存（Ring 64 MiB + 队列约 32 MiB + 账本约 56 MiB），
  内存受限目标不要照抄：先看实际事件速率，千级条/秒的场景默认值足够
  （实测 60 秒补采仅 18757 条记录、313 条/秒，默认缓冲不会丢）。
  守恒等式的差额精确等于 `userspace_queue_drop_count`，可据此判断该轮是否作废。
  采集摘要与 `report` 会在丢弃发生时就地打印告警，
  提示 `duplicate_alloc` 可能被高估，避免误判为账本逻辑缺陷
- **账本内存随队列容量线性变化**：初始槽位 = `2 × --queue`（默认 131072 槽位），
  每槽位 56 B，另加 128 KiB 地址复用缓存 —— 默认约 7.3 MiB；上限
  4,194,304 槽位 ≈ 224 MiB。内存受限的目标（如 512 MB 板）应同时调小
  `--queue`（TUI 采集选项里可直接改），不能只调 Ring Buffer
- **工具自身 attach 的分配会进入账本**：`--bulk-free` / `--page-fail`
  通过 kprobe 挂载，内核为探针分配的 trace 结构本身就是 kmalloc 对象；
  它们在会话结束后的 detach 阶段才释放，因此会以“活动对象 / 未匹配释放”
  的形式留在账本里（60 秒会话约数十个，热点中可见
  `alloc_trace_kprobe`、`bpf_perf_link_attach`）。这是全系统观测的固有边界，
  不影响多窗口趋势判定；若按 PID 过滤自身，会同时漏掉目标进程的真实分配，
  默认不做
- **传输通道在构建期按目标选择**：内核 ≥5.8 用 BPF Ring Buffer，更老内核用
  `perf_event_array`（`kmscope target gen --transport perf` 可强制，用于在 7.0 上验证回退路径）。
  会话 `config.json` 的 `transport` 字段记录实际通道；perf 路径**已在 7.0 上
  强制验证**（守恒成立），但**真实 <5.8 内核仍未实测**。`skeleton` 加载路径
  不支持 perf，<5.8 目标请用默认 `manual`
- **CMA 不可用**：本机 `CmaTotal=0`（未预留区域），只有统计口径、
  无分配事件，不输出任何 CMA 诊断结论
- **`/proc/pagetypeinfo` 同时用于 `snapshot --once` 与 `start`**：
  `snapshot` 输出瞬时迁移类型分布；`start` 在每次 Buddy 采样时汇总
  Order>=4 的迁移类型，只保留**首末两份**（避免逐帧 38 KB 膨胀），
  `report` 输出"块数 / 等效页 首帧 → 末帧"对比。它只解释"高阶块减少时
  是哪种迁移类型在减少"，仍不做因果结论（§12.5）
- **pagetypeinfo 的第二张表只识别、不采用**：文件末尾的
  `Number of blocks type ...`（已分配块数）会被正确识别并跳过，
  不计为解析错误；但它不作为数据源，本工具只使用"空闲页分布"那张表
- **迁移类型只做瞬时分布展示，不做分配成败归因**：Movable 块多不代表
  Unmovable 请求能成功，反之亦然；分配还受 Zone、标志与运行时约束影响（§12.5）
- **`window_growth` 是近似口径**：定义为"末窗口活动字节 − 首窗口活动字节"，
  只在一个窗口内出现的路径无定义（输出 `null`）。精确的逐窗口指纹曲线需要
  每窗口每指纹的快照（4096 × 64），内存代价过大，未采用
- **`symbolization_rate` 的分母是"实际渲染出的帧"**：不含栈结束的 0 与因缓冲
  不足未渲染的帧；符号表未加载时输出 `null` 而不是 0%
- **Buddy 多 Node 未实测验证**：代码支持多 Node，但测试机只有 Node 0，
  多 NUMA 节点场景仅有单元测试覆盖
- **Buddy 风险信号不等于确认碎片化**：没有分配请求或失败事件的证据时，
  只能输出风险信号（§12.5）。启用 `--page-fail` 后 RULE-BUDDY-001 的限制
  说明会给出实际失败次数，但仍**不把失败归因到具体 Zone**
- **页面分配失败事件需显式开启**：`--page-fail`（默认关闭）用
  **perf kprobe（逐 CPU 挂载）** 探测分配器入口，按内核版本三选一：
  `__alloc_frozen_pages_noprof`（6.16+ 热路径）→ `__alloc_pages_noprof`
  （6.11~6.15）→ `__alloc_pages`（5.x）；只挂最深的一个，返回 NULL 即判定失败。
  6.16 起公共入口全部汇入 `__alloc_frozen_pages_noprof`，仍挂在旧符号上
  只能收到极少数旧调用方的事件（实测 5 秒仅 18 次）
  **失败时没有 `struct page *`，因此无法记录最终 Zone / 迁移类型**，
  只给请求侧参数（order / gfp_flags / preferred_nid / pid / tid），不做因果结论。
  对 **Order >= 4** 的请求，入口 kprobe 会额外抓取请求侧调用栈
  （`bpf_get_stackid`），会话落盘前符号化为文本；低阶失败不采栈，
  避免给高频分配增加 unwind 开销。栈获取失败时显示“未采集”，不伪造路径。
  探针开销落在**全部**分配路径上（每次分配都要入口暂存 + 返回查询），
  栈采集只落在 Order>=4 的请求上，因此整体仍不默认开启
- **失败调用栈链路已验证**：合成注入 + THP 压测（256 MiB `MADV_HUGEPAGE`）
  下，3,072 次 Order-9 失败、样本环保留 1,024 条，全部带 `stack_id` 与符号化文本
  （`high_with_stack == samples_kept`），帧序为
  `__alloc_frozen_pages_noprof <- vma_alloc_folio_noprof <-
  vma_alloc_anon_folio_pmd <- __do_huge_pmd_anonymous_page <- __handle_mm_fault`。
  这只证明记录与上报链路正确，**不代表真实失败覆盖率**（合成数据在报告里带
  `synthetic` 标记）
- **采集器自身的分配会进入账本与指纹**：注册 kprobe 时
  `perf_event_open → perf_kprobe_init → register_kretprobe → rethook_alloc →
  objpool_init` 产生的内核分配被正常记账，实测占 12.9 秒会话活动字节约一半
  （768 对象 / 55,296 字节，另加 768 × 8 字节的 vmalloc 页表）。
  这是**自查污染**而非应用分配：读第 3 页时应关注"窗口增长非零且与探针无关"的路径，
  不能直接拿 Top 1 当应用热点
- **失败总数精确，但请求参数可能缺失**：入口探针可能被内核的 BPF 递归保护
  静默跳过（同一 CPU 已有 BPF 程序执行时），或该帧被栈溢出丢弃。
  这类失败**仍然计数**（`order` 用哨兵值标记为不可知），只进总数与时间轴，
  不进 Order 分布；`page_fail.json` 的 `unattributed_failures` 给出差额，
  满足 `total == Σorder_histogram + unattributed_failures`。
  真机重负载实测约 0.8% 的返回找不到入口帧，报告会输出无法归因的残差。
  嵌套分配中入口被跳过时，LIFO 弹栈可能与外层请求配对，
  因此 Order 分布只作请求形态参考，**失败总数不受影响**
- **kprobe 必须逐 CPU 挂载，不能用 libbpf 的 `attach_kprobe_opts`**：
  该 API 内部 `perf_event_open` 的 cpu 固定为 0，而内核按
  `this_cpu_ptr(call->perf_events)` 分区存储 perf event，
  因此它只能收到 CPU 0 的调用（实测 3 秒仅 `entry_seen=1`）。
  本项目直接 `perf_event_open(pid=-1, cpu=N)` 逐 CPU 挂载，与 bpftrace 做法一致，
  老内核同样适用；若任一 CPU 挂载失败则整组回滚并标不可用，
  不会把"部分 CPU 覆盖"当成全量覆盖
- **不能用 kprobe_multi/fprobe 替代**：fprobe 依赖 ftrace，
  而分配器入口（`__alloc_frozen_pages_noprof` / `__alloc_pages_noprof`）
  属热路径、无 ftrace 插桩，实测 `entry_seen` 恒为 0（完全不触发）
- **页面分配失败事件不可用时如实降级**：目标内核未导出符号或不允许 kprobe 时，
  能力矩阵标 `UNAVAILABLE`，`page_fail.measured=false`；
  skeleton 加载路径未实现该功能，启用时会显式拒绝而不是静默忽略
- **合成注入只能验证上报链路**：开发机内核未启用 `CONFIG_FAULT_INJECTION` 时，
  可用 `-DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER=9` 构建，运行时加 `--inject-synthetic`，
  把 order>=9 的成功返回在探针内伪装成失败。内核中的分配实际成功，
  请求侧不会出现失败，因此**不能与请求侧交叉验证**；
  `page_fail.json` 会标 `synthetic=true`，报告顶部给出警告。
  它证明"记录 → 聚合 → JSON → 报告"链路自洽，
  **不证明真实失败的覆盖率，也不构成碎片化因果证据**（§12.5）。
  默认构建不包含该逻辑，宏未启用时 `--inject-synthetic` 直接拒绝
- **路径过滤是子串匹配**：`--exclude drm` 也会匹配 `drm_kms_helper` 等，
  属有意取舍；报告会输出被过滤的数量供判断
- **`--exclude` 只在 `--stacks` 下有效**：没有调用栈就无法按路径过滤
- **集成测试需要人工触发**：eBPF 加载需要 root，无法在无特权 CI 中自动跑；
  L0（不需要 root）可随时执行 `scripts/integration_test.sh`，
  L1 需 `sudo ... --with-ebpf`；性能仍由 `scripts/stress_test.sh` 人工测量
- **路线 B（Buddy-only）不含 Heap 分析**：`collector.enable_heap=false` 时
  不加载 eBPF，Object Ledger / 窗口 / 堆栈热点均为空；`stats.json` 中的 0
  表示"未采集"，不是"采集到了空数据"（以 `meta.json` 的 `data_sources` 为准）
- **pid 文件默认路径按权限回退**：root 用 `/run/kmscope.pid`；普通用户用
  `$XDG_RUNTIME_DIR/kmscope.pid` 或 `/tmp/kmscope-<uid>.pid`。
  `start` / `status` / `stop` 需以同一身份运行，或显式传同一个 `--pid-file`
- **双源皆关会拒绝启动**：`enable_heap=false` 且 `enable_buddy=false` 时
  返回码 2，且在创建 pid 文件/会话目录之前退出，不留下空会话
- **`snapshot --once` 只做单次快照**：输出 Buddy 各 Order 的空闲块，
  以及 `/proc/pagetypeinfo` 的迁移类型分布（Order>=4 汇总），
  但**不做趋势判断**；趋势需 `start` 多次采样
- **`snapshot` 的迁移类型段可缺失**：`/proc/pagetypeinfo` 读取失败时，
  报告明确输出"不可用（原因）"而不是静默省略；此时 Buddy 快照仍有效
- **`/proc/pagetypeinfo` 通常仅 root 可读**：普通用户运行 `snapshot` 时
  迁移类型段会输出"不可用（无读权限（errno=…）；该文件可能仅 root 可读，
  可尝试 sudo）"，`caps` 对应标注"文件存在但当前用户无读权限（需 root）"；
  用 `sudo` 重跑即可看到真实分布
- **`status` / `stop` 不做 daemon 化**：`start` 仍是前台进程，
  需要后台时用 `nohup ... &`；`stop` 依赖 pid 文件，若采集进程被
  `SIGKILL`，残留文件会在下次 `start` 时自动接管，或由 `stop` 清理
- **`diff` 只做数值对比**：不做统计显著性检验，也不推断因果；
  两次会话的观测时长、负载、内核版本不同，差值不能直接当成"改动的效果"。
  指纹只比合计，不比较 `stack_id`（跨内核/跨符号环境不可比）；
  一侧未启用 `--stacks` 时，指纹差值输出 `null` 而不是 0。
  内核版本或指纹算法不一致时，文本与 JSON 都会显式标出，避免把环境差异
  读成回归
- **`windows.json` 的 `lost_cumulative` 只在末窗口有值**：丢失计数的权威来源是
  采集器内部计数（无跨线程同步），消费线程读它属于数据竞争，因此只在收尾
  阶段把累计值写入最后一个窗口，并用
  `lost_cumulative_last_window_only: true` 声明
- **逐窗口质量状态是会话级快照**：不是每个窗口独立评估的结果（丢失/异常
  计数没有逐窗口历史，做出来的细粒度数字不可信）
- **质量维度覆盖 §16.2 全部 11 项**：内核能力/数据源可用性、alloc/free 事件
  覆盖、Ring Buffer 提交失败、用户态队列丢失、事件格式异常、Ledger 异常、
  调用栈获取成功率、符号解析率、Buddy 快照成功率、时间对齐可信度、
  采集进程运行连续性。其中：
  - *时间对齐* 用 Buddy 快照时间戳计算相对标称间隔的最大抖动，
    超过标称间隔 50% 即降级（§14.1 要求无法证明可对齐时声明限制）；
  - *采集连续性* 按标称间隔折算漏采次数，`>0` 即降级；
  - 两者在未启用 Buddy 或快照少于 2 帧时标记「未评估」，报告输出 `null`
    而不是 0，区分"没检查"与"检查结果为 0"
- **符号解析率只在启用 `--stacks` 时有值**：未采栈时不评估该维度，
  避免把"没采栈"误判成"符号解析失败"
- **规则阈值默认值不是科学阈值**：默认（增长 3 窗口 / 下降 2 次 / 观测 10 秒 /
  丢失率 5%）只用于首次运行，须按目标设备实测校准后写进
  `analysis.thresholds`（§15.3）。生效门槛会写进会话 `config.json`
  与报告 `config.rule_*`，可事后复核

## 设计决策与调研记录

- [`docs/architecture.md`](docs/architecture.md)
  —— **§26.2 要求的架构图与数据流图**：分层架构、§5.2 十步时序、
  采集与分析解耦路径、会话文件布局
- [`docs/portability-design.md`](docs/portability-design.md)
  —— **目标板适配流水线**：Target Profile、probe→gen→build→run、
  构建期/运行期职责划分、32 位与无 BTF 边界、本机演练步骤
- [`docs/gates.md`](docs/gates.md)
  —— **§21 要求的 Gate A/B/C 书面记录**：逐条判定、证据位置、
  已知偏差与为此收窄的功能范围
- [`docs/phase1-heap-collection.md`](docs/phase1-heap-collection.md)
  —— 阶段 1 实现说明、布局核对机制、Gate A 判读
- [`docs/phase2-object-ledger.md`](docs/phase2-object-ledger.md)
  —— 阶段 2 账本实现、四个一致性难点及其"错误解法"对比、
  `duplicate_alloc` 的完整诊断过程（含被证伪的假说）
- [`docs/phase3-buddy-analysis.md`](docs/phase3-buddy-analysis.md)
  —— 阶段 3 公式推导与手算验证、三种风险状态、
  总空闲页容差判定、两个真实并发缺陷的记录
- [`docs/phase4-rules-and-quality.md`](docs/phase4-rules-and-quality.md)
  —— 质量四态与判定顺序、为什么不用加权评分、
  四条规则的触发条件与"共现不等于因果"的措辞纪律、S1–S9 数据集
- [`docs/phase5-perf.md`](docs/phase5-perf.md)
  —— 工具自身开销的三个维度、延迟分桶的边界语义、
  为什么只测量不判定、与压力测试文档的分工
- [`docs/phase6-stacks.md`](docs/phase6-stacks.md)
  —— stack_id 指纹、动态扩容与"静默冻结"事故、无栈独立类别、
  kallsyms 字符串池取舍、未知帧必须保留
- [`docs/stress-and-perf-baseline.md`](docs/stress-and-perf-baseline.md)
  —— 五级压力测试设计、为什么只测量不判定、
  实测基线与三个需要解释的反直觉现象
- [`docs/path-filter.md`](docs/path-filter.md)
  —— 为什么按调用路径过滤而非 PID、子串匹配的取舍、
  为什么过滤必须在报告阶段而非采集阶段
- [`docs/phase8-json-report.md`](docs/phase8-json-report.md)
  —— JSON 结构与六条实现纪律、两个"谎报"陷阱、越界读防御
- [`docs/phase9-11-session-and-config.md`](docs/phase9-11-session-and-config.md)
  —— 会话持久化、report/analyze 分工、配置校验策略、自研 JSON 解析器的 arena 设计
- [`docs/phase12-status-stop.md`](docs/phase12-status-stop.md)
  —— 为什么用 pid 文件而非 daemon 化、pid 复用误杀防护、残留与损坏文件的处置
- [`docs/phase13-snapshot.md`](docs/phase13-snapshot.md)
  —— `snapshot --once` 的定位、文本/JSON 结构、等效页公式与已知限制
- [`docs/session-diff.md`](docs/session-diff.md)
  —— 会话对比的指标范围、缺失≠0、为什么不用退出码表达"不可比"、
  为什么单独抽出扁平键名扫描器
- [`docs/integration-test.md`](docs/integration-test.md)
  —— L0/L1 两层集成测试、只判硬契约、指纹等式为何以 overflow 为条件、
  为什么缺 python3 记 SKIP 而不是 FAIL
- [`docs/reference-projects-and-lessons.md`](docs/reference-projects-and-lessons.md)
  —— 参考项目调研、可借鉴模式及其"何时才值得实现"的触发条件

后者明确记录了：**为什么坚持用 Tracepoint 而非 Kprobe**、
**为什么不预先引入 CO-RE 兼容层**、**RK3588 适配的四步预案**，
以及**每项改进的验证前提**，避免在无验证环境时引入无法验证的复杂度。

---

## 许可证

本项目以 **GNU General Public License v2.0** 发布，全文见根目录 [`LICENSE`](LICENSE)。
eBPF 程序在加载时声明 `GPL`（`char LICENSE[] SEC("license") = "GPL";`），
与项目许可证一致。如需改用其他许可证，需同时评估 BPF 侧的 GPL 兼容要求。
