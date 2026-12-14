# 阶段 3：Buddy Analyzer 页面状态趋势分析

对应设计文档 V1.1 §12（Buddy 页面状态与碎片化分析）、
§20.3（Buddy 解析测试）、§23「阶段 3」验收标准。

## 定位

本项目有两条独立观测链路：

| 链路 | 数据形态 | 回答的问题 |
|---|---|---|
| Heap（阶段 1–2） | **事件流**（alloc/free） | 哪些对象被分配、哪些没被释放 |
| **Buddy（阶段 3）** | **快照序列**（周期性采样） | 物理页在 Order 维度上如何分布、高阶块是否在减少 |

**关键区别**：事件描述"发生过程"，快照描述"某时刻的状态"（§1.3）。
两者不可混为一谈，也不能用同一套聚合逻辑。

## 为什么这一层重要

它是**路线 B（Buddy-only）的兜底能力**（§21.2）。

即使 Heap 链路完全不可用（无 BTF、无 tracepoint、权限不足），
只要 `/proc/buddyinfo` 可读，本模块就能独立交付：

- 多 Zone / Order 的空闲块分布
- 跨快照的趋势变化
- 高阶页资源风险信号

**这不需要任何内核观测能力**，是纯用户态文件解析 + 数学计算。

## 公式与手算验证

### B_k：单个 Order 的估算空闲字节（§12.3）

```
B_k = N_k × 2^k × P
```

其中 `N_k` 是 Order k 的空闲块数，`P` 是基础页大小。

**手算例**（页 4096）：

| Order | 块数 | 计算 | 结果 |
|---|---|---|---|
| 0 | 1 | 1 × 2^0 × 4096 | 4,096 |
| 1 | 2 | 2 × 2^1 × 4096 | 16,384 |
| 4 | 3 | 3 × 2^4 × 4096 | 196,608 |

对应测试 `test_order_free_bytes`。

### B_zone：Zone 的等效空闲页数（§12.3）

```
Σ N_k × 2^k
```

**注意返回值语义**：本模块的 `buddy_zone_free_pages()` 返回**等效页数**，
不是字节数。需要字节数时用 `buddy_zone_free_bytes_of(z, page_size)`。

**为什么拆成两个函数**：页数是 Zone 的固有属性，`page_size` 属于帧层级。
分开后同一份数据可在不同页大小的平台上复用（x86_64 4K / ARM64 可能 64K）。

**手算例**：值 `{1,2,3,4,5}` 对应 Order 0..4

```
1×1 + 2×2 + 3×4 + 4×8 + 5×16 = 1 + 4 + 12 + 32 + 80 = 129 页
129 × 4096 = 528,384 字节
```

对应测试 `test_zone_free_bytes_pages`。

### C_m：目标 Order 及以上的理论可拆分块数（§12.4）

```
C_m = Σ_{k=m}^{K} N_k × 2^(k-m)
```

含义：把 Order≥m 的空闲块全部拆成 Order m 的块，理论上能得到多少块。

**手算例**：Order 4=1 块，Order 5=1 块

| 目标 | 计算 | 结果 |
|---|---|---|
| C_4 | 1×2^0 + 1×2^1 | 3 |
| C_5 | 1×2^0 | 1 |
| C_0 | (Order 0-3 全 0) + 1×2^4 + 1×2^5 | 48 |

对应测试 `test_split_capacity`。

### ⚠️ C_m 不是分配成功保证

这是**最容易被误读的指标**。§12.4 原文要求：

> 该值仅表示 Buddy 统计下的理论可拆分数量，不保证实际分配成功。
> 实际分配还受 Zone、迁移类型、分配标志和运行时约束影响。

实际分配失败的常见原因，都不在 C_m 的考量范围内：

- **迁移类型不匹配**：请求 `MIGRATE_MOVABLE` 但空闲块是 `MIGRATE_UNMOVABLE`
- **Zone 限制**：`GFP_DMA` 请求只能从 DMA Zone 分配
- **水位约束**：空闲页低于 `min` 水位时直接拒绝
- **碎片化以外的失败**：内存整体不足、`cpuset` 限制、NUMA 亲和性

因此报告中**必须**附带限制说明，不得把 C_m 当作"可用内存"。

## 三种风险状态

`enum buddy_risk_level` 有三态，**不能简化成布尔值**：

| 状态 | 含义 | 使用场景 |
|---|---|---|
| `BUDDY_RISK_NONE` | 未发现风险信号 | 数据充足且无连续下降 |
| `BUDDY_RISK_SIGNAL` | 风险信号（仅统计趋势） | 连续下降达阈值 |
| `BUDDY_RISK_INSUFFICIENT` | 数据不足，无法判定 | 帧数不够或完整帧不足 |

**为什么必须区分 `INSUFFICIENT` 与 `NONE`**：

- `NONE` = 我看了，没问题
- `INSUFFICIENT` = 我看的太少，不能下结论

把两者混为一谈，会让"采样不足"伪装成"系统健康"。这是诊断工具最危险的错误类型之一。

## 判定依据必须输出（`rationale`）

最初实现只输出"未发现风险信号"，这是**信息不完整**——使用者无法判断
是真的没风险，还是判定维度选错了。

现在所有状态都输出 `rationale`：

```
NONE:          "Order>=4 未出现连续 2 步下降；同期全系统 Buddy 空闲页 X → Y（Δ=Z）。"
SIGNAL:        "Zone Normal 的 Order>=4 块数 X→Y（Δ=Z，连续下降 N 步）；
                C_m 由 A 变为 B；同期该 Zone 总空闲页 X→Y。"
INSUFFICIENT:  "现有帧数 1，所需 3。"
```

原则：**结论必须能被使用者用同一份数据复核**。

## 关键设计：总空闲页的容差判定

### 碎片化的定义特征

```
总空闲基本不变 + 高阶块持续减少  →  碎片化（大块被拆成小块）
总空闲明显减少 + 高阶块减少      →  内存被消耗（不是碎片化）
```

**必须区分这两者**，否则会把"缓存填充导致的空闲减少"误诊为碎片化。

### 不能用 delta 的正负号判断（真实缺陷）

初版实现用 `delta < 0` 判定"内存被消耗"。实测数据暴露了问题：

```
总空闲页 836877 → 836876，Δ = -1101
```

`1101 / 836877 = **0.13%**`，这是采样噪声，却被判为"内存被消耗"。

**后果是漏报**：当真正的碎片化发生时（总空闲确实基本不变、高阶块在掉），
微小噪声会让判定器输出"内存被消耗"，**从而掩盖真正的碎片化信号**。

比误报更危险——因为它让使用者以为"没事"。

### 修复：相对量 + 容差

```c
#define KM_BUDDY_TOTAL_TOLERANCE_PCT 5.0

pct >  +5%  → BUDDY_TOTAL_INCREASING   (内存释放)
pct <  -5%  → BUDDY_TOTAL_DECREASING   (内存被消耗)
否则        → BUDDY_TOTAL_STABLE       (基本不变，可能碎片化)
```

**5% 的依据**：秒级窗口内 Buddy 波动通常远小于 5%；真实内存消耗
（如缓存填充）会在数十秒内累积到远超 5%。

**这个值应在目标设备上按实测校准**，不是普适阈值。

对应测试 `test_total_trend_tolerance` 覆盖三种情形：
`-1%` → STABLE（防漏报的关键）、`-50%` → DECREASING、`+50%` → INCREASING。

实测验证：

| 运行 | Δ | 百分比 | 判定 |
|---|---|---|---|
| 1 | -1101 | -0.13% | STABLE ✅ |
| 2 | +1245 | +0.15% | STABLE ✅ |

## 数据结构：全静态、零 malloc

```c
struct buddy_series {
    struct buddy_frame frames[512];   // 固定数组
    size_t count;
    size_t head;
    uint64_t overwritten;
};
```

内存占用约 **1.4 MB**（512 帧 × 16 Zone × 16 Order × 8 字节）。

**为什么用静态环形缓冲**：

| 方案 | 问题 |
|---|---|
| 每帧 malloc 一个有长度的数组 | 需要处理分配失败；长时间运行有泄漏风险 |
| 链表追加 | 无界增长，违反 §19.1 |
| **静态环形缓冲** | **无分配即无泄漏；容量天然有界；覆盖最旧帧** |

覆盖时递增 `overwritten` 计数，让使用者知道趋势窗口只覆盖最近 512 帧。

## 两级完整性标记

```c
struct buddy_frame {
    int complete;              // 整帧可用性
    struct buddy_zone_sample zones[...];  // 每 Zone 有独立的 complete
};
```

| 层级 | 含义 | 影响 |
|---|---|---|
| `frame->complete = 0` | 整帧不可用（读取失败） | 全部 Zone 退出趋势判断 |
| `zone->complete = 0` | 仅该 Zone 数据可疑 | 其他 Zone 仍参与判断 |

**为什么需要两级**：如果只有帧级标记，"某帧读取成功但单个 Zone 解析异常"
就无法表达——会退化成两种坏结果：把 0 值当真值（虚假暴降），
或作废整帧（丢失其他 Zone 的好数据）。

对应测试 `test_trend_zone_incomplete_ignored`：整帧完整但 Normal 这个 Zone
中间一帧不完整且值为 1，断言 Normal 保持 `100 → 100`（未被误导），
而 DMA 正常参与比较。

## 两个真实的并发缺陷（重要记录）

阶段 3 的算法本身很简单，但**线程与时间语义**出了两个 bug。它们的共同点是：
**单元测试完全覆盖不到**，只能靠端到端运行暴露。

### 缺陷 1：`--duration` 到期时进程死锁

**现象**：卡在"正在停止采集..."，无法退出。

**根因**：

```c
while (!ctx.stop_requested) {
    ...
    if (duration > 0 && elapsed >= duration) break;   // 正常结束
}
// 但 stop_requested 始终是 0！
pthread_join(buddy_tid, NULL);   // Buddy 线程仍在 while(!stop_requested)
```

- 消费线程能退出：`km_event_queue_close()` 唤醒阻塞的 `pop()`
- **Buddy 线程退不出**：它只在 `stop_requested` 变化时退出

因此 **Ctrl-C 能正常退出，`--duration` 自然到期就卡死**。

**修复**：停止时显式通知所有线程：

```c
ctx.stop_requested = 1;
pthread_mutex_lock(&ctx.stop_mu);
ctx.stop_flag = 1;
pthread_cond_broadcast(&ctx.stop_cv);   // 立即唤醒
pthread_mutex_unlock(&ctx.stop_mu);
```

### 缺陷 2：时钟源不匹配导致采样失控

**现象**：

```
采样间隔 / 采集次数 : 1000 ms / 144134
```

20 秒内采样 14.4 万次（预期 20 次），实际间隔 0.13 毫秒。
512 帧缓冲在 0.07 秒内被填满，**后续 19.9 秒全是覆盖**，
趋势分析实际只覆盖最初 0.07 秒的数据。

**根因**：

```c
clock_gettime(CLOCK_MONOTONIC, &deadline);   // ≈ 80000 秒（开机后）
pthread_cond_timedwait(&cv, &mu, &deadline); // 但 cv 默认按 CLOCK_REALTIME
                                             // CLOCK_REALTIME ≈ 1.79e9 秒
```

`80000` 在 `1.79e9` 看来是**遥远的过去**，每次都立即返回 `ETIMEDOUT`。

**为什么之前的 `nanosleep` 版本没问题**：`nanosleep` 接受**相对时长**，
与时钟源无关。改成绝对超时时引入了时钟源依赖，却没有同步设置条件变量的时钟。

**修复**：

```c
pthread_condattr_t attr;
pthread_condattr_init(&attr);
pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);   // 关键
pthread_cond_init(&ctx.stop_cv, &attr);
```

同时记录 `stop_cv_monotonic` 标志，让 `buddy_thread` 按实际时钟源构造 deadline；
`setclock` 失败时退回 `CLOCK_REALTIME` 并打印警告。

**这个 bug 比死锁更危险**：死锁会让进程明显不可用，很容易发现；
而采样失控时程序**正常运行、正常输出、报告看起来完整**，
只是里面的趋势分析基于 0.07 秒的数据。如果不核对"采集次数"这个数字，
很可能把无效结果当成交付物。

### 教训

> **多线程代码必须验证每个退出路径与时间语义。
> 单元测试只能覆盖纯计算逻辑，无法发现线程生命周期问题。**

具体到本模块，需要验证的退出路径有：
1. `--duration` 自然到期
2. Ctrl-C / SIGTERM 信号退出
3. 采集过程中出错
4. 快照解析失败（应继续，不应退出）

前两条已实测通过；后两条由代码结构保证。

## 测试覆盖

`tests/unit/test_phase3.c` 共 **102 项**检查：

| 分组 | 测试 |
|---|---|
| 公式 | `test_order_free_bytes`、`test_zone_free_bytes_pages`、`test_split_capacity` |
| 环形缓冲 | `test_series_ring_buffer`、`test_series_overflow` |
| 趋势 | `test_trend_declining`、`test_trend_rising`、`test_trend_fluctuating`、`test_trend_incomplete_frames_ignored`、`test_trend_zone_incomplete_ignored`、`test_trend_errors` |
| 风险判定 | `test_risk_insufficient`、`test_risk_none_stable`、`test_risk_signal_declining`、`test_risk_single_decline_not_enough`、`test_risk_rising_not_triggered`、`test_risk_multi_zone` |
| 容差 | `test_total_trend_tolerance` |
| 边界 | `test_zone_capacity_bound` |

**反例覆盖**是重点：单次下降不触发、上升不触发、波动时计数重置。
没有反例测试的规则等于没有测试。

全部为纯内存计算，不读取 `/proc`，不依赖内核版本。

## 实测数据（x86_64, 7.0.0-43-generic, 20 秒）

```
快照数                     : 19
采样间隔 / 采集次数        : 1000 ms / 19
解析失败次数               : 0
最新帧 Zone 数             : 3

最新帧各 Zone 明细
Node     Zone       Order>=4 块数 等效页数
0        DMA        4              3584
0        DMA32      757            750808
0        Normal     672            81291

高阶页风险判定（Order>=4，需≥3 帧，连续下降≥2 次）
  状态: 未发现风险信号
  依据: Order>=4 未出现连续 2 步下降；同期全系统 Buddy 空闲页
        834438 → 835683（Δ=1245）。
  限制: ...空闲页总量在容差内基本不变；此时若高阶块持续减少，
        即符合碎片化特征。
```

`Δ=+1245`（+0.15%）被正确判为"基本不变"，说明容差修复生效。

## 构建与运行

```bash
cd ~/shared/XRY/KERNEL-MEMORY-SCOPE
cmake --build build -j"$(nproc)"

# 纯计算测试，不需要 root
./build/test_phase3

# 端到端（Heap 部分需要 root，Buddy 部分不需要）
sudo ./build/kmscope start --duration 20
```

## 当前限制（必须如实声明）

1. **多 Node 未实测验证**
   本模块按 `node_name` 索引，代码支持多 Node；但测试机只有 Node 0，
   多 Node 场景**只有单元测试覆盖，没有真实设备证据**。
   报告中不得声称"已验证多 NUMA 节点"。

2. **风险信号不等于确认碎片化**
   即使输出 `SIGNAL`，也只表示"高阶块统计上在连续下降"。
   **没有分配请求或失败事件的证据时，不能声称"碎片化已导致分配失败"**（§12.5）。
   这条限制随每次 SIGNAL 结论强制输出。

3. **C_m 只是理论上限**
   不保证实际分配成功，理由见上文"公式与手算验证"末尾。

4. **容差 5% 是经验值**
   应在目标设备上按实测校准，不是普适阈值。

5. **趋势窗口有限**
   环形缓冲 512 帧，1 秒间隔约覆盖 8.5 分钟。更长的趋势需要降低采样频率
   或扩大容量（会线性增加内存）。

6. **不分析迁移类型**
   `/proc/pagetypeinfo` 尚未实现验证过的解析器，因此无法区分
   `MIGRATE_MOVABLE` / `MIGRATE_UNMOVABLE` 等迁移类型。
   这是评估碎片化的重要维度，缺失会影响结论精度。

7. **不采集分配失败事件**
   `mm_page_alloc` 的失败事件未采集，因此只能输出风险信号，
   无法确认"某个高阶分配确实失败了"。

## 下一步（阶段 4）

规则与质量系统：规则结构、S1–S9 模拟数据集、质量状态传播、
证据与限制输出。

设计文档 §20.4 明确要求：**模拟数据集测试必须在真实跨层规则开发前完成**。
这是阶段 4 的第一步，也是最关键的一步——**先证明规则在已知输入上行为正确，
再用真实数据验证**。
