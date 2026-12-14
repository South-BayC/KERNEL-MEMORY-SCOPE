# 阶段 2：Object Ledger 对象生命周期账本

对应设计文档 V1.1 §10（Object Ledger）、§20.2（12 个必测用例）、
§23「阶段 2」验收标准。

## 定位

账本是本项目与同类工具（如 huatuo 的 cgroup 级指标采集）的**核心差异点**：

| | 同类工具 | 本项目 Ledger |
|---|---|---|
| 观测粒度 | cgroup / page 级统计量 | **单个对象的生命周期** |
| 数据来源 | 周期性读取指标 | alloc/free **事件流配对** |
| 能否回答"谁没释放" | 不能 | 能（按调用路径聚合后） |
| 一致性处理 | 无此问题 | **核心难点**（见下） |

**但必须明确（§10.1）**：账本是"基于已观测事件建立的状态"，
不是内核真实对象状态的绝对镜像。任何输出都必须附带采集质量信息。

## 核心难点：一致性而非算法

账本的哈希表操作本身不难，难的是**在事件不完整时保持结论诚实**。
下面四个问题都有"看起来合理但错误"的解法。

### 难点 1：地址复用检测需要无界历史

判断"地址被释放后又被重新分配"，直觉做法是记住所有释放过的地址。
但这样内存无界增长，违反 §19.1。

对比三种方案：

| 方案 | 假阳性 | 假阴性 | 内存 | 采用 |
|---|---|---|---|---|
| 记录全部历史地址 | 无 | 无 | **无界** ❌ | ✗ |
| Bloom filter | **有** | 无 | 有界 | ✗ |
| **直接映射缓存** | **无** ✅ | 有 | 固定 ✅ | ✓ |

**为什么不能接受 Bloom filter**：它会把"从未释放的地址"误判为"已释放过"，
使 `address_reuse` 计数虚高。账本异常计数必须可信——**宁可漏检，不能误报**。

**实现**：16384 个槽位，索引 = `address % 16384`，只记录该槽位最近一次释放的地址。

```c
static int freed_cache_take(struct km_ledger *l, uint64_t address)
{
    size_t idx = address % l->freed_cache_size;
    if (l->freed_cache[idx] == address) {   /* 精确匹配才命中 */
        l->freed_cache[idx] = 0;             /* 命中即消费，避免重复计数 */
        return 1;
    }
    return 0;                                /* 槽位被覆盖 => 漏检 */
}
```

**必须声明的限制**：这是"**近期**地址复用检测"。
若两个不同地址映射到同一槽位，先释放的那个会被遗忘。
报告中不得声称"检测到全部地址复用"。

### 难点 2：重复 alloc 时该覆盖还是保留？

收到同地址的第二次 alloc（且无中间 free），有四种可能（§10.3）：
事件乱序、free 丢失、地址复用、数据源语义问题。

**错误做法**：用新记录覆盖旧记录。
**后果**：旧记录里的"分配时 PID/时间戳/size"永久丢失，无法还原，
也就永远无法判断到底发生了什么。

**正确做法**：保留原记录，只增加 `duplicate_alloc` 计数。
代价是活跃对象数可能偏离真实值——但这正是必须暴露的信息。

### 难点 3：free 的归属该用哪个 PID？

分配和释放经常发生在**不同进程**（如 A 进程分配、B 进程释放）。

**错误做法**：用 free 事件的 `pid` 作为归属。
**正确做法**：用 **alloc 记录中保存的分配时 `pid/tid`**（§10.4 第 4 条）。

测试用例 `test_different_pid` 专门锁定这一点：
alloc 来自 PID 1111，free 来自 PID 2222，归属必须仍是 1111。

### 难点 4：free 事件没有 size 怎么办？

我们的 `kfree` 路径**必然不提供大小**（`format` 只有 `ptr` 和 `call_site`）。

**错误做法**：按 0 字节统计释放量 → `active_bytes` 会持续虚增。
**正确做法**：查 alloc 记录，用它保存的 size（§10.4 第 5 条）。

不变式校验（`test_byte_accounting_consistency`）：

```
active_bytes == total_allocated_bytes - total_freed_bytes
```

## 数据结构与容量控制

### 活动对象表：开放寻址 + 线性探测

| 选择 | 理由 |
|---|---|
| 开放寻址（非链式） | 内存连续、无指针开销，容量固定后内存完全不增长 |
| 2 的幂容量 + 掩码取模 | 避免除法开销 |
| 墓碑标记（非直接清空） | 开放寻址删除必须保留墓碑，否则探测链断裂 |
| 负载因子 0.7 触发扩容 | 线性探测在 0.7 以上性能急剧退化 |

**容量上限**：默认 `1 << 22`（4,194,304 槽位）。每槽位 56 字节
（48 字节记录 + 1 字节状态，8 字节对齐），**上限内存 ≈ 224 MiB**；
初始容量由 `queue_capacity × 2` 决定（默认队列 65,536 → 131,072 槽位，
约 7 MiB）。实测 1,048,576 槽位时 `ledger.json` 的
`memory_bytes ≈ 56 MiB`，可用于核对。
达到上限后**拒绝插入并计数** `capacity_exceeded`，绝不无限增长。

### 墓碑计数必须维护

复用墓碑槽位时必须递减 `tombstones`，否则：
- 墓碑数虚高 → 提前触发扩容/重建
- 浪费内存和 CPU，且掩盖真实的容量压力

这个细节在初版实现中被漏掉，自查时发现并修正。

## 输出纪律

`start` 运行结束后输出账本统计，分为四段：

```
账本基础        alloc/free 计数、活动对象、活动字节、累计流量、峰值、时间跨度
账本异常        duplicate_alloc / unmatched_free / address_reuse /
                invalid_events / capacity_exceeded / zero_size_alloc
                （另有 double_emit_dropped：大对象 alloc 重投递去重计数，
                  属已修正的采集口径，不是异常）
账本资源        当前槽位 / 上限 / 内存占用
账本健康判读    规则化结论（不是加权评分）
```

### 会话结束时仍有活动对象 ≠ 泄漏

这是最容易出错的地方。输出中强制使用规定措辞：

```
i 会话结束时仍有 N 个活动对象（M 字节）：
  按规定只能称为「未观察到释放的对象」，不能称为泄漏。
  判定泄漏需多窗口持续增长 + 工作负载结束后不回落 + 数据质量足够（§10.7）。
```

### 异常计数的解释必须给全

`unmatched_free > 0` 不等于"有 bug"，可能是：

1. alloc 事件丢失（Ring Buffer 或队列丢弃）
2. 采集开始时对象已存在（会话外分配）
3. 该对象由未采集的分配路径创建（如 `kmem_cache_alloc`）

因此输出必须列出这些可能，而不是直接报警。

## 测试覆盖

`tests/unit/test_phase2.c` 逐条覆盖 §20.2 的 12 个必测用例：

| 用例 | 测试函数 | 关键断言 |
|---|---|---|
| 1. 单次 alloc+free | `test_single_alloc_free` | 活动对象 0→1→0，字节 0→128→0 |
| 2. 多次 alloc+free | `test_multi_alloc_free` | 100 分配 40 释放，字节数精确 |
| 3. alloc 后不 free | `test_alloc_never_freed` | 对象保留，且不判为泄漏 |
| 4. free 不存在地址 | `test_free_unknown_address` | `unmatched_free=1`，不计释放字节 |
| 5. 地址复用 | `test_address_reuse` | `address_reuse=1`，size 使用新值 |
| 6. 重复 alloc | `test_duplicate_alloc` | **原记录 size 未被覆盖** |
| 7. 丢 alloc 后 free | `test_lost_alloc_then_free` | `unmatched_free=1` |
| 8. 丢 free 后 alloc | `test_lost_free_then_realloc` | 判为 duplicate 而非 reuse |
| 9. 队列满 | （阶段 1 `test_phase1`） | 队列满计数正确 |
| 10. 不同 PID | `test_different_pid` | **归属 PID 为分配时 PID** |
| 11. 零大小/异常地址 | `test_zero_size_and_invalid_address` | 零大小入账，零地址不入账 |
| 12. 扩容与内存上限 | `test_capacity_and_growth` | 达上限后**内存不再增长** |

额外覆盖：

| 测试 | 验证点 |
|---|---|
| `test_tombstone_probing` | 墓碑不导致探测链断裂（删除中间元素后，后续元素仍可查到） |
| `test_byte_accounting_consistency` | `active = allocated - freed` 不变式 |
| `test_long_running_bounded` | 10 万次循环后内存零增长（§19.1） |

## 构建与运行

```bash
cd ~/shared/XRY/KERNEL-MEMORY-SCOPE
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j"$(nproc)"

# 账本单元测试（不需要 root）
./build/test_phase2

# 端到端：采集 + 账本
sudo ./build/kmscope start --duration 15
```

## 当前限制（必须如实声明）

1. **地址复用检测有漏检**：直接映射缓存容量 16384，
   冲突时后者覆盖前者。报告中不得声称"检测到全部复用"。
2. **无调用栈聚合**：`stack_id` 恒为 -1，因此无法按分配路径聚合活动对象。
   这是 Fingerprint（P1）的前置工作。
3. **账本无锁**：必须由单线程独占访问。当前消费线程单线程驱动，符合要求。
   若将来引入多消费线程，必须先加锁或改分片。
4. **无时间窗口聚合**：只有会话级总计，没有按窗口的趋势。
   属于 Timeline（阶段 4）内容。
5. **容量上限是硬边界**：超过后拒绝插入。
   若真实场景活动对象超过 419 万，需调大上限或接受 INCOMPLETE。

## 下一步（阶段 3）

Buddy Analyzer：`/proc/buddyinfo` 多窗口快照、Zone/Order 趋势、
高阶页风险指标（`B_k = N_k × 2^k × P`、`C_m(t) = Σ_{k≥m} N_k·2^{k-m}`）。
这部分是纯用户态解析，不依赖内核版本，可完全离线验证。

---

## duplicate_alloc 的定性过程（重要记录）

这一节记录一个真实的诊断案例，包含**一次错误的推断**被数据推翻的过程。
它的价值不在于结论，而在于展示"如何让证据约束结论"。

### 观测到的现象

| 运行 | duplicate_alloc | 占比 |
|---|---|---|
| 第 1 次（19 秒） | 148 / 15420 | 0.96% |
| 第 2 次（18 秒） | 193 / 19653 | 0.98% |
| 第 3 次（19 秒） | 430 / 19316 | 2.23% |

比例波动大，说明与具体工作负载路径相关，不能当作固定常数。

### 被推翻的假说：多核事件重排

**初始推断**（错误的）：BPF Ring Buffer 是单队列 FIFO，保证的是"写入顺序"
而非"事件发生顺序"，多核并发时应出现重排。

**推翻证据**：

| 证据 | 数值 | 含义 |
|---|---|---|
| 同 TID / 跨 TID | **407 / 23（94.7% 同 TID）** | **同一线程在同一 CPU 上顺序执行，物理上不可能重排** |
| 两次 alloc 时间差 | 平均 3386 ms，最大 16398 ms | 若仅是队列重排，应为微秒级而非秒级 |
| duplicate 后收到 free | 26 / 430（6%） | 若 free 只是晚到，比例应很高 |

**教训**：我最初忽略了一个更基本的推理——同 TID 意味着同 CPU、顺序执行。
如果我一开始想到这一点，就能直接排除该假说。

### 二分判据的设计

排除乱序后，剩余可能是"释放路径未进入采集"。但这需要直接验证，不能靠排除法。

判据构造：

| duplicate 地址是否曾以 `unmatched_free` 出现 | 含义 |
|---|---|
| 在 | free 被观察到了，只是早于 alloc → 时间顺序问题 |
| 不在 | free 完全没进入采集 → 覆盖范围问题 |

### 一次工具自身的缺陷（关键转折）

第一次诊断输出 `0/430`（全部"从未观察"），看似结论明确。但同时输出了：

```
unmatched 地址缓存发生 1595 次槽位覆盖（1889 次插入）
```

**84% 的槽位被覆盖**。根因是索引用了 `address % SLOTS`，而内核地址 8/16 字节对齐，
低位恒定 → 大量地址聚集到极少数槽位。**这个 `0/430` 是假阴性。**

修复：改用哈希扰动，容量从 8192 提升到 65536。

### 最终可信的结论

修复后重测：

```
二分判据
  free 曾被观察到: 0 条
  free 从未被观察到: 430 条
  unmatched 地址缓存被覆盖 8 / 1950 次，有效覆盖率 99.6%
两次 alloc size 相同 / 不同: 420 / 10（97.7% 相同）
```

**结论**：`duplicate_alloc` 源于**未采集的释放路径**，不是账本缺陷。

支撑：
- 覆盖率 99.6% → `0/430` 不再是假阴性
- 同 TID 94.7% → 排除重排
- size 相同 97.7% → 同一 slab 槽位被复用，说明 free 确实发生过

### 未能确定的部分（必须声明）

具体是哪条释放路径未被采集，**仅凭现有数据无法判定**。已知：
- `kfree()` 必然触发 `trace_kmem/kfree`（已采集）
- 因此部分对象**不是经由 `kfree()` 释放的**

候选路径（均未验证）：
- `kmem_cache_free(kmalloc_caches[...], p)` —— format 确认有 `name` 字段（`__data_loc`，offset 24）
- 大块分配走 `free_large_kmalloc()`
- 特定子系统内部批量回收

另有 `min 0.000 ms` 的一条 duplicate，与"tracepoint 双触发"假设相容，**无法排除**。

### 处置

按 §16.3：

```
duplicate_alloc > 0  →  数据质量 DEGRADED
报告声明：存在未采集的释放路径导致约 1%~2% 分配无法配对
禁止据此输出任何泄漏结论
```

### 实验结论：假说被证伪（重要）

`--cache-free` 验收实验的结果：

```
cache_free 补采诊断       : 触发 136506 次，产生事件 136481 条
    地址命中账本 / 未命中 : 0 / 136481
```

**13.6 万次 `kmem_cache_free` 事件中，没有任何一次命中账本的活动记录。**

这意味着：本次负载下，**不存在"kmalloc 对象经 kmem_cache_free 释放"的情况**。
原假说（`duplicate_alloc` 源于 `kmem_cache_free` 未采集）**被证伪**。

同时观察到 `duplicate_alloc` 从 234 降到 164，但这是**不可直接比较**的——
两次运行的工作负载路径不同（补采期间事件量翻倍，系统内部路径发生变化）。
不能据此认为补采改善了配对率。

### 该实验的价值

**这是一个有价值的否定结果**，理由：

1. **排除了一个主要嫌疑**。在此之前，"释放路径未采集"是最合理的解释；
   现在是"释放路径未采集，但**不是** kmem_cache_free 这条路"。
2. **缩小了剩余候选**。仍可能是：大块分配的 `free_large_kmalloc`、
   特定子系统的批量回收、或 tracepoint 双触发。
3. **避免了一个错误的工程决策**。如果没做这个实验，就可能在阶段 4
   的规则设计里把 `duplicate_alloc` 归因于 cache_free 路径，
   那会是基于错误前提的设计。

### 从该实验中学到的两个工程教训

**教训 1：发现自己在为同一方案反复打补丁时，应怀疑方案本身**

这个实验经历了三次失败：

| 轮次 | 失败原因 |
|---|---|
| 1 | `variable ctx access` —— verifier 拒绝变量偏移解引用 ctx |
| 2 | 改用 `bpf_probe_read_kernel_str` 后，读出的 cache 名是乱码 |
| 3 | 改为**地址匹配**（不依赖命名）后成功运行 |

前两次都在修"如何读 cache 名"。第三次换方案——**根本不需要 cache 名**，
因为账本本来就按地址索引。问题的消失方式说明：前两轮的方向是错的。

**教训 2：过滤必须在正确的位置**

第一版实现把 13.6 万条无关事件直接交给账本，导致：

| 指标 | 基线 | 污染后 | 影响 |
|---|---|---|---|
| `unmatched_free` | 1956 | 138416 | 失去诊断意义 |
| `free_events` | 19491 | 155352 | 统计失真 |
| `address_reuse` | 7125 | **4859** | **无关地址冲刷了复用缓存** |

`address_reuse` 下降最能说明问题：每个无关事件都会调用 `freed_cache_put`，
把记录真实复用关系的槽位挤掉。**过滤必须在事件进入账本之前完成**，
不能"先记账再判断"。

修正后使用 `ledger_is_tracked_address()` 预过滤，并有回归测试
`test_cache_free_prefilter` 锁定该行为。

### 待查方向（更新后）

| 候选原因 | 状态 |
|---|---|
| 多核事件重排 | ❌ 已排除（同 TID 94.7%） |
| free 早于 alloc 到达 | ❌ 已排除（覆盖率 99% 下 0/430 曾观察） |
| `kmem_cache_free` 路径 | ❌ **本次实验证伪** |
| 大块分配的 `free_large_kmalloc` | ❌ 源码核查已排除（直调 kfree 会先触发 tracepoint） |
| tracepoint 双触发（同一 alloc 报两次） | ✅ 已确认：大对象 kmalloc 重复触发（下一节），账本已去重 |
| 特定子系统内部延迟释放 | ✅ 已确认：`kfree_rcu` 延迟释放（A/B 见下一节） |

**本节记录的是第三次调查前的状态，结论已在下一节闭合。**
按 §16.3，未启用 `--bulk-free` 时 `duplicate_alloc > 0` 仍一律降级为
DEGRADED，并禁止据此输出泄漏结论；当前输出已正确执行该纪律。

### 第三次调查：延迟释放路径（已闭合）

对 `v6.12` / `v6.15` / `master` 的主线源码核查确认：

- `kfree()` 直调会在 `free_large_kmalloc()` 之前触发 `trace_kfree()`，
  因此"大块经直调 kfree 释放不被采集"不成立（早期候选被排除）。
- `kfree_bulk()` 是 `kmem_cache_free_bulk(NULL, size, p)` 的内联包装；
  而 `kmem_cache_free_bulk()` 的整个实现**没有任何 tracepoint**，
  对大块对象直接在 `build_detached_freelist()` 里调用
  `free_large_kmalloc()`，同样不留 trace。
- `CONFIG_KVFREE_RCU_BATCHED` 在 `mm/Kconfig` 中为 `def_bool y`
  （仅 `SLUB_TINY` / `TINY_RCU` 关闭），`kvfree_rcu` 的批量回收排空时
  正是调用 `kfree_bulk()`。

因此，"经 `kfree_rcu` / `kvfree_rcu` 释放的 kmalloc 对象不会产生
`kmem/kfree` 事件"是一个**确定存在的采集盲区**；它是否是本次
`duplicate_alloc` 的主因，仍需实测判定。

#### 版本差异：内核 6.18 起改走 SLUB sheaf（已实测确认）

真机内核 `7.0.0-43-generic` 上，`kvfree_call_rcu()` 已从
`kernel/rcu/tree.c` 移到 `mm/slab_common.c`，实现变为：

```c
if (!IS_ENABLED(CONFIG_PREEMPT_RT) && kfree_rcu_sheaf(ptr))
        return;                 /* slab 对象在这里就返回了 */
```

`kfree_rcu_sheaf()` → `__kfree_rcu_sheaf()`：对象进入 per-CPU `rcu_free`
捆（`sheaf_capacity`，小对象默认 60）；捆满后 `call_rcu(rcu_free_sheaf)`，
最终由 **static 的 `__kmem_cache_free_bulk()`** 完成释放——**全程无
tracepoint，也不调用导出的 `kmem_cache_free_bulk`**。导出的批量符号只在
sheaf 不可用时兜底（跨 NUMA 节点、cache 无 sheaves、取不到空捆）。

源码核对（v7.0 `mm/slub.c`）：`calculate_sheaf_capacity()` 为**所有**非
调试 cache 计算 sheaf 容量，`bootstrap_kmalloc_sheaves()` 额外为 kmalloc
cache 补上初始化，因此 kmalloc 对象同样走 sheaf 快路径。运行时可用
`/sys/kernel/slab/kmalloc-192/sheaf_capacity` 复核（应 > 0，否则说明该
缓存没启用 sheaves，对象会落到批量通道）。

金丝雀实测（`scripts/exp_kfree_rcu_load.py` 的同类负载：8×1500 个 epoll
监听项，关闭时每个 epitem 各触发一次 `kfree_rcu`）：

| 观测点 | 计数 | 对照 |
|---|---|---|
| `__kfree_rcu_sheaf` 入队 | 12321 | 负载约 12000 次 |
| `__kfree_rcu_sheaf` 返回 true | 12329 | ≈ 100% 走 sheaf |
| `rcu_free_sheaf` 捆排空 | 206 | 12321 / 60 = 205.4 |
| `kmem_cache_free_bulk` | 3 | 占比 0.024% |
| `kfree`（普通路径） | 30070 | 不受影响 |

**结论**：方向正确（延迟释放确实是盲区），但挂载点必须改。
`--bulk-free` 现在**同时挂载** `__kfree_rcu_sheaf`（单对象，读
`PT_REGS_PARM2`）与 `kmem_cache_free_bulk`：sheaf 返回 true 时对象不再进入
批量通道，返回 false 时才落过去。唯一会重复上报的情形是极少数回落：
入队探针已按"入队时刻"报过一次，稍后批量探针会再报一次；第二次必然
未命中账本（第一次已移除记录），只增加未命中计数，不污染账本。
诊断会标明实际生效的模式（`SHEAF` / `BULK` / `BOTH`）。
`__kmem_cache_free_bulk` 被编译器内联，不可挂。

#### 验证设计（A/B，实验前写死）

| 轮次 | 命令 | 观测 |
|---|---|---|
| 基线 | `kmscope start --duration 30 --diag-duplicate` | `duplicate_alloc` |
| 补采 | `kmscope start --duration 30 --diag-duplicate --bulk-free` | `duplicate_alloc`、`free_from_kfree_rcu`、命中/未命中 |

负载：`scripts/exp_kfree_rcu_load.py`。`struct timerfd_ctx` 由
`kzalloc_obj()` 从 kmalloc 分配（`fs/timerfd.c`），`timerfd_release()`
用 `kfree_rcu(ctx, rcu)` 释放——正好是"kmalloc 对象经 kfree_rcu 延迟释放"。
按 7.0 的结构体布局计算 `sizeof(struct timerfd_ctx)` 约 160 字节，
落在 **kmalloc-192**（不是 256）；若内核启用了
`CONFIG_RANDOM_KMALLOC_CACHES`，还会出现 `kmalloc-rnd-NN-192`。

完整运行步骤（VM 内，`build/` 已构建）：

```bash
ulimit -n 8192
sudo grep -w __kfree_rcu_sheaf /proc/kallsyms      # 期望有 T/t 一行
# 确认 timerfd_ctx 所在缓存确实启用了 sheaves（输出应 > 0）
for d in /sys/kernel/slab/kmalloc-192 /sys/kernel/slab/kmalloc-rnd-*-192; do
    [ -e "$d/sheaf_capacity" ] && \
        echo "$(basename "$d"): $(sudo cat "$d/sheaf_capacity")"
done

TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p build/exp_kfree_rcu/$TS

sudo ./build/kmscope start --duration 30 --diag-duplicate \
     --session-dir build/exp_kfree_rcu/$TS/baseline > build/exp_kfree_rcu/$TS/baseline.out 2>&1 &
sleep 2
python3 scripts/exp_kfree_rcu_load.py --seconds 25
wait

sudo ./build/kmscope start --duration 30 --diag-duplicate --bulk-free \
     --session-dir build/exp_kfree_rcu/$TS/probe > build/exp_kfree_rcu/$TS/probe.out 2>&1 &
sleep 2
python3 scripts/exp_kfree_rcu_load.py --seconds 25
wait
```

判定标准：

- 补采轮 `seen > 0` 且命中账本 > 0，且 `duplicate_alloc` 较基线下降 ≥80%
  → 延迟释放路径是该成因的主因，补采有效。
- `seen > 0` 但命中为 0 / duplicate 不降 → 该负载下不能解释，回到
  双触发与其它路径，不得强行归因。
- `seen == 0` → 探针未生效（查符号与挂载），实验不成立。
- 补采轮若出现 `kernel_submit_fail_count > 0` 或
  `userspace_queue_drop_count > 0`，说明补采事件把链路打满：
  此时 duplicate 的下降可能是"事件被丢弃"造成的假象，必须调大
  `collector.ring_buffer_bytes` / `user_queue_capacity` 后重跑，
  否则结果无效。

**语义限制**：sheaf 事件记录在入队时刻，对象真正回收还要等一个 RCU
宽限期；用于地址配对安全（宽限期内不可能被重分配），但"活动对象"会略偏低。

**实验干扰因素（必须一起记录）**：`--bulk-free` 会在每个 CPU 上多挂一条
kprobe，本身带来少量开销，理论上可能改变分配/复用时序，从而单独造成
`duplicate_alloc` 下降。因此：

- **机制证据**以"命中账本 > 0"为准（证明确有 kmalloc 对象经该路径释放）；
- 降幅 ≥80% 是**辅助**证据；若降幅中等，需复跑或将 `--batch` 减半，
  确认结果可重复后再下结论。

#### A/B 实测结果（内核 7.0.0-43-generic，2026-12-13）

运行前确认：`__kfree_rcu_sheaf` 存在（`T` 符号）；
`/sys/kernel/slab/kmalloc-192/sheaf_capacity = 60`，
16 个 `kmalloc-rnd-NN-192` 同样为 60（内核启用了
`CONFIG_RANDOM_KMALLOC_CACHES`）——timerfd_ctx（约 160 字节）所在缓存
全部启用了 sheaves。两轮负载各创建/关闭约 100 万个 timerfd。

| 观测点 | 基线（无 `--bulk-free`） | 补采（`--bulk-free`，模式 BOTH） |
|---|---|---|
| 负载对象数 | 1,026,900 | 999,000 |
| Ring Buffer 事件数 | 1,071,043 | 7,040,160 |
| 账本处理事件 | 1,068,625 | 2,038,733 |
| 补采未命中（丢弃） | 0 | 4,999,029 |
| **duplicate_alloc** | **1,025,452** | **9** |
| `probe_free_matched` | — | 999,604 |
| 探针 seen / emitted / skipped | — | 5,998,585 / 5,998,633 / 0 |
| `kernel_submit_fail_count` | 0 | 0 |
| `userspace_queue_drop_count` | 0 | 0 |
| 守恒等式 | 严格成立 | 严格成立 |

**判定（对照实验前写死的标准）**：

- `seen > 0` ✅、命中账本 999,604 > 0 ✅、duplicate 下降 **99.9991%**
  （1,025,452 → 9）≥ 80% ✅
  → **`kfree_rcu` 延迟释放未采集就是本次 `duplicate_alloc` 的主因，
  `--bulk-free` 补采有效。**
- 链路未被打满（`submit_fail=0`、`queue_drop=0`），降幅不是"事件被丢弃"
  造成的假象。
- 基线中 duplicate 占账本处理事件约 96%，与"每个 timerfd_ctx 的 free 都
  没被采集、每次地址复用都被判重复"完全吻合：1,025,452 / 1,068,625。
- `emitted > seen` 是 bulk 探针的正常现象：一次 `kmem_cache_free_bulk`
  调用可提交多个对象，sheaf 探针则是一对一。

**残余 9 条 duplicate 的分解**（诊断输出）：

- 6 条为同一 TID + 同 size + gap < 10us 的大对象 tracepoint 双触发
  （内核行为，已由账本去重，见下一节）；
- 2 条为真实地址复用；
- 其余 1 条未分类。

**结论：第三次调查闭合。** 延迟释放路径的盲区已被实测确认并补上；
Gate B 的 `duplicate_alloc` 偏差在启用 `--bulk-free` 后从约 96% 降到
0.0009%（9 / 2,038,733），并定位到最后一个独立成因（大对象双触发）。

#### 残余 duplicate 的根因：大对象 tracepoint 双触发（已修复）

内核 `mm/slub.c` 的 `__do_kmalloc_node()` 对
`size > KMALLOC_MAX_CACHE_SIZE`（即 `2 * 页大小`）的分配这样处理：

```c
ret = __kmalloc_large_node_noprof(size, flags, node);
trace_kmalloc(caller, ret, size, PAGE_SIZE << get_order(size), flags, node);
```

而 `__kmalloc_large_node_noprof()` 内部**已经**触发过一次
`trace_kmalloc()`。两次调用产生两条同地址、同大小、同线程、
间隔在微秒级的事件——是**同一次分配的重投递**，不是真实重复分配。
源码核对：v6.12 / v6.18 / v6.19 / v7.0 / master 全部如此。

**修法（账本入口定点去重）**：仅当同时满足下列条件时，判为重投递：

1. 地址相同、大小相同、PID/TID 相同；
2. 大小 `> 2 * 页大小`（小对象走 slab 缓存，只触发一次 tracepoint）；
3. 两条事件间隔 `<= double_emit_gap_us`（默认 100us，配置项
   `analysis.thresholds.double_emit_gap_us`，0 表示关闭）。

真实的大对象地址复用必须先经过一次释放，间隔远大于该窗口
（`kfree_rcu` 还要等 RCU 宽限期），因此不会被误吞。被去重的事件
单独计入 `double_emit_dropped`，在采集摘要、报告和 JSON 中都会输出，
**不是静默丢弃**。

**实测（7.0.0-43-generic，2026-12-13，去重上线后）**：

负载为 `scripts/exp_kfree_rcu_load.py --seconds 25 --batch 400`
（471,200 个 timerfd 对象），采集 30 秒，`--bulk-free --diag-duplicate`，
Ring Buffer 64 MiB、用户态队列 524,288：

| 观测点 | 值 |
|---|---|
| 事件数 | 3,321,328 |
| 账本处理 | 955,396 |
| 补采未命中（丢弃） | 2,362,737 |
| 补采命中账本 | 471,906 |
| 探针 seen / emitted | 2,834,463 / 2,834,643 |
| `kernel_submit_fail_count` | 0 |
| `userspace_queue_drop_count` | 0 |
| **`duplicate_alloc`** | **3** |
| **`double_emit_dropped`** | **9** |
| 诊断「疑似双触发」 | 0 条 |
| 丢失率 / 守恒等式 | 0.00% / 成立 |

判读：

- 上一轮残余的 6 条"同 TID + 同 size + gap<10us"在本轮**全部被去重**
  （`double_emit_dropped=9`，诊断里的双触发分类归零），
  `duplicate_alloc` 从 9 降到 3，剩余 3 条为真实地址复用
  （free 事件确实丢失或落在会话外）。**修复按预期生效。**
- 本轮链路零丢弃、守恒成立，所以这个降幅不是丢事件造成的假象。

**同一实验的环境陷阱（实测踩到）**：默认 8 MiB Ring Buffer 在
`--bulk-free` 下不够用。补采会把**全系统**所有 `kfree_rcu` 调用都采一遍
（本轮触发 283 万次，而负载自己只有 47 万个对象），事件速率可达
18 万条/秒。缓冲不足时 `kernel_submit_fail_count` 与
`userspace_queue_drop_count` 会同时非零，连带把 free 丢掉，
`duplicate_alloc` 会假性回升（曾实测到 2725）。守恒等式的差额**精确等于**
`userspace_queue_drop_count`，可据此判断本轮数据是否作废。
高事件速率场景请显式加大：`--ring-buffer 67108864 --queue 524288`。
采集摘要的账本段开头与 `kmscope report` 的采集统计段都会**显式打印**
这条告警（"本轮存在事件丢弃 … duplicate_alloc 可能被高估"），
避免把它误读成账本逻辑缺陷。

质量理由也随之按前提区分，不再一句"kfree_rcu 漏采"套到底：

| 前提 | 归因 |
|---|---|
| 未启用 `--bulk-free` | `kfree_rcu` 延迟释放路径未被采集（主因） |
| 已启用补采、且存在事件丢弃 | 丢弃导致 free 缺失，duplicate 被**高估**，非账本缺陷 |
| 已启用补采、链路无丢弃 | 残留为**真实地址复用**（free 落在会话外或未采集路径） |

这一区分是必须的：否则使用者会去打开一个**已经开着**的补采开关，
或者把真实复用误当成待修缺陷。数据质量里的 duplicate 归因也随之区分：
未启用补采 → 归因 `kfree_rcu` 漏采；已启用且有丢弃 → 归因丢弃；
已启用且无丢弃 → 归因真实地址复用。

单元测试 `test_double_emit_dedup` 覆盖三种情形：大对象去重、
小对象不去重、超窗口不去重；并验证 `km_ledger_match.dedup`
会把"重投递"与"真实重复分配/容量拒绝"区分开。

**窗口统计口径**：被去重的重投递**不计入窗口 alloc 数**。
消费线程在账本处理之后按 `match.dedup` 决定是否累加，
否则大对象密集负载下「alloc − free」会系统性偏正，
干扰 RULE-HEAP-001 的第二判据。真实 duplicate 与容量拒绝
仍是发生过的分配事件，照常计数。



---

## 第二次自我修正：二分判据本身存在结构性偏向

在准备进一步实验时，重新审视了那个"关键判据"，发现它**不可能给出有用的区分**。

### 推理

```
duplicate(A) 的定义 = alloc(A) 时 A 仍在账本中
A 仍在账本        <=> 从未有 free(A) 成功配对
free(A) 若配对成功 => A 被移除（置墓碑）=> 此后 alloc(A) 是 address_reuse
```

因此：**`duplicate(A)` 成立本身就意味着 "free(A) 没有正常配对上"**。

而"free 曾以 `unmatched_free` 出现"要求 free 早于首次 alloc 到达
（即会话外分配的孤儿 free），这是边缘情形。

**结论：`free_seen_as_unmatched ≈ 0` 是构造决定的必然结果，不是证据。**

原判据能证明的只有一件事：free 没有正常配对。
它对"为什么没配上"（未产生 / 传输丢失 / 重复投递）**完全无分辨力**。

### 修正：改用时间差分布

两个假说在 gap 分布上完全可分：

| 假说 | 预测的 gap 分布 | 其他特征 |
|---|---|---|
| **tracepoint 双触发** | 集中在 <10us（同一指令序列） | 同 tid、同 size 必然成立 |
| **真实复用** | 集中在 >=1ms（对象存活过） | size 可能相同（同 slab 槽位） |

而且**现有代码已经采集了 gap 数据**，只是只输出 min/avg/max。
平均值会被少数大值拉偏——实测"平均 3386 ms、最小 0.000 ms"，
0 间隔样本有几条完全看不出来。

### 新增的诊断输出

```c
#define KM_DIAG_GAP_BUCKETS 7   /* <1us <10us <100us <1ms <10ms <1s >=1s */
uint64_t gap_hist[KM_DIAG_GAP_BUCKETS];

/* 强证据组合 */
uint64_t likely_double_emit;  /* 同TID + 同size + gap<10us */
uint64_t likely_real_reuse;   /* 同size + gap>=1ms */
```

判读优先级改为：

1. **强证据组合**（gap 分布 + size/tid 交集）——主判据
2. 二分判据——**仅辅助**，且输出中明确标注其结构性偏向
3. 覆盖率 < 90% → 一律"无法判定"

### 为什么必须保留这段记录

旧的判据看起来很有说服力（"二分"、"关键"），但它是个**同义反复**。
如果不把它写清楚，后来者会继续按旧文档使用，重复同样的推理错误。

**这也是本项目的第三次同类教训**：判据必须能真正区分两种假说，
而不能只是复述已知条件。

---

## 第三次修正：判据不能过窄，也不能用占比划分机制类型

### 实测数据（30 秒会话，103 条 duplicate）

```
两次 alloc 时间差    : 最小 0.000 ms / 平均 13311.763 ms / 最大 27817.563 ms
  时间差分布:
    <1us            5  (  4.9%)
    <10us           1  (  1.0%)
    <100us          0  (  0.0%)
    <1ms            0  (  0.0%)
    <10ms           0  (  0.0%)
    <1s             5  (  4.9%)
    >=1s           92  ( 89.3%)
```

**双峰分布，中间完全空白。** 6 条在纳秒级，97 条在 10ms 以上。

### 发现的问题 1：`real_reuse` 要求同 size，丢掉 43 条

第一版判据写的是「同 size + gap>=1ms」。实测：

| 项目 | 数值 |
|---|---|
| size 相同 | 60 |
| size 不同 | 43 |
| gap>=1ms | 97 |
| 被归类为 real_reuse | 54 |

**那 43 条 size 不同的样本，gap 全部 ≥1ms，却因「size 必须相同」被全部丢弃**，
导致归类率仅 58%，被迫输出「无法判定」。

**为什么同 size 不必要**：

```
地址 A 在 t0 分配 64 字节，t+2s 分配 256 字节。
这中间必须发生过 free(A)——否则 A 仍被 kmalloc-64 占用，
内核不可能把同一地址再分配出去。
```

size 变化通常意味着整个 slab 页被归还后重新划给另一个 `kmalloc-N` 缓存，
**这本身就是"归还"的证据**。因此同 size 只是加分项（同槽位复用，证据更强），
不是必要条件。

修正后：`likely_real_reuse` 改为 `gap>=1ms`，并单独输出
`reuse_same_size` / `reuse_diff_size` 供交叉核对。

### 发现的问题 2：不能用占比划分「机制类型」

修正后归类率 100%，但 `emit_pct = 6/103 = 5.8%`。
若按「占比 ≤10% 判为纯真实复用」，会把那 6 条双触发**排除在结论之外**。

**根源：占比低 ≠ 机制不存在。** 6 条双触发是 6 个真实的采集缺陷，
只是发生频率低。而两类处置完全不同：

| 成因 | 治理方式 |
|---|---|
| 双触发 | 账本加同源事件去重 |
| 真实复用 | 补采未采集的释放路径 |

忽略任何一类，治理都不完整。

**修正为两层判断**：

1. **覆盖率**（第一层）：`classified/samples >= 80%` 才可下结论
2. **显著性**（第二层）：各类占比 `>= 5%` 才单列为一项治理任务

判定表：

| 情形 | 结论 |
|---|---|
| 两类都 >= 5% | 双峰并存，两种都治理 |
| 仅双触发 >= 5% | 单一成因：双触发 |
| 仅真实复用 >= 5% | 单一成因：真实复用 |
| 都 < 5% | 两类都存在但样本不足以排优先级 |

### 本次实测的最终结论

```
→ 双峰分布：双触发 6 条（5.8%） / 真实复用 97 条（94.2%）
  结论：【存在两种独立成因，均已定位】
    ① 双触发 6 条 —— 同一 alloc 被投递两次（采集侧缺陷）
       证据：同 TID + 同 size + gap<10us
    ② 真实复用 97 条 —— free 确实发生但未被采集
       证据：gap>=1ms；其中同 size 54 条为同槽位复用，
             异 size 43 条为跨 kmalloc-N 缓存归还
  处置：两者须分别治理，不可互相抵消
```

**这是 `duplicate_alloc` 首次得到完整定性。** 相对早前的「未确定」，
现在可以明确说：

- **94.2% 是采集覆盖范围问题**（账本逻辑正确，需要补采释放路径）
- **5.8% 是采集侧重复投递**（账本需要加去重）
- **没有一条是账本自身的配对逻辑错误**

### 仍未确定的部分

具体是哪条释放路径未被采集，现已有明确候选。已排除：

- `kfree()`（含大块直调：会在 `free_large_kmalloc` 之前触发 tracepoint）
- `kmem_cache_free`（13.6 万事件 0 命中，已证伪）

剩余候选已收敛到 `kfree_rcu` / `kvfree_rcu` 的延迟释放路径。
在 6.x 内核上它走 `kfree_bulk()` → `kmem_cache_free_bulk()`（体内无
tracepoint）；在 6.18/7.0 上则先走 SLUB sheaf 快路径，最终由 static 的
`__kmem_cache_free_bulk()` 释放，同样不留 trace。
`--bulk-free` 同时挂 `__kfree_rcu_sheaf` 与 `kmem_cache_free_bulk`，
A/B 验证见「第三次调查」。

**但这不影响账本的正确性判定**——账本逻辑已被证明正确，
缺的是采集覆盖面。这是工程投入问题，不是设计缺陷。

---

## 第四次验证：独立数据源的交叉确认

第二次实测（30 秒，105 条）带来了**决定性证据**，它不在原设计里，
而是从 `late_free`（duplicate 后是否收到 free）与成因分组的交叉表中浮现的。

### 2×2 列联表

| | 收到 free | 未收到 free | 合计 |
|---|---|---|---|
| **双触发组** | **6** | 0 | 6 |
| **真实复用组** | 1 | **98** | 99 |
| 合计 | 7 | 98 | 105 |

| 分组 | late_free 命中率 |
|---|---|
| 双触发组 | **6/6 = 100.0%** |
| 真实复用组 | **1/99 = 1.0%** |
| 差异 | **100 倍** |

### 为什么这是独立证据

分类与验证来自**两个完全不同的数据源**：

| 环节 | 依据 |
|---|---|
| 分类 | `gap` = 两条 alloc 的时间戳之差 |
| 验证 | 后续 free 事件是否命中账本 |

不构成循环论证。

### 可证伪的、互相排斥的预测

| 若假设成立 | 预测 | 实测 | 结论 |
|---|---|---|---|
| 双触发 = 同一对象投递两次 | 只有 1 个真实对象 → 恰好 1 次 free → 账本保留首条记录故必然命中 → **≈100%** | **100.0%** | ✅ 吻合 |
| 真实复用 = free 未采集 | 该地址 free 未进入采集 → 收不到 → **≈0%** | **1.0%** | ✅ 吻合 |

**两个预测不能同时成立，而实测各自吻合。** 这比单纯看 gap 分布强得多——
gap 只能说明"间隔长/短"，交叉表证明了"对象数与 free 次数的对应关系"。

### 结论升级

之前只能说「双峰分布，两种成因并存」。现在可以说：

> **两种成因各自被独立证据确认，不是猜测。**

- **双触发 6 条（5.8%）**：同一 alloc 被投递两次 → 账本需加同源去重
- **真实复用 99 条（94.2%）**：free 确实发生但未采集 → 需补采释放路径
- **账本配对逻辑本身没有错误**

---

## 第五次修正：我的一条判据预测被实测证伪

上一节我把 `late_free` 交叉表称为「独立证据」，并写下了两个预测：

```
双触发组   -> late_free 应接近 100%
真实复用组 -> late_free 应接近 0%
并声称「两个预测互相排斥」
```

**第二轮实测直接推翻了这个预测。**

### 两轮数据对比

| 项目 | 上一轮（105 条） | 本轮（89 条） |
|---|---|---|
| 双触发组 late_free | 6/6 = 100.0% | 6/6 = 100.0% |
| **真实复用组 late_free** | **1/99 = 1.0%** | **8/83 = 9.6%** |
| 跨 TID | 1 | 8 |

真实复用组从 1.0% 波动到 9.6%，**差 10 倍**。这不是噪声，是预测本身错了。

### 错在哪

记 `alloc(A)@t1` 产生对象 O1，`alloc(A)@t2` 被判 duplicate：

| 情形 | 真实对象数 | late_free 由谁触发 | 概率 |
|---|---|---|---|
| **D 双触发** | 1 个（O1） | O1 的 free | P(O1 在会话剩余时间内被释放) |
| **R 真实复用** | 2 个（O1、O2） | **O2 的 free**（O1 的 free 未采集） | P(O2 在会话剩余时间内被释放) |

**两种情形都可能产生 late_free。** 它不是互斥的二值判据，而是两个不同的概率。

而且这两个概率**天然相关于 gap 长度**：

- gap 越大 → O2 越晚产生 → 会话剩余时间越短 → 越来不及被释放
- 本轮 89.9% 的样本 gap ≥ 1s（会话仅 30 秒），所以 9.6% 完全由「会话剩余时长」决定

**这个数字与「O1 的 free 是否被采集」无关。** 我把它当成判据是错的。

### 修正后的正确用法

只保留**双触发组内**的观察：

> 若这 6 条真是双触发，只有 1 个对象，就只会有 1 次 free。
> 若它们是真实复用（2 个对象），应出现 2 次 free。
> 实测两轮均为 6/6 只收到一次 free —— 与「单对象」自洽。

而真实复用组的比例**明确标注为「不构成判据」**。

### 核心判据回到三条

| 判据 | 强度 | 说明 |
|---|---|---|
| gap 双峰分布 | 强 | <10us 的 6 条与 ≥1ms 的 83 条之间完全空白 |
| 双触发三条件同时成立 | 强 | 同 TID + 同 size + gap<10us |
| 双触发组内只出现一次 free | 中 | 支持「单对象」，但不排除巧合 |

**这三条都不依赖被证伪的那个假设。**

### 教训

我犯了两个错，都在同一处：

1. **把概率事件当成二值判据**。"≈100% vs ≈0%" 看起来是强判据，
   实际上两个概率都可以是任意值，取决于未受控的变量（会话剩余时长）。
2. **用一轮数据就宣布「独立证据」**。1.0% 与 100% 的 100 倍差距
   看起来极显著，但那只是因为上一轮的会话恰好让 O2 来不及释放。
   **单轮数据不足以确定一个概率的上界。**

正确做法应该是：先想清楚「这个量在两种情形下分别由什么决定」，
再决定它能不能作为判据。如果两种情形都会产出同一个量（只是数值不同），
那就不是判据，而是需要建模的观测量。





### 方法论总结

1. **结论正确 ≠ 推理正确**。如果没把 84% 覆盖率做成硬约束，很可能带着 16% 假阴性率
   给出一个"方向对、证据错"的结论。
2. **能直接验证的，不要用排除法推断**。排除法只能缩小范围，不能确证。
3. **工具要比直觉更严格**。诊断模块现在会在覆盖率 < 90% 时直接输出"无法判定"，
   而不是给倾向性结论。
