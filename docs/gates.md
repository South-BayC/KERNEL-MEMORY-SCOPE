# Gate 决策记录（Go / No-Go）

设计依据：设计文档 V1.1 §21「Go/No-Go 决策与失败降级」。

§21 明确要求：「本章是项目范围控制核心。**每个检查点形成书面记录**，
不能因为已经投入时间就默认继续扩展。」

本文件就是那份书面记录。每条判定都给出**可复核的证据位置**，
不写"已验证"却不给证据。

判定纪律：

- 证据必须能被第三方按同一路径复现，不接受"我记得跑过"；
- Gate 结论只用当时已有的实测数据，不用后续补测数据回填；
- 未达成的条件如实写"未达成"，并写明因此限制了哪些功能。

---

## Gate A：内核事件采集可行性（§21.2）

**结论：Go（有条件）** —— 进入 Heap 采集实现，但把采集范围限定在
`kmalloc` / `kfree` 两条 tracepoint 上，不外推到 slab/vmalloc。

| 检查项 | 结果 | 证据 |
|---|---|---|
| BTF 是否可用 | 可用 | `kmscope caps` 的 `BTF` 条目：`/sys/kernel/btf/vmlinux` 可读、魔数校验通过 |
| alloc/free Tracepoint 是否存在 | 存在 | `bpf/mem_events.bpf.c` 的 `SEC("tracepoint/kmem/kmalloc")` 与 `SEC("tracepoint/kmem/kfree")`；`capability.json` 的 `tracepoint_candidates` |
| format 字段是否符合预期 | 符合 | `src/collector/layout_check.c` 启动时逐字段核对偏移，不匹配则拒绝附加（`docs/phase1-heap-collection.md` 有布局表） |
| eBPF 能否加载并附加 | 能 | L1 集成测试 `start 采集` PASS；`stats.json` 有非 0 `ringbuf_consumed` |
| Ring Buffer 是否正常消费 | 正常 | 同一会话 `transport.ringbuf_consumed` > 0，`userspace.queue_drop` = 0 |
| 可控负载是否产生预期事件 | 产生 | `docs/integration-test.md` 的 L1 实测：alloc/free 数量关系合理，`kfree(NULL)` 占比可解释 |
| 提交失败是否可统计 | 可统计 | `stats.json` 的 `kernel.submit_fail` 与 `submit_fail_readable` |

**Go 条件逐条对照**：

- 至少一条 alloc/free 路径经实际验证 —— 达成（L1 实测）；
- 字段映射与事件语义有证据 —— 达成（布局核对 + alloc/free 数量关系）；
- 加载、运行、停止稳定 —— 达成（L1.5 status/stop 端到端，退出码 0）；
- 丢失统计可用 —— 达成（内核/传输/用户态三层分开计数）；
- 采集范围与限制有记录 —— 达成（README「已知边界」）。

**据此收窄的范围（Gate A 的"有条件"部分）**：

- 只做 `kmalloc`/`kfree`，不做 `kmem_cache_alloc` 系列（后续以
  `--cache-free` 补采 `kmem_cache_free`，属于实验性补采，不是主路径）；
- 不做 `vmalloc`、`free_large_kmalloc`；
- 不采集 `mm_page_alloc` 失败事件，因此不能声称"碎片化导致分配失败"。

---

## Gate B：Object Ledger 可靠性（§21.3）

**结论：Go（附已知偏差声明）** —— 继续 Fingerprint 与跨层规则。

| 检查项 | 结果 | 证据 |
|---|---|---|
| 关键 Ledger 单元测试通过 | 通过 | `tests/unit/test_phase2.c`，§20.2 的 12 个必测用例全覆盖（`ctest` 中 `unit_phase2`） |
| 异常事件不会静默覆盖 | 满足 | `duplicate_alloc` / `unmatched_free` / `address_reuse` / `invalid_events` 全部计数并上报，不覆盖旧记录 |
| 丢失会影响数据质量 | 满足 | `src/analyzer/quality.c` 按 §16.3 把丢失映射到 DEGRADED/INCOMPLETE |
| 长时间运行内存有界 | 满足 | `test_phase2.c` 的「长时间运行内存有界」用例；账本容量上限 + 溢出计数 |
| 账本统计可用可控负载核对 | 满足 | L1 实测不变式成立（`actual_bytes == expected_bytes`），指纹合计与账本严格相等 |

**已知偏差（必须随 Gate B 一起记录）**：

- `duplicate_alloc` 的成因**已定位并闭合**：slab 对象的
  `kfree_rcu()` 在 6.18/7.0 走 SLUB sheaf 快路径
  （`__kfree_rcu_sheaf` → `rcu_free_sheaf` → static 的
  `__kmem_cache_free_bulk`），无 tracepoint，也不调用导出的
  `kmem_cache_free_bulk`。金丝雀实测 12000 次延迟释放对应 12321 次 sheaf
  入队、206 次捆排空（与 `sheaf_capacity=60` 吻合）、仅 3 次走导出批量符号。
  `--bulk-free` 同时挂 `__kfree_rcu_sheaf` 与 `kmem_cache_free_bulk`
  （老内核/回落）；sheaf 返回 false 的极少回落会被两个探针各报一次，
  第二次只计入"补采未命中"，不影响账本。
  **A/B 实测（7.0.0-43-generic，2026-12-13）**：约 100 万次 timerfd
  创建/关闭负载下，`duplicate_alloc` 从 1,025,452 降到 9
  （−99.9991%）；补采命中账本 999,604 次；`submit_fail` 与 `queue_drop`
  均为 0；两轮守恒等式严格成立。残余 9 条中 6 条为 tracepoint 双触发
  （独立问题），2 条为真实复用。
  → 结论：这是**采集覆盖面缺陷，不是账本逻辑缺陷**；启用 `--bulk-free`
  后该偏差从约 96% 降到 0.0009%。未启用 `--bulk-free` 时，
  质量仍标记为 DEGRADED，不据此输出泄漏结论。
- 残余 duplicate 的最后一个成因**已定位并修复**：内核对大对象
  （`size > 2 * 页大小`）的 kmalloc 会触发两次 tracepoint
  （`__kmalloc_large_node_noprof()` 内部一次，`__do_kmalloc_node()`
  返回后又一次；v6.12 起各版本一致）。账本现在按
  「同址 + 同大小 + 同 PID/TID + 间隔 ≤ 去重窗口」识别重投递，
  单独计入 `double_emit_dropped`，不再误报为 `duplicate_alloc`。
  去重窗口由 `analysis.thresholds.double_emit_gap_us` 配置（默认 100us，
  0 表示关闭）。该计数在采集摘要与报告中显式输出，不是静默丢弃。
  **实测（2026-12-13，7.0.0-43-generic，47 万对象）**：
  `double_emit_dropped=9`、诊断"疑似双触发"归零、
  `duplicate_alloc` 从 9 降到 3（剩余为真实复用），
  `submit_fail=0`、`queue_drop=0`、守恒成立。
  注：`--bulk-free` 下事件速率可达 18 万条/秒，默认 8 MiB Ring Buffer
  会打满并假性抬高 duplicate（实测曾到 2725），
  故高事件速率场景须配 `--ring-buffer 67108864 --queue 524288`。
- `--bulk-free` 的 sheaf 事件记录在**入队时刻**：对象真正回到 slab 还要等
  一个 RCU 宽限期。用于地址配对是安全的（宽限期内不可能被重新分配），
  但"活动对象"会略偏低，不得把该事件当作"回收已完成"。
- 调用栈采集成功率约 92%~96%，缺失原因未定位（报告只声明"有 N 条未覆盖"）。
- 直接映射缓存的地址复用检测有漏检（16384 槽位，冲突时后者覆盖前者）。

这些偏差意味着：**账本的活动对象数是"观测口径下的值"，不是内核真值。**

---

## Gate C：跨层规则有效性（§21.4）

**结论：Go（限定为"共现线索"，不外推因果）**

| 检查项 | 结果 | 证据 |
|---|---|---|
| 模拟数据集 S1–S9 | 全部按预期 | `tests/unit/test_phase4.c`（`docs/phase4-rules-and-quality.md` 的对照表） |
| 正例按预期触发 | 满足 | S2/S3/S4 分别触发 Heap / Buddy / 跨层 |
| 反例不会错误触发 | 满足 | S8 只触发 Heap、S9 只触发 Buddy、S1 不触发 |
| 事件丢失会降低或抑制结论 | 满足 | S5 场景 + `RULE-CROSS-001` 在 `quality >= INCOMPLETE` 时抑制 |
| 输出含证据与限制 | 满足 | 每条 finding 都有 `evidence[]` / `limitations[]` / `suggested_checks[]` |
| 真实数据能解释指标变化 | 部分达成 | 40 秒多窗口实测与工作负载趋势一致（见 `docs/integration-test.md`），但未做受控实验对照 |

**据此收窄的表述**：

- 跨层规则只说「时间共现」，不说「导致」；措辞纪律写死在
  `src/analyzer/rule_engine.c` 的 `RULE-CROSS-001` 中，并有反例测试守护；
- 阈值默认值（增长 3 窗口 / 下降 2 次 / 最短 10 秒 / 丢失率 5%）
  只是初始值，必须按目标设备校准（§15.3）。现已支持在
  `analysis.thresholds.*` 中配置，并写入会话 `config.json` 与报告 `config.rule_*`。

---

## 降级路径记录（§21 的 No-Go 预案）

本项目**同时交付两条路线**，不是"路线 A 失败才退到 B"：

- **路线 A（默认）**：Heap + Buddy 联合观测。Gate A/B/C 均 Go，功能完整可用。
- **路线 B（Buddy-only）**：配置 `collector.enable_heap=false` 即进入。
  不加载 eBPF、不起采集器，只做 Buddy 快照/趋势/高阶页风险。
  报告与 CLI 明确声明「未启用 Heap 采集：不具备对象级生命周期观测能力」，
  不冒充全链路版本（§4.4）。

路线 B 的意义：在无 eBPF 权限或被观测内核缺少目标 tracepoint 时，
仍能提供 Buddy 侧的可用结论，而不是整体不可用。

实测证据：L0.7 集成测试用例（`docs/integration-test.md` 的验证记录）。

---

## 维护约定

- 任何 Gate 结论变更（例如 Gate B 的 `duplicate_alloc` 成因被定位），
  必须在本文件更新，并同时更新 README「已知边界」；
- 新增规则或阈值时，必须在这里补上"用什么数据验证过"；
- 本文件不做自我评价，只记录判定与证据位置。
