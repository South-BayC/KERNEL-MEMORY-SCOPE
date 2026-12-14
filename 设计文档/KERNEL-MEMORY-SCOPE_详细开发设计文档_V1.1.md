# KERNEL-MEMORY-SCOPE

## Linux 内核内存全链路观测与智能诊断系统

### 详细开发设计文档 V1.1

  -----------------------------------------------------------------------------
  项目                                内容
  ----------------------------------- -----------------------------------------
  项目名称                            KERNEL-MEMORY-SCOPE

  中文名称                            Linux 内核内存全链路观测与智能诊断系统

  版本                                V1.1

  技术栈                              C11、eBPF
                                      C、libbpf、BTF、CO-RE、Tracepoint、Ring
                                      Buffer、pthread、CMake、JSON

  建议周期                            18 周以内完成核心版本；扩展项不属于 MVP
                                      硬性验收

  目标平台                            先在具备所需能力的 Linux x86_64
                                      环境开发验证；ARM64/iTOP-RK3588
                                      为扩展适配
  -----------------------------------------------------------------------------

------------------------------------------------------------------------

# 版本修订说明

V1.1 根据评审意见收紧项目范围，并加入工程失败出口：

1.  功能分为 P0 核心 MVP、P1 技术亮点、P2 扩展能力。
2.  增加 Gate A/B/C 三个 Go/No-Go 检查点。
3.  CMA 数据源探测前移到阶段 0；不可用不阻塞 MVP。
4.  ARM64/iTOP-RK3588 适配降为扩展验收，不作为 MVP 前置条件。
5.  在跨层规则开发前，先用模拟数据验证规则正例、反例和数据质量抑制逻辑。
6.  增加 Buddy-only 降级路线，明确其不具备 Heap 对象级生命周期诊断能力。
7.  18 周作为建议上限和节奏参考，不要求所有扩展模块必须完成。
8.  不设未经实测的通用事件丢失率门槛；通过目标设备压力测试校准验收阈值。

文中"必须"指核心验收要求；"建议"指推荐实现方式；"可选/扩展"不影响 MVP
完成。所有内核事件、字段和数据源均以目标系统实测为准，不凭内核版本号臆测。

# 目录

1.  项目概述
2.  项目目标与非目标
3.  核心场景与诊断问题
4.  项目范围与交付路线
5.  总体架构
6.  运行环境与技术选型
7.  内核能力探测与兼容策略
8.  Heap 事件采集
9.  Ring Buffer 与事件传输
10. Object Ledger
11. Allocation Fingerprint
12. Buddy 页面状态与碎片化分析
13. CMA 能力探测与可选分析
14. 统一时间线与跨层关联
15. 诊断规则引擎
16. 数据质量与诊断可信度
17. 数据模型与模块接口
18. CLI、配置与会话报告
19. 性能、安全与稳定性
20. 测试策略
21. Go/No-Go 与失败降级
22. 18 周开发路线图
23. 阶段验收标准
24. 工程目录
25. 风险清单
26. 求职展示与项目交付
27. MVP 完成定义
28. 附录与开发检查清单

------------------------------------------------------------------------

# 1. 项目概述

## 1.1 背景

Linux 内存问题往往跨越多个层次。Heap 对象持续增长、Buddy
高阶连续页资源减少、CMA
区域压力等现象可能同时出现，但它们的统计口径、时间粒度和语义并不相同。单独查看
`/proc/meminfo`、`/proc/buddyinfo` 或某个
Tracepoint，通常不足以还原问题发生过程。

KERNEL-MEMORY-SCOPE
旨在构建一个轻量、可解释、可追溯的内核内存观测与诊断工具，将对象分配事件、物理页状态快照以及目标内核确实提供的连续内存信息组织起来，辅助开发者定位内存增长、分配热点和高阶页风险。

## 1.2 项目定位

工具重点回答：

-   哪些 Heap 分配路径在某个时间窗口内持续活跃？
-   哪些对象仍处于账本记录的活动状态？账本是否发生异常？
-   Buddy 各 Node/Zone/Order 的空闲块分布如何变化？
-   是否出现高阶页资源持续减少的风险信号？
-   Heap 增长和 Buddy 变化是否在同一窗口共现？
-   当前数据是否完整，结论受到哪些采集限制？
-   目标内核实际支持哪些观测能力？

## 1.3 核心设计原则

1.  **事件与快照分离**：事件描述发生过程，快照描述某个时刻的状态。
2.  **采集与分析解耦**：eBPF 侧轻量采集，复杂聚合在用户态完成。
3.  **能力驱动兼容**：先探测实际能力，再启用功能。
4.  **证据优先**：诊断可回溯到数据源、时间窗口、指标和规则。
5.  **相关不等于因果**：时间共现只能形成线索，不能直接证明因果。
6.  **质量参与结论**：事件丢失、字段缺失、符号解析失败必须影响结论等级。
7.  **失败可降级**：Heap 链路不可用时可交付
    Buddy-only，但必须如实标注边界。

# 2. 项目目标与非目标

## 2.1 核心目标

MVP 必须实现：

-   目标内核能力探测；
-   至少一条经实测可用的 Heap alloc/free 事件采集路径，或按降级方案交付
    Buddy-only；
-   Ring Buffer 事件消费与丢失计数；
-   Heap 路线下的 Object Ledger；
-   地址复用、重复 alloc、未匹配 free 等异常处理；
-   Buddy 快照采集、Zone/Order 解析和趋势分析；
-   CLI、会话记录和文本/JSON 报告；
-   能力缺失和数据不完整时明确降级。

MVP 稳定后再实现
Fingerprint、统一时间线、多窗口跨层关联和更完整的诊断可信度。

## 2.2 非目标

-   不承诺识别所有类型的内存泄漏。
-   不承诺覆盖系统全部内存分配 API。
-   不承诺所有内核、发行版和架构无修改运行。
-   不把 DMA 等同于 CMA。
-   不把 Heap 对象事件直接映射为物理页归属。
-   不自动修复内存问题或修改内核参数。
-   GUI、ARM64 适配、CMA 专项分析不属于 MVP 必须项。

# 3. 核心场景与诊断问题

### 场景 A：Heap 对象持续增长

工具按时间窗口聚合 alloc/free
事件，维护活动对象和活动字节数，并按调用路径聚合。输出应称为"账面持续增长"或"疑似增长线索"，而不是仅凭未释放对象就认定泄漏。

### 场景 B：高阶页资源风险

工具比较不同 Node、Zone、Order 的 Buddy
空闲块数量和变化趋势。若高阶块持续减少，可提示高阶页资源风险，但不能仅凭
Buddy 数字断言某次分配失败的唯一原因。

### 场景 C：跨层共现

Heap 某分配路径增长，同时某 Zone 的高阶 Buddy
块减少。工具输出共现证据、时间窗口、数据质量和限制，不输出未经证明的因果结论。

### 场景 D：目标内核能力不足

BTF、Tracepoint 或字段不可用时，工具报告具体原因，并启用可用的
Buddy-only 模式。

# 4. 项目范围与交付路线

## 4.1 P0：核心 MVP（必须完成）

  --------------------------------------------------------------------------------------------
  模块                                必须交付
  ----------------------------------- --------------------------------------------------------
  能力探测                            内核版本、架构、BTF、Tracepoint、字段、权限、Buddy/CMA
                                      数据源状态

  Heap 采集                           至少一条真实验证过的 alloc/free 路径（路线 A）

  事件传输                            Ring Buffer 消费、提交失败和消费统计

  Object Ledger                       生命周期配对、地址复用和异常计数（路线 A）

  Buddy                               快照、Zone/Order 统计、趋势

  CLI                                 caps/start/status/stop/snapshot/report

  会话                                保存配置、快照、统计和质量信息

  报告                                文本或 JSON，包含能力与限制
  --------------------------------------------------------------------------------------------

## 4.2 P1：MVP 稳定后的技术亮点

-   Allocation Fingerprint；
-   统一事件时间线；
-   多窗口趋势；
-   跨层关联规则；
-   规则模拟数据测试；
-   诊断可信度和证据追溯。

## 4.3 P2：扩展能力

-   CMA 专项分析；
-   ARM64/iTOP-RK3588 适配；
-   更多页面分配/释放事件；
-   TUI/GUI；
-   更丰富的会话比较与可视化。

## 4.4 两条交付路线

**路线 A：Heap + Buddy 联合观测版（首选）**

具有经验证的 Heap 事件采集、Object Ledger、Buddy
快照和趋势，可在质量满足条件时输出有限范围跨层关联线索。

**路线 B：Buddy-only 降级版**

若 Heap 采集或 Ledger 无法达到 Go 标准，停止扩展 Heap Fingerprint
和跨层诊断，交付 Buddy 快照、趋势、高阶页风险和报告。必须在 README、CLI
和报告中声明：不具备 Heap
对象级生命周期观测能力，不得冒充完整全链路版本。

# 5. 总体架构

``` text
+-----------------------------------------------------------+
|                       CLI / Report                        |
|       caps | start | status | snapshot | stop | report     |
+----------------------------+------------------------------+
                             |
+----------------------------v------------------------------+
|                    User-space Analysis                     |
| Object Ledger | Fingerprint | Timeline | Rule Engine       |
| Buddy Analyzer | CMA Analyzer (optional) | Quality Manager |
+----------------------------+------------------------------+
                             |
+----------------------------v------------------------------+
|                  Collection / Transport                   |
| libbpf Loader | Ring Buffer Consumer | Snapshot Collector  |
| Event Normalizer | Loss Counters | Session Recorder        |
+----------------------------+------------------------------+
                             |
+----------------------------v------------------------------+
|                    Kernel Observation                      |
| eBPF Programs | Verified Tracepoints | BTF / CO-RE          |
+----------------------------+------------------------------+
                             |
+----------------------------v------------------------------+
|                      Linux Kernel                           |
| Heap paths | Buddy state | CMA (if observable)             |
+-----------------------------------------------------------+
```

## 5.1 模块职责

  模块                   职责
  ---------------------- ------------------------
  Capability Probe       探测实际可用能力
  BPF Loader             加载、附加、卸载 eBPF
  Event Producer         提取最小事件字段
  Ring Buffer Consumer   消费事件并统计丢失
  Event Normalizer       统一事件字段和时间基准
  Object Ledger          维护活动对象账本
  Fingerprint            调用栈规范化和指纹聚合
  Buddy Collector        周期性读取 Buddy 快照
  CMA Analyzer           仅在数据源可靠时启用
  Timeline               组织事件与快照
  Rule Engine            执行可解释规则
  Quality Manager        管理数据质量
  Session/Report         保存会话并输出报告

## 5.2 数据流

1.  启动时执行能力探测。
2.  按能力结果启用 Heap、Buddy 和可选 CMA。
3.  eBPF 事件进入 Ring Buffer。
4.  用户态消费事件，更新计数和 Object Ledger。
5.  Buddy Collector 周期性读取快照。
6.  Timeline 组织事件、快照、丢失计数和能力状态。
7.  Analyzer 按时间窗口聚合。
8.  Rule Engine 输出证据和限制。
9.  Quality Manager 调整结论状态。
10. Session Manager 保存会话，Report 输出结果。

# 6. 运行环境与技术选型

## 6.1 建议开发环境

-   Ubuntu 22.04/24.04 x86_64；
-   具备所需 eBPF、BTF 和 Tracepoint 能力的 Linux 6.x 内核；
-   GCC 或 Clang/LLVM；
-   CMake；
-   libbpf；
-   C11；
-   eBPF C；
-   pthread；
-   JSON 配置和报告格式。

这是建议环境，不代表发行版默认启用所有能力。

## 6.2 技术选型

  技术          用途             选择原因
  ------------- ---------------- --------------------------------
  C11           用户态主体       贴近系统编程
  eBPF C        内核侧采集       受控内核观测
  libbpf        加载和事件消费   主流 libbpf 工作流
  BTF/CO-RE     类型重定位       降低部分结构变化带来的适配成本
  Tracepoint    事件挂载点       可通过 format 文件验证字段
  Ring Buffer   事件传输         适合内核到用户态事件流
  pthread       并发             分离采集、分析和快照
  CMake         构建             管理 C 与 BPF 工程
  JSON          配置/报告        便于脚本处理

## 6.3 CO-RE 的边界

CO-RE 不意味着一个二进制可无条件运行在所有内核。仍需检查： -
`/sys/kernel/btf/vmlinux` 是否存在； - 使用的类型和字段是否存在； -
Tracepoint 是否存在且字段语义一致； - 内核配置和权限是否允许加载； -
libbpf、Clang/LLVM 与内核能力是否匹配。

因此采用"能力探测 + 运行时验证 +
功能降级"，而不是只根据内核版本号启用功能。

# 7. 内核能力探测与兼容策略

## 7.1 探测内容

启动时至少探测：

-   内核 release、架构；
-   BTF 是否存在且可读；
-   tracefs 是否挂载；
-   候选 Tracepoint 是否存在；
-   Tracepoint `format` 文件中的字段名、偏移、大小和有符号属性；
-   eBPF 加载权限；
-   Ring Buffer 支持情况；
-   Buddy 数据源是否可读取；
-   CMA 数据源是否存在且语义明确。

## 7.2 能力状态

  状态          含义
  ------------- ----------------------
  AVAILABLE     已探测并通过基本验证
  UNAVAILABLE   明确不存在或不支持
  UNKNOWN       无法确认
  FAILED        尝试启用时失败
  DEGRADED      可用但存在限制

每项能力保存名称、状态、数据源、原因、目标内核、架构、探测时间和限制说明。

## 7.3 Tracepoint 检查

示例检查命令：

``` bash
mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
find /sys/kernel/tracing/events -maxdepth 3 -name format
```

对每个候选事件： 1. 检查事件目录； 2. 读取 `format`； 3. 验证所需字段；
4. 将实际布局与 eBPF 程序预期核对； 5. 通过检查后才允许附加； 6.
不匹配时报告失败原因，不得静默加载。

候选事件名称必须以目标内核实际事件目录和源码为准，不能视为跨版本保证。

## 7.4 BTF 检查

``` bash
test -r /sys/kernel/btf/vmlinux && echo "BTF available"
```

若 BTF 不存在： - 不得假定 CO-RE 仍可用； - 若当前 eBPF 路径依赖 BTF，则
Heap 采集标记不可用； - Buddy-only 仍可继续，只要 Buddy 数据源可读； -
如尝试不依赖 BTF 的替代方案，必须单独说明成本和能力边界。

## 7.5 能力矩阵示例

``` text
Capability             Status        Reason
---------------------------------------------------------
BTF                    AVAILABLE     vmlinux BTF readable
Tracepoint: alloc      AVAILABLE     format fields verified
Tracepoint: free       AVAILABLE     format fields verified
BPF Ring Buffer        AVAILABLE     load test passed
Buddy snapshot         AVAILABLE     /proc/buddyinfo readable
CMA snapshot           UNAVAILABLE   no verified data source
ARM64 validation       UNKNOWN       not tested on this target
```

# 8. Heap 事件采集设计

## 8.1 目标与范围

采集经过验证的内核 Heap 分配和释放事件，为用户态 Object Ledger
提供输入。MVP 不追求覆盖所有分配
API，而是先建立一条可重复验证、字段语义明确、开销可控的事件链路。

## 8.2 统一事件结构建议

``` c
enum mem_event_type {
    MEM_EVENT_ALLOC = 1,
    MEM_EVENT_FREE  = 2,
};

struct mem_event {
    __u64 timestamp_ns;
    __u64 address;
    __u64 size;
    __u64 stack_id;
    __u32 pid;
    __u32 tid;
    __u32 type;
    __u32 flags;
};
```

字段含义： -
`timestamp_ns`：单调时钟语义时间戳，内核侧和用户态必须可对齐； -
`address`：本次会话内用于生命周期配对的对象地址，不是永久身份； -
`size`：分配大小；释放事件若数据源不提供可为 0； -
`stack_id`：调用栈标识，获取失败时使用无效标记； -
`pid/tid`：事件发生时上下文； - `type`：alloc 或 free； -
`flags`：字段缺失、栈获取失败等状态。

此结构是内部统一格式，不是任何 Tracepoint
的原始字段定义。实际映射必须基于目标系统 `format` 文件和源码。

## 8.3 采集要求

-   内核侧只做必要字段提取和事件提交；
-   不在 eBPF 中进行复杂字符串处理；
-   Ring Buffer 提交失败必须计数；
-   调用栈获取失败时尽可能保留基础事件；
-   对异常地址、大小和字段做校验；
-   事件提交成功不等于用户态已经完成账本更新。

## 8.4 覆盖范围声明

报告必须列出启用的数据源及覆盖范围。若只覆盖特定 kmalloc
路径，不得声称追踪了系统全部内存分配。

# 9. Ring Buffer 与事件传输

## 9.1 数据流

``` text
Kernel Tracepoint
       |
       v
  eBPF Program
       |
       v
  BPF Ring Buffer
       |
       v
libbpf ring_buffer__poll()
       |
       v
 Event Callback
       |
       v
 Bounded User Queue
       |
       v
 Ledger / Aggregator
```

## 9.2 线程模型

建议逐步实现： - 主线程：CLI、生命周期和信号处理； - 事件线程：轮询 Ring
Buffer，校验并写入有界队列； - 分析线程：消费队列并更新账本； -
快照线程：周期性读取 Buddy； - 报告线程：停止采集后生成报告。

早期可先采用事件线程 + 快照线程，避免过早引入复杂并发。

## 9.3 背压与丢失

用户态队列必须有容量上限。队列满时不得无限申请内存，必须增加
`userspace_queue_drop_count`，并将受影响窗口标记为 DEGRADED 或
INCOMPLETE。

至少记录：

``` text
kernel_submit_fail_count
ringbuf_consumer_event_count
userspace_queue_drop_count
ledger_processed_event_count
malformed_event_count
```

Ring Buffer 提交失败与用户态队列丢失是不同层次，必须分别统计。

# 10. Object Ledger 对象生命周期账本

## 10.1 目标

在用户态维护当前诊断会话内的对象状态，回答： -
某地址是否存在活动分配记录； - 哪条分配路径产生了多少对象； -
某时间窗口内分配和释放如何变化； - 是否发生重复 alloc、未匹配 free
或地址复用。

账本是基于已观测事件建立的状态，不是内核真实对象状态的绝对镜像。

## 10.2 数据结构建议

``` c
struct allocation_record {
    uint64_t address;
    uint64_t size;
    uint64_t alloc_timestamp_ns;
    uint64_t stack_id;
    uint32_t alloc_pid;
    uint32_t alloc_tid;
    uint32_t flags;
};

struct ledger_stats {
    uint64_t alloc_events;
    uint64_t free_events;
    uint64_t active_objects;
    uint64_t active_bytes;
    uint64_t duplicate_alloc;
    uint64_t unmatched_free;
    uint64_t address_reuse;
    uint64_t invalid_events;
};
```

建议使用哈希表按地址索引活动记录。实现必须有容量上限、扩容策略和失败处理。

## 10.3 alloc 处理

收到 alloc(address, size, stack)： 1. 校验地址和大小； 2.
查询地址是否已有活动记录； 3. 若不存在，插入新记录； 4. 若已存在，增加
`duplicate_alloc`； 5. 对旧记录采取明确策略，禁止静默覆盖； 6.
记录异常并降低数据质量； 7. 更新分配次数、活动对象数和活动字节数。

重复 alloc 可能意味着事件乱序、free
丢失、地址复用或数据源语义问题，不能简单归类为真实泄漏。

## 10.4 free 处理

收到 free(address)： 1. 查找活动记录； 2.
找到则使用记录中的分配时间、大小和分配时 PID/TID 更新统计； 3.
找不到则增加 `unmatched_free`； 4. 不得把释放时 PID 当作分配归属 PID；
5. 若 free 事件不提供大小，以 alloc 记录大小统计释放量。

分配和释放可能发生在不同进程上下文中，归属分析优先使用分配时上下文。

## 10.5 地址复用

地址不是对象永久身份。对象释放后，后续分配可能复用同一地址： - 成功 free
后移除活动记录； - 后续同地址 alloc 视为新生命周期； -
若旧记录仍活动时收到同地址 alloc，先记录异常； - 禁止无声覆盖旧记录； -
记录地址复用次数和时间信息。

## 10.6 事件丢失和账本可信度

丢失 alloc 后收到 free，可能产生 unmatched free；丢失 free 后收到同地址
alloc，可能产生 duplicate alloc。事件丢失会让账本偏离真实状态。

因此： - 账本必须记录采集质量； -
丢失后不得继续将活动对象数视为精确真实值； -
可通过新会话重新建立干净基线； - 受影响窗口标记 DEGRADED 或 INCOMPLETE。

## 10.7 泄漏判断边界

会话结束时仍活动的对象，只能称为"会话结束时仍在账本中的对象"或"未观察到释放的对象"。只有多个时间窗口持续增长、工作负载结束后仍未回落且数据质量足够时，才可输出"疑似持续增长/疑似泄漏线索"。

# 11. Allocation Fingerprint 分配路径指纹

## 11.1 目标

将调用栈规范化为分配路径指纹，用于跨时间窗口比较热点分配路径。该功能属于
P1，必须在 Ledger 稳定且栈数据源验证通过后实现。

## 11.2 流程

``` text
stack_id
   |
   v
读取栈帧地址
   |
   v
符号解析（可能失败）
   |
   v
规范化栈帧序列
   |
   v
过滤易变信息（按策略）
   |
   v
计算 Fingerprint Hash
   |
   v
按指纹聚合对象数/字节数/增长量
```

## 11.3 规范化原则

-   栈帧顺序固定；
-   符号解析失败的帧保留占位信息；
-   不得把不同未知栈错误合并为同一个确定调用路径；
-   指纹算法和版本写入会话元数据；
-   跨内核或跨构建比较时提示符号环境可能不同。

## 11.4 指纹统计字段

`alloc_count`、`free_count`、`active_object_count`、`active_bytes`、`total_allocated_bytes`、`total_freed_bytes`、`first_seen`、`last_seen`、`window_growth`、`symbolization_rate`。

# 12. Buddy 页面状态与碎片化分析

## 12.1 数据源

优先读取： - `/proc/buddyinfo` -
`/proc/pagetypeinfo`（存在且解析实现经过验证时）

解析器必须处理空行、字段变化、读取失败和不完整内容。

## 12.2 快照结构建议

``` c
struct buddy_order_stat {
    uint32_t order;
    uint64_t free_blocks;
};

struct buddy_zone_snapshot {
    char node_name[32];
    char zone_name[32];
    uint64_t timestamp_ns;
    size_t order_count;
    struct buddy_order_stat *orders;
};
```

不同 Node/Zone 分别保存，不应只汇总成一个全局空闲页数字。

## 12.3 空闲页估算

Order 为 (k) 的每个空闲块包含 (2\^k) 个基础页。基础页大小为 (P)，该
Order 的估算空闲字节数为：

\[ B_k = N_k `\times 2`{=tex}\^k `\times `{=tex}P \]

其中 (N_k) 为 Order (k) 的空闲块数量。Zone 的 Buddy 空闲页估算：

\[ B\_{`\mathrm{zone}`{=tex}} = `\sum`{=tex}\_{k=0}\^{K} N_k
`\times 2`{=tex}\^k `\times `{=tex}P \]

这是 Buddy 空闲块统计的估算，不应与 `/proc/meminfo`
中所有内存指标混为一谈。

## 12.4 高阶页风险指标

目标 Order 为 (m)：

\[ R_m(t) = N_m(t) \]

相邻快照变化：

\[ `\Delta `{=tex}R_m = R_m(t_2) - R_m(t_1) \]

从 (m) 及以上 Order 理论上可拆分得到的块数：

\[ C_m(t) = `\sum`{=tex}\_{k=m}\^{K} N_k(t),2\^{k-m} \]

该值仅表示 Buddy
统计下的理论可拆分数量，不保证实际分配成功。实际分配还受
Zone、迁移类型、分配标志和运行时约束影响。

## 12.5 风险解释

分析应同时关注： - 高阶块是否持续减少； - 低阶块是否仍有较多空闲； -
变化是否集中在某个 Zone； - 采样窗口是否足够长； -
是否有目标高阶分配请求或失败事件证据。

没有分配请求/失败证据时，输出"高阶页资源风险信号"，而不是"已确认碎片化导致分配失败"。

# 13. CMA 能力探测与可选分析

## 13.1 定位

CMA 用于满足特定连续物理内存分配需求。它不是所有 DMA
分配的同义词，不能根据设备使用 DMA 就推断设备一定使用 CMA。

## 13.2 阶段 0 必须探测

检查目标系统是否暴露可用 CMA 信息源： - 内核配置中是否启用
CMA（若配置可读取）； - `/proc/meminfo` 是否提供相关统计； - debugfs
是否暴露 CMA 区域信息； - 是否存在可验证的 CMA 相关 Tracepoint
或其他观测点； - 数据字段语义是否足以用于趋势分析。

具体数据源依赖内核配置和发行版，必须以目标机器实测为准。

## 13.3 不可用时

若无法获得可靠 CMA 数据： - `cma_observation` 标记 UNAVAILABLE； -
报告探测结果和限制； - 不得用普通 DMA 指标替代； - 不阻塞 Heap + Buddy
MVP； - 不输出未经验证的 CMA 诊断结论。

## 13.4 可用时的扩展分析

可分析区域总量、使用量、空闲量、时间变化，以及与经过验证的 CMA
分配事件的共现。CMA 专项分析属于 P2。

# 14. 统一时间线与跨层关联

## 14.1 时间基准

内核事件与用户态快照必须使用可对齐的时间基准。建议采用单调时钟语义，避免系统时间调整导致时间倒退。

必须明确： - eBPF 事件时间戳使用的时钟来源； -
用户态快照时间戳使用的时钟来源； - 两者是否同源； -
若不同源，如何建立偏移或映射； - 时间戳精度和误差范围。

无法证明两个时间源可直接比较时，必须在报告中标记时间对齐限制。

## 14.2 时间线内容

-   Heap alloc/free；
-   Buddy 快照；
-   可用时的 CMA 快照或事件；
-   采集丢失计数变化；
-   能力状态变化；
-   会话开始/停止和配置变更。

## 14.3 窗口聚合

可使用 1 秒、5 秒等窗口，具体由配置决定并通过开销测试校准。每个窗口记录
alloc/free 次数、活动对象数和字节数、Fingerprint 增长、Buddy 各 Order
变化、丢失计数和质量状态。

## 14.4 关联输出示例

> 在 10:02:10--10:02:20 时间窗口内，Fingerprint `0x...`
> 的账面活动字节数增加；同一窗口内，Zone Normal 的 Order 4
> 及以上空闲块数量下降。两者存在时间共现关系。当前窗口事件丢失计数为
> 0，符号解析率为
> 92%。该结果提示应进一步检查分配路径和高阶页需求，但现有证据不足以证明该
> Heap 分配直接导致 Buddy 高阶块减少。

禁止把上述结果改写成"该分配路径导致系统碎片化"，除非有额外独立证据支持因果关系。

# 15. 诊断规则引擎

## 15.1 规则要求

每条规则必须包含： - 规则 ID、名称； - 适用数据源； - 触发条件； -
证据列表； - 限制说明； - 最低数据质量要求； - 建议检查方向。

## 15.2 规则示例

### RULE-HEAP-001：对象账面持续增长

触发条件示例： - 连续多个窗口活动对象数或活动字节数增长； - alloc/free
差值持续为正； - 数据质量不为 INCOMPLETE； - 观测时间达到配置要求。

输出增长对象数/字节数、Fingerprint（若可用）、连续窗口数、丢失和账本异常计数。限制：不能单凭增长判定泄漏。

### RULE-BUDDY-001：高阶块持续下降

触发条件示例： - 指定 Zone 的目标 Order 及以上块数量在连续快照中下降； -
采样间隔稳定； - 数据解析完整。

输出 Zone、Order
范围、起止数量、变化比例。限制：没有分配请求/失败证据时仅作为风险信号。

### RULE-CROSS-001：Heap 增长与 Buddy 高阶块下降共现

触发条件示例： - Heap 某指纹在连续窗口内增长； - Buddy 某 Zone
高阶块在对应窗口内下降； - 时间对齐质量满足要求； - 数据质量不为
INCOMPLETE。

输出两类指标趋势、时间差、质量等级、证据和反证。限制：共现不代表因果。

### RULE-QUALITY-001：观测数据不完整

触发条件示例： - Ring Buffer 丢失； - 用户态队列丢失； -
事件格式异常； - 关键数据源不可用； - 采集进程异常退出。

输出受影响数据源、丢失数量或未知范围、受影响窗口和受影响结论。

## 15.3 阈值配置

规则阈值必须可配置。默认值只用于初始运行，不应当作普遍适用的科学阈值。通过目标设备和工作负载实测校准。

# 16. 数据质量与诊断可信度

## 16.1 质量状态

  状态         含义
  ------------ ------------------------------------------------
  COMPLETE     关键数据源可用，未发现影响结论的已知丢失或异常
  DEGRADED     存在局部丢失、字段缺失、符号解析不足或能力限制
  INCOMPLETE   关键数据缺失或丢失程度使核心结论无法可靠成立

COMPLETE 不表示绝对无误，只表示当前已知观测范围内未发现关键问题。

## 16.2 质量维度

-   内核能力覆盖；
-   alloc/free 事件覆盖；
-   Ring Buffer 提交失败；
-   用户态队列丢失；
-   事件格式异常；
-   Ledger 异常计数；
-   调用栈获取成功率；
-   符号解析率；
-   Buddy 快照成功率；
-   时间对齐可信度；
-   采集进程运行连续性。

## 16.3 质量状态策略

不要简单地把所有指标加权成一个看似精确的百分比。建议规则化判断： -
关键数据源不可用：相关分析标记 UNAVAILABLE； -
关键事件流发生无法界定的丢失：相关窗口标记 INCOMPLETE； -
局部可量化丢失或符号缺失：相关窗口标记 DEGRADED； -
关键数据源正常且未发现已知问题：可标记 COMPLETE。

如后续引入数值评分，必须说明它只是工程质量指标，不是统计学置信概率。

## 16.4 诊断输出结构示例

``` json
{
  "rule_id": "RULE-CROSS-001",
  "severity": "warning",
  "quality": "DEGRADED",
  "summary": "Heap 增长与 Buddy 高阶块下降在同一窗口共现",
  "evidence": [],
  "limitations": [
    "时间共现不能证明因果",
    "当前内核未提供已验证的 CMA 事件源"
  ],
  "suggested_checks": []
}
```

# 17. 数据模型与模块接口

## 17.1 数据模型原则

-   所有时间戳明确单位和时钟来源；
-   字节数使用无符号 64 位整数；
-   事件类型使用枚举；
-   结构体和会话文件版本化；
-   内核地址不作为跨会话稳定 ID；
-   质量信息与业务指标分开保存。

## 17.2 模块接口建议

``` c
int capability_probe(struct capability_report *out);
int bpf_collector_start(const struct collector_config *cfg);
int bpf_collector_stop(void);
int event_queue_init(struct event_queue *queue, size_t capacity);
int ledger_init(struct object_ledger *ledger, size_t capacity);
int ledger_process_event(struct object_ledger *ledger,
                         const struct mem_event *event);
int buddy_snapshot_collect(struct buddy_snapshot *snapshot);
int timeline_append_event(const struct mem_event *event);
int timeline_append_buddy(const struct buddy_snapshot *snapshot);
int analyzer_run(struct analysis_context *ctx,
                 struct diagnostic_report *report);
int session_save(const struct session *session, const char *path);
int report_write_json(const struct diagnostic_report *report,
                      const char *path);
```

接口仅为设计建议，实际实现需保持模块职责清晰、错误码统一。

## 17.3 错误处理

-   系统调用和文件读取错误保留 errno；
-   eBPF 加载失败输出 libbpf 错误上下文；
-   解析失败不得静默跳过；
-   队列满必须计数；
-   内存分配失败必须安全退出或降级；
-   报告写入失败不得破坏已有有效会话；
-   模块具备明确初始化、运行、停止和销毁接口。

# 18. CLI、配置与会话报告

## 18.1 CLI 建议

``` text
kmscope caps
kmscope start --config config.json
kmscope status
kmscope snapshot --once
kmscope stop
kmscope report --session <path> --format text
kmscope report --session <path> --format json
kmscope analyze --session <path>
```

## 18.2 配置文件示例

``` json
{
  "collector": {
    "enable_heap": true,
    "enable_buddy": true,
    "enable_cma": false,
    "ring_buffer_bytes": 8388608,
    "user_queue_capacity": 65536
  },
  "sampling": {
    "buddy_interval_ms": 1000,
    "analysis_window_ms": 5000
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

配置解析必须校验类型、范围和未知字段策略。对不支持的功能，启动时明确告知是忽略、禁用还是启动失败。

## 18.3 会话内容

每次会话至少保存： - 会话 ID、开始和结束时间； - 内核版本和架构； -
能力探测结果； - 实际启用的数据源； - 采集配置； - 丢失计数； - Ledger
统计； - Buddy 快照序列； - 规则结果； - 数据质量状态； -
工具版本和结构版本。

## 18.4 报告结构

1.  会话概览；
2.  目标系统信息；
3.  能力矩阵；
4.  实际启用的数据源；
5.  数据质量；
6.  Heap 生命周期统计；
7.  分配路径热点；
8.  Buddy 趋势；
9.  CMA 状态（若可用）；
10. 规则诊断结果；
11. 证据与限制；
12. 建议进一步检查方向。

# 19. 性能、安全与稳定性

## 19.1 性能原则

-   eBPF 程序保持短小；
-   避免内核侧复杂计算；
-   用户态队列有界；
-   采样间隔可配置；
-   调用栈采集可配置；
-   高负载时允许关闭非必要 Fingerprint；
-   统计工具自身 CPU 和内存开销。

## 19.2 性能测试指标

记录事件产生速率、Ring Buffer
消费速率、提交失败次数、用户态队列丢失、事件处理延迟、采集进程 CPU、RSS
和长时间运行内存变化。

没有实测前，不承诺固定开销百分比或固定丢失率。

## 19.3 安全要求

-   默认只读观测，不修改系统内存策略；
-   明确说明 eBPF 加载权限；
-   公共报告允许对内核地址、PID 等信息脱敏；
-   会话文件设置合理权限；
-   不提供任意内核内存读写能力。

# 20. 测试策略

## 20.1 测试分层

  测试层         目标
  -------------- ------------------------------------
  单元测试       解析器、Ledger、窗口聚合、规则条件
  模拟数据测试   规则正例、反例和边界条件
  集成测试       eBPF 加载、事件采集、Ring Buffer
  压力测试       高事件速率、队列满、长时间运行
  稳定性测试     重复启动/停止、异常退出、资源清理
  目标机测试     目标内核和实际配置验证

## 20.2 Ledger 必测用例

1.  单次 alloc + free；
2.  多次 alloc + free；
3.  alloc 后长期不 free；
4.  free 不存在的地址；
5.  同地址 alloc、free、再次 alloc；
6.  同地址重复 alloc 且没有中间 free；
7.  alloc 丢失后收到 free；
8.  free 丢失后收到同地址 alloc；
9.  事件队列满；
10. 不同 PID 分配和释放；
11. 大小为 0 或异常地址；
12. 高频事件下哈希表扩容和内存上限。

## 20.3 Buddy 解析测试

-   单 Node、多 Node；
-   单 Zone、多 Zone；
-   Order 数量变化；
-   空行、空白、异常字段；
-   文件不存在、权限不足；
-   读取过程中内容变化；
-   采样间隔异常；
-   不同基础页大小。

## 20.4 规则引擎模拟数据测试

**必须在阶段 2 后、真实跨层规则开发前完成。**

  ---------------------------------------------------------------------------------
  数据集                  输入特征                   预期结果
  ----------------------- -------------------------- ------------------------------
  S1 正常稳定             alloc/free 大体平衡，Buddy 不触发增长告警
                          稳定                       

  S2 Heap 持续增长        多窗口活动对象持续增加     触发 Heap 增长线索

  S3 Buddy 高阶下降       指定 Zone 高阶块连续下降   触发高阶页风险

  S4 跨层共现             Heap 增长与 Buddy          输出关联线索，不输出因果结论
                          高阶块下降同时出现         

  S5 丢失事件             窗口内存在事件丢失         降低质量或抑制强结论

  S6 时间错位             两类指标变化不在同一窗口   不触发跨层共现

  S7 符号解析失败         部分栈无法解析             保留未知栈并降低指纹质量

  S8 反例                 Heap 增长但 Buddy          只触发 Heap 规则
                          高阶块稳定                 

  S9 反例                 Buddy 高阶块下降但 Heap    只触发 Buddy 规则
                          稳定                       
  ---------------------------------------------------------------------------------

模拟数据验证规则逻辑，不证明真实采集链路正确。

## 20.5 真实工作负载验证

模拟测试通过后，还必须使用真实工作负载验证： - Tracepoint
是否真实触发； - 字段映射是否正确； - alloc/free 数量关系是否合理； -
Ring Buffer 和用户态队列是否丢失； - Buddy
快照能否反映工作负载前后变化； - 采集工具是否引入明显开销。

模拟测试与真实工作负载测试不能互相替代。

# 21. Go/No-Go 决策与失败降级

本章是项目范围控制核心。每个检查点形成书面记录，不能因为已经投入时间就默认继续扩展。

## 21.1 决策总览

  --------------------------------------------------------------------------------------------------------------------------
  决策点                   时间建议 关键问题                         Go                     No-Go/降级
  --------------- ----------------- -------------------------------- ---------------------- --------------------------------
  Gate                    第 2 周末 目标内核能否稳定提供 Heap 事件   进入 Heap 采集实现     转 Buddy-only，或限定可用事件源
  A：采集可行性                                                                             

  Gate                   第 7--8 周 事件链路和 Ledger 是否可控       进入                   停止 Heap 扩展，转 Buddy-only
  B：账本可靠性                                                      Fingerprint/跨层分析   

  Gate                 第 12--13 周 规则是否通过模拟与真实数据验证   进入完整诊断报告       只保留独立指标，不输出跨层关联
  C：规则有效性                                                                             
  --------------------------------------------------------------------------------------------------------------------------

## 21.2 Gate A：内核事件采集可行性

检查： - BTF 是否可用； - alloc/free Tracepoint 是否存在； - format
字段是否符合预期； - eBPF 是否能加载和附加； - Ring Buffer
是否正常消费； - 可控工作负载是否产生预期事件； - Ring Buffer
提交失败是否可统计。

Go 条件： - 至少一条 alloc/free 路径经实际验证； -
字段映射和事件语义有证据； - 加载、运行、停止稳定； - 丢失统计可用； -
采集范围和限制有记录。

No-Go： 1. 不继续投入复杂 Ledger； 2. 不开发依赖 Heap 事件的
Fingerprint； 3. 不开发 Heap + Buddy 跨层规则； 4. 转 Buddy-only； 5.
记录失败原因、目标内核能力和复现步骤。

## 21.3 Gate B：Object Ledger 可靠性

检查正常 alloc/free、地址复用、重复 alloc、未匹配 free、不同 PID
分配/释放、Ring Buffer 丢失、用户态队列满、长时间运行、异常停止和重启。

Go 条件： - 关键 Ledger 单元测试通过； - 异常事件不会静默覆盖； -
丢失会影响数据质量； - 长时间运行无无界内存增长； -
账本统计可通过可控工作负载核对。

No-Go： - 停止 Fingerprint 和跨层诊断； -
不将账本活动对象数作为可信诊断指标； -
可保留原始事件计数作为实验数据； - 转 Buddy-only 或仅输出基础事件统计。

## 21.4 Gate C：跨层规则有效性

检查： - 模拟数据集 S1--S9； - 正例和反例； - 时间错位； - 数据丢失； -
字段缺失； - 质量等级抑制； - 真实工作负载指标行为。

Go 条件： - 模拟正例按预期触发； - 反例不会错误触发； -
事件丢失会降低或抑制相关结论； - 输出包含证据和限制； -
真实数据验证能解释采集指标与工作负载变化。

No-Go： - 规则保留为实验性功能或关闭； - 报告独立 Heap 与 Buddy 结果； -
不输出跨层关联结论； - 不以"算法需要优化"掩盖采集质量问题。

## 21.5 丢失率阈值

不在设计阶段武断规定一个适用于所有设备和工作负载的固定丢失率。通过低负载基线、中负载、高事件速率压力和长时间运行测量后，再将项目验收阈值写入配置与测试报告。即使丢失率较低，也必须记录丢失数量和受影响窗口。

# 22. 18 周开发路线图

18 周是建议上限和节奏参考。若 Gate
失败，应执行降级，不得为赶进度跳过验收。

  -----------------------------------------------------------------------------------------
  周期                    主要任务                                 阶段产物
  ----------------------- ---------------------------------------- ------------------------
  第 1--2 周              环境搭建、BTF/Tracepoint/Buddy/CMA       capability
                          探测；Gate A                             report、探测脚本、采集
                                                                   PoC

  第 3--4 周              eBPF alloc/free、Ring Buffer、丢失计数   采集原型

  第 5--7 周              Object                                   Ledger 模块和测试报告
                          Ledger、地址复用和异常处理、单元测试     

  第 8 周                 Gate B；决定路线 A 或 B                  Go/No-Go 记录

  第 9--10 周             Buddy 快照解析、Zone/Order 统计、趋势    Buddy Analyzer

  第 11--12 周            模拟数据集、规则引擎基础、质量状态传播   规则测试报告

  第 13--14 周            Gate C 通过后开发时间线、Fingerprint     关联分析原型
                          和跨层规则                               

  第 15--16 周            会话保存、报告、压力和稳定性测试         可复现诊断会话

  第 17 周                集成测试、性能测试、文档完善             候选发布版本

  第 18 周                演示、复盘、简历和答辩准备               V1.0 发布包
  -----------------------------------------------------------------------------------------

## 22.1 时间不足时的裁剪顺序

1.  保留能力探测；
2.  保留稳定采集路径或 Buddy-only；
3.  保留数据质量和失败原因；
4.  保留核心测试；
5.  保留可复现报告；
6.  再考虑 Fingerprint、CMA、ARM64、GUI。

不得为了 GUI 或 CMA 扩展牺牲核心采集链路和账本一致性。

# 23. 阶段验收标准

## 阶段 0：环境与能力摸底

交付：环境信息、内核版本/架构、BTF 检查、Tracepoint 列表和
format、Buddy/CMA 数据源检查、权限依赖检查、能力矩阵。

验收： - 每项能力有明确状态； - 未验证能力不得标记可用； - CMA
不可用也必须有探测记录。

## 阶段 1：Heap 采集 PoC

交付：最小 eBPF 程序、用户态加载程序、Ring Buffer 消费、alloc/free
输出、丢失计数。

验收： - 可控工作负载下能看到事件； - 字段映射经 format 验证； -
加载失败能输出具体原因； - 停止时资源正确释放。

## 阶段 2：Object Ledger

交付：地址哈希表、alloc/free 配对、地址复用处理、异常计数、单元测试。

验收： - 必测用例通过； - 异常不会静默覆盖； -
丢失状态传播到质量管理器； - 长时间运行内存使用有界。

## 阶段 3：Buddy Analyzer

交付：Buddyinfo 解析器、快照数据结构、Zone/Order 趋势、高阶页风险指标。

验收： - 能解析目标设备真实输出； - 多 Node/Zone 分开统计； -
异常输入有明确错误； - 报告说明公式和指标含义。

## 阶段 4：规则和质量系统

交付：规则结构、模拟数据集、质量状态、证据和限制输出。

验收： - 正例、反例和丢失场景均有测试； - 规则不把共现说成因果； -
INCOMPLETE 数据不会产生强诊断结论。

## 阶段 5：集成和报告

交付：CLI、会话文件、JSON/文本报告、压力测试结果、README 和演示步骤。

验收： - 启动到停止可重复； - 报告包含能力和质量信息； -
采集失败或降级状态清楚； - 可按文档在干净环境构建。

# 24. 工程目录建议

``` text
KERNEL-MEMORY-SCOPE/
├── CMakeLists.txt
├── README.md
├── LICENSE
├── config/
│   └── default.json
├── bpf/
│   ├── mem_events.bpf.c
│   └── vmlinux.h
├── include/
│   ├── common.h
│   ├── event.h
│   ├── capability.h
│   ├── ledger.h
│   ├── buddy.h
│   ├── timeline.h
│   ├── analyzer.h
│   ├── quality.h
│   └── session.h
├── src/
│   ├── main.c
│   ├── cli/
│   ├── capability/
│   ├── collector/
│   ├── transport/
│   ├── ledger/
│   ├── fingerprint/
│   ├── buddy/
│   ├── cma/
│   ├── timeline/
│   ├── analyzer/
│   ├── quality/
│   ├── session/
│   └── report/
├── tests/
│   ├── unit/
│   ├── simulated/
│   ├── integration/
│   └── stress/
├── scripts/
│   ├── check_env.sh
│   ├── check_tracepoints.sh
│   ├── run_demo.sh
│   └── stress_events.sh
├── docs/
│   ├── architecture.md
│   ├── capability-matrix.md
│   ├── test-plan.md
│   └── design-decisions.md
└── sessions/
```

目录按实现逐步建立，不要为了形式完整提前创建大量空模块。

# 25. 风险清单

  风险                         影响               应对
  ---------------------------- ------------------ --------------------------------
  目标内核缺少 BTF             CO-RE 路径不可用   阶段 0 探测；必要时 Buddy-only
  Tracepoint 不存在/字段变化   Heap 采集失败      读取 format 并验证
  Ring Buffer 丢失             Ledger 不完整      丢失计数、质量降级、压力测试
  用户态队列溢出               事件处理不完整     有界队列、背压和丢失统计
  地址复用/事件乱序            Ledger 状态错误    异常检测、禁止静默覆盖
  调用栈解析不完整             Fingerprint 失真   记录解析率、保留未知帧
  Buddy 口径误解               错误诊断           明确 Zone/Order 和估算边界
  CMA 数据源缺失               CMA 功能无法实现   阶段 0 探测，降为能力说明
  ARM64 适配耗时               影响 MVP           设为 P2
  项目范围膨胀                 18 周无法交付      P0/P1/P2 分级和 Gate
  规则误报                     诊断可信度下降     正反例测试、质量抑制、证据输出
  工具自身开销                 干扰被测系统       开销测试、可配置采样和栈追踪

# 26. 求职展示与项目交付

## 26.1 展示重点

项目展示不应只展示内存曲线，应重点说明： 1.
如何探测目标内核实际观测能力； 2. 如何用 eBPF/libbpf 和 Ring Buffer
建立事件采集链路； 3. 如何处理地址复用、重复 alloc 和 unmatched free；
4. 如何区分事件与快照； 5. 如何分析 Buddy Order 分布和高阶页风险； 6.
如何让数据丢失影响诊断结论； 7. 如何设计可解释规则和反例测试； 8.
如何在能力不足时安全降级。

## 26.2 必须保留的演示材料

-   capability report；
-   alloc/free 事件采集演示；
-   Ledger 异常用例测试结果；
-   Buddy 多窗口趋势报告；
-   规则模拟数据测试报告；
-   真实工作负载会话报告；
-   事件丢失或能力缺失时 DEGRADED/INCOMPLETE 演示；
-   架构图和数据流图。

## 26.3 简历描述

路线 A 完成后可表述：

> 设计并实现 Linux 内核内存观测与诊断工具 KERNEL-MEMORY-SCOPE，基于
> eBPF/libbpf 与 Tracepoint 采集 Heap 分配/释放事件，通过 Ring Buffer
> 实现内核到用户态事件传输；在用户态构建对象生命周期账本，处理地址复用、重复分配、未匹配释放及事件丢失等一致性问题；结合
> Buddy 多 Zone/Order
> 快照分析高阶页资源变化，并实现带证据与数据质量标记的可解释诊断规则。

若最终走 Buddy-only，必须改为：

> 设计并实现 Linux Buddy 页面状态观测与趋势分析工具
> KERNEL-MEMORY-SCOPE，解析多 Node/Zone/Order
> 空闲块分布，构建连续快照和高阶页风险指标，提供能力探测、数据质量标记和可复现诊断报告；对目标内核
> Heap 事件采集能力进行了验证，并明确记录其限制。

简历不得把未完成的 Heap Ledger、Fingerprint、CMA
或跨层关联写成已实现能力。

# 27. MVP 完成定义

只有同时满足以下条件，才可宣布核心 MVP 完成：

-   [ ] 能在目标环境构建并运行；
-   [ ] 启动时输出内核能力矩阵；
-   [ ] 明确说明实际启用的数据源；
-   [ ] 路线 A 下 alloc/free 采集经真实工作负载验证；
-   [ ] 路线 A 下 Object Ledger 关键边界测试通过；
-   [ ] 路线 B 下明确标注 Heap 对象级能力不可用；
-   [ ] Buddy 快照解析和趋势分析通过测试；
-   [ ] 事件或快照异常会影响数据质量状态；
-   [ ] 规则有模拟正例和反例测试；
-   [ ] 报告包含证据、限制和能力状态；
-   [ ] 采集进程能正常停止并释放资源；
-   [ ] 有构建、运行、测试和演示文档；
-   [ ] 未完成扩展项如实列出。

# 28. 附录：术语与开发检查清单

## 28.1 术语

  --------------------------------------------------------------------------------
  术语                                含义
  ----------------------------------- --------------------------------------------
  Heap                                本项目选定事件源覆盖的内核动态对象分配路径

  Buddy Allocator                     Linux 物理页分配器，按 Order 管理连续页块

  Order                               Buddy 块阶数，Order k 表示包含 (2\^k)
                                      个基础页

  CMA                                 Contiguous Memory Allocator，连续内存分配器

  Tracepoint                          内核静态跟踪点

  BTF                                 BPF Type Format，内核类型信息

  CO-RE                               Compile Once -- Run Everywhere，依赖 BTF
                                      重定位的 eBPF 适配机制

  Ring Buffer                         内核与用户态之间的事件传输机制

  Object Ledger                       用户态对象生命周期账本

  Fingerprint                         规范化调用栈形成的分配路径指纹

  COMPLETE                            当前观测范围内未发现已知关键数据质量问题

  DEGRADED                            数据可用但存在限制

  INCOMPLETE                          数据缺失或丢失使相关结论不可靠
  --------------------------------------------------------------------------------

## 28.2 开发前检查清单

-   [ ] 明确目标内核版本、配置和架构；
-   [ ] 确认是否有 BTF；
-   [ ] 读取候选 Tracepoint format；
-   [ ] 确认 eBPF 加载权限；
-   [ ] 验证 Ring Buffer；
-   [ ] 读取 `/proc/buddyinfo`；
-   [ ] 检查 `/proc/pagetypeinfo`；
-   [ ] 探测 CMA 数据源；
-   [ ] 记录不可用能力；
-   [ ] 制定 Gate A 的实测工作负载。

## 28.3 关键实现注意事项

1.  不要混淆 Heap
    对象与物理页：对象生命周期事件不直接说明它对应哪些物理页。
2.  不要混淆 DMA 与 CMA：DMA 是设备访问内存的机制/场景，CMA
    是连续内存分配机制。
3.  不要把活动对象直接称为泄漏：需要持续增长和工作负载语境。
4.  不要把 CO-RE 当作万能兼容层：BTF、Tracepoint、字段和配置仍需验证。
5.  不要忽略事件丢失：任何事件丢失都可能破坏对象账本。
6.  不要将用户态消费成功与内核事件产生等同：分别观察提交、消费和处理阶段。
7.  不要把 Buddy 理论可拆分数量当成分配成功保证。
8.  不要在规则中把时间共现写成因果。
9.  不要为了功能完整而无限扩张范围：Gate 失败时按预案降级。
10. 不要把未实测的 ARM64、CMA 或其他内核能力写成已完成成果。

------------------------------------------------------------------------

# 最终开发建议

建议严格按以下顺序推进：

1.  先做阶段 0：用真实目标内核完成能力摸底，尤其确认
    BTF、Tracepoint、Buddy 和 CMA 数据源。
2.  通过 Gate A 后再做 Heap 事件采集；若失败，及时切换 Buddy-only。
3.  采集链路稳定后再做 Object Ledger，把地址复用、重复 alloc、unmatched
    free 和事件丢失作为第一优先级测试。
4.  通过 Gate B 后再开发 Fingerprint 和更复杂分析。
5.  跨层规则开发前先完成模拟数据集和反例验证，再用真实工作负载验证指标行为。
6.  CMA 和 ARM64 作为加分项，不能阻塞 MVP。
7.  最终交付包含工具、测试证据、能力矩阵、会话报告和清晰的限制说明。

**本项目的竞争力不在于堆叠多少内存指标，而在于能否把内核观测能力、事件生命周期一致性、跨层证据和数据质量管理做成一个可验证、可解释、可复现的工程系统。**
