# 架构图与数据流图

对应设计文档 V1.1 §5.1（模块职责）、§5.2（数据流）、§26.2（必须保留的演示材料）。

本文件是 §26.2 要求的「架构图和数据流图」。图用 Mermaid 编写，
GitHub / VS Code / Typora 可直接渲染；纯文本也可读，便于 code review。

图中模块名与 §5.1 的表格一一对应，箭头方向与 §5.2 的 10 步数据流一致。

---

## 1. 分层架构

```
┌─────────────────────────────────────────────────────────────────────┐
│ 内核态（eBPF，bpf/mem_events.bpf.c）                                 │
│                                                                     │
│   tracepoint: kmem/kmalloc          tracepoint: kmem/kfree          │
│                        │                              │             │
│                        └──────────┬───────────────────┘             │
│                                   ▼                                 │
│                    Event Producer（只提取最小字段）                   │
│                    bpf_get_stackid → STACK_TRACE map                │
│                                   │                                 │
│                        BPF Ring Buffer（有界）                       │
│                        submit_fail 计数器（提交失败可读）              │
└───────────────────────────────────┼─────────────────────────────────┘
                                    │ mmap + poll
┌───────────────────────────────────▼─────────────────────────────────┐
│ 用户态                                                               │
│                                                                     │
│  ┌──────────────┐   ┌────────────────────┐   ┌───────────────────┐  │
│  │BPF Loader    │   │Ring Buffer Consumer│   │Event Normalizer   │  │
│  │libbpf        │──▶│poll + 分层丢失统计  │──▶│统一字段/时间基准   │  │
│  │（路线 A/B）   │   │有界队列 + 背压      │   │CLOCK_MONOTONIC    │  │
│  └──────────────┘   └────────────────────┘   └─────────┬─────────┘  │
│                                                        │            │
│         ┌──────────────────────────────────────────────┤            │
│         ▼                        ▼                     ▼            │
│  ┌─────────────┐        ┌──────────────┐      ┌──────────────────┐  │
│  │Object Ledger│        │Fingerprint   │      │Timeline          │  │
│  │activity 表   │        │按 stack_id   │      │窗口聚合 §14.3     │  │
│  │地址复用检测  │        │聚合活动量     │      │64 窗口滑动        │  │
│  └──────┬──────┘        └──────┬───────┘      └────────┬─────────┘  │
│         │                      │                       │            │
│         │        ┌─────────────┴───────────┐           │            │
│         │        ▼                         ▼           │            │
│         │  ┌──────────────┐        ┌──────────────┐     │            │
│         │  │Buddy Collector│        │CMA Analyzer  │     │            │
│         │  │/proc/buddyinfo│        │仅数据可靠时   │     │            │
│         │  │环形 512 帧    │        │（P2，现仅探测）│     │            │
│         │  └──────┬───────┘        └──────┬───────┘     │            │
│         │         │                       │             │            │
│         └─────────┴───────────┬───────────┴─────────────┘            │
│                               ▼                                     │
│                    ┌────────────────────┐                           │
│                    │Rule Engine         │  §15 四条规则              │
│                    │证据/限制/建议       │                           │
│                    └─────────┬──────────┘                           │
│                              ▼                                      │
│                    ┌────────────────────┐                           │
│                    │Quality Manager     │  §16 四态 + 抑制强结论     │
│                    └─────────┬──────────┘                           │
│                              ▼                                      │
│                    ┌────────────────────┐                           │
│                    │Session / Report    │  §18 会话 12 文件 + 报告   │
│                    └────────────────────┘                           │
└─────────────────────────────────────────────────────────────────────┘
```

> 覆盖范围说明（§8.4）：图中 `kmem_cache_free` 仅在 `--cache-free` 时补采，
> `kmem_cache_alloc` **从不采集**（README「已知边界」）。Heap 主路径只有
> `kmalloc` / `kfree`。

---

## 2. 数据流时序（§5.2 的 10 步）

```mermaid
sequenceDiagram
    autonumber
    participant U as 用户
    participant CLI as CLI (start)
    participant CAP as Capability Probe
    participant BPF as BPF Loader + Kernel
    participant RB as Ring Buffer
    participant CONS as Consumer 线程
    participant LED as Object Ledger
    participant BUD as Buddy 线程
    participant ANA as Analyzer / Rule
    participant SES as Session

    U->>CLI: kmscope start --stacks
    CLI->>CAP: 探测能力（§7.1）
    CAP-->>CLI: 能力矩阵 + 选定事件源
    Note over CLI,CAP: 探测结果写入 capability.json
    CLI->>BPF: 加载并 attach（布局核对通过才附加）
    BPF->>RB: 事件（最小字段 + stack_id）
    loop 每个事件
        CLI->>RB: poll
        RB->>CONS: 入有界队列
        CONS->>LED: alloc/free 配对
        CONS->>CONS: 窗口边界 → 指纹快照
    end
    loop 每个采样周期
        BUD->>BUD: 读 /proc/buddyinfo → 环形帧<br/>顺带读 /proc/pagetypeinfo → Order>=4 首末汇总
    end
    U->>CLI: Ctrl-C / kmscope stop
    CLI->>CONS: 停止 + join
    CLI->>BUD: 停止 + join
    CLI->>ANA: 窗口序列 + Buddy 趋势 + 质量
    ANA->>ANA: 规则判定（质量不足则抑制）
    ANA->>SES: 写 12 个会话文件
    SES-->>U: 文本报告 + 会话路径
```

---

## 3. 报告生成路径（采集与分析解耦）

```mermaid
flowchart LR
    subgraph 目标机[目标机（需要 root）]
        S1[start: 采集] --> S2[sessions/会话ID/]
    end

    subgraph 分析机[任意机器（不需要 root）]
        S2 -.拷贝.-> R1[report]
        S2 -.拷贝.-> R2[analyze]
        S2 -.拷贝.-> R3[diff]
        R1 --> O1[文本 12 段 / JSON]
        R2 --> O2[可复核判读]
        R3 --> O3[两次会话对照]
    end

    style S1 fill:#e8f4ea
    style O1 fill:#e8eef8
    style O2 fill:#e8eef8
    style O3 fill:#e8eef8
```

这条路径是项目"可用工具"与"一次性脚本"的分界线：
采集只需一次，报告可以反复重放，事后可复核。

---

## 4. 会话文件布局（§18.3）

```mermaid
flowchart TD
    M[meta.json<br/>ID/时间/内核/指纹算法版本] --> C1[config.json]
    M --> C2[capability.json<br/>能力探测结果]
    M --> C3[stats.json<br/>三层丢失统计]
    M --> C4[ledger.json<br/>账本+不变式]
    M --> C5[windows.json<br/>逐窗口 series]
    M --> C6[buddy.json<br/>逐帧 frames<br/>+ 迁移类型首末汇总]
    M --> C7[stacks.json<br/>指纹 §11.4 十字段]
    M --> C8[quality.json]
    M --> C9[rules.json]
    M --> C10[perf.json]
    M --> C11[page_fail.json<br/>页面分配失败采样<br/>未启用时 measured=false]

    style C2 fill:#fff3cd
    style C5 fill:#fff3cd
    style C6 fill:#fff3cd
    style C7 fill:#fff3cd
```

黄色标注的是"为了事后可复核"而额外落盘的原始数据：
能力快照、逐窗口序列、逐帧 Buddy（含迁移类型首末汇总）、完整指纹字段。
只存聚合结论时，算法一改旧会话就无法复算。

---

## 5. 为什么这些图必须存在

§26.2 把"架构图和数据流图"列为**必须保留**的演示材料。
理由不是好看，而是：

1. **能力边界要能被一眼看清**：哪些模块在无 root 时不可用、
   CMA 为何只是探测而非分析，图上标注比文字更难含糊过去；
2. **数据流要能被质疑**：丢了事件会影响哪一层结论，
   只有画出链路才能定位（这也是 §9.3 分层统计的动机）；
3. **降级路径要显式**：Buddy-only、质量不足抑制规则，
   这些"能力不足时的安全行为"必须在图上可见，而非藏在代码里。
