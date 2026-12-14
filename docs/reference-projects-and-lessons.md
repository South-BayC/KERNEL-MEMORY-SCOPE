# 参考项目调研与经验借鉴

> 本文档记录对两个参考项目的调研结论、可借鉴的设计模式，
> 以及"为什么现在不采纳"的判断依据。
>
> **状态：仅文档记录。本文列出的改进项均未写入代码。**
> 每个改进项都标注了"何时才值得实现"的触发条件，
> 避免在没有验证环境的情况下引入无法验证的复杂度。

---

## 1. 调研范围与深度声明

必须如实说明本次调研的深度，避免读者高估结论可靠性。

| 项目 | 压缩包大小 | 条目数 | 实际调研深度 |
|---|---|---|---|
| `ebpf_leak_monitor-main.zip` | 1.3 KB | 4 | **全文读完**（内容极少） |
| `huatuo-main.zip` | 85 MB | 15954 | **抽样阅读约 10 个文件**，聚焦 `bpf/` 与 `core/metrics/memory_*` |

对 huatuo 的结论仅覆盖：BPF 侧的内存相关程序、头文件组织方式、
编译脚本、Go 侧内存指标采集。**未**审阅其 API 层、存储层、
告警层与完整的事件消费链路。文中的评价不应被理解为对
huatuo 整体工程质量或架构的判断。

---

## 2. ebpf_leak_monitor：无可参考内容

压缩包内全部条目：

```
ebpf_leak_monitor-main/                       (0 B)
ebpf_leak_monitor-main/README.md              (391 B)
ebpf_leak_monitor-main/Server/                (0 B)
ebpf_leak_monitor-main/Server/main.go         (609 B)
```

`README.md` 声称：

> A lightweight eBPF-based system for real-time memory leak detection using
> kernel-level tracing of `kmalloc` and `kfree`. Includes a C-based agent,
> a Go-powered server, and a MERN web app for live visualization and analysis.

但压缩包中 **没有任何 C 代码、没有任何 eBPF 程序、没有前端**。
仅存一个 609 字节的 HTTP POST 接收器：

```go
// ebpf_leak_monitor-main/Server/main.go
func textHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost { ... }
    body, err := io.ReadAll(r.Body)
    log.Printf("Data received: %s", string(body))
    fmt.Fprintf(w, "Received: %s", string(body))
}
```

**结论：该项目无法提供任何技术参考。** 它的主题（kmalloc/kfree 追踪 +
泄漏检测）与本项目高度重合，但仓库内容不足以构成参考。

⚠️ 这一点值得记录：如果后续需要引用"同类项目"作为对比，
不应引用此项目，否则会造成"同类项目只有几百行"的错误印象。

---

## 3. huatuo（huatuo-bamai v2.3.0）：有真实参考价值

### 3.1 项目定位差异（为什么不能直接参考其功能设计）

| 维度 | huatuo | 本项目 |
|---|---|---|
| 语言栈 | Go（用户态）+ C（BPF） | C11（用户态 + BPF） |
| 内存观测粒度 | **cgroup 级**、**page 级**、vmstat 指标 | **对象级**（Ledger）+ **Buddy 页级** |
| 是否有对象生命周期账本 | **无** | 核心功能（阶段 2） |
| 是否有跨层关联/诊断规则 | 无（做指标采集与告警） | 核心功能（阶段 4） |
| 部署形态 | DaemonSet + apiserver + 时序库 | 单机 CLI 工具 + 会话文件 |

**关键判断：huatuo 不解决本项目的核心问题。**

它采集的是"宿主/容器的内存使用量随时间的变化"，属于**指标监控**范式。
本项目要回答的是"哪些分配路径产生了对象、哪些对象没被释放、
事件丢失如何影响结论"，属于**生命周期一致性分析**范式。
两者数据模型不同，无法复用其核心逻辑。

因此借鉴范围限定在**底层工程技巧**，不涉及功能设计。

### 3.2 可借鉴点清单

#### 借鉴点 ①：Tracepoint 参数的稳定访问方式（价值最高）

**他们的问题与解法**（`bpf/include/bpf_tracepoint.h`）：

```c
/* Vendor kernels can append fields to trace_entry, shifting tracepoint args. */
static __always_inline const void *tracepoint_arg(const void *ctx, u32 index)
{
    u32 offset = bpf_core_type_size(struct trace_entry);
    const void *arg = NULL;

    offset = (offset + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
    bpf_probe_read_kernel(&arg, sizeof(arg),
                          (const char *)ctx + offset + index * sizeof(void *));
    return arg;
}
```

核心思想：**参数起始偏移 = `sizeof(struct trace_entry)` 向上对齐到指针宽度**，
其中 `sizeof(struct trace_entry)` 由 CO-RE 在加载时按目标内核真实 BTF 解析，
而不是编译期写死。

**我们当前的实现与差距**

`bpf/mem_events.bpf.c` 中：

```c
struct kmalloc_trace_ctx {
    __u16 common_type;      /* offset 0  */
    __u8  common_flags;     /* offset 2  */
    __u8  common_preempt_count; /* offset 3 */
    __s32 common_pid;       /* offset 4  */
    __u64 call_site;        /* offset 8  */
    __u64 ptr;              /* offset 16 */
    __u64 bytes_req;        /* offset 24 */
    __u64 bytes_alloc;      /* offset 32 */
    __u64 gfp_flags;        /* offset 40 */
};
```

这是**编译期硬编码偏移**。我们的防护措施是 `layout_check.c`：
attach 前读 `format` 文件逐字段核对偏移，不匹配则拒绝附加。

| | huatuo 方式 | 我们当前方式 |
|---|---|---|
| 偏移来源 | 运行时 CO-RE 解析 `trace_entry` 大小 | 编译期硬编码 + 加载前静态核对 |
| 字段前移/后移时 | 自动适应 | 拒绝附加（功能失效但不会错乱） |
| 追加字段时 | 自动适应 | 若追加在末尾则不受影响；若在 `ent` 后追加则**核对会发现偏移变化并拒绝** |
| 复杂度 | 需要 `trace_entry` 在目标 BTF 中存在 | 简单，纯用户态核对 |
| 可解释性 | 较难（运行时行为） | 高（能打印具体哪个字段不匹配） |

**判断：当前不实现，但 RK3588 适配时必须实现。**

理由：
- 当前目标内核固定为 7.0.0-43-generic，`layout_check` 已验证通过，
  硬编码偏移没有实际风险；
- 引入 `tracepoint_arg` 需要额外验证"目标 BTF 中确实有 `trace_entry`"，
  当前没有第二个内核可验证；
- 而 RK3588 的 vendor 内核（多为 5.10.x BSP）**极可能**在 `trace_entry`
  后追加厂商字段，届时硬编码偏移会失效——这正是该方案的目标场景。

**触发条件**：拿到 RK3588 板子、确认其 `format` 文件与 x86 存在偏移差异时。

#### 借鉴点 ②：CO-RE 兼容结构体模式

**他们的做法**：为已知会变化的字段定义 `___compat` 结构体，
并用 `bpf_core_field_exists()` 在运行时选择读取路径。

```c
/* bpf/native_physical_alloc.c */
struct folio___compat {
    unsigned long _flags_1;
    unsigned int _folio_nr_pages;
    unsigned int _nr_pages;
} __attribute__((preserve_access_index));

if (bpf_core_field_exists(folio->_nr_pages)) {
    /* v6.15-v7.2 with CONFIG_MEMCG or CONFIG_SLAB_OBJ_EXT. */
    nr_pages = BPF_CORE_READ(folio, _nr_pages);
} else if (bpf_core_field_exists(folio->_folio_nr_pages)) {
    /* v6.8-v6.14 on 64-bit kernels. */
    nr_pages = BPF_CORE_READ(folio, _folio_nr_pages);
} else {
    ...
}
```

另有 `bpf/include/bpf_compat_7_0.h`，专门隔离 7.0+ 的字段重命名：

```c
/* bio::bi_issue 在 7.0+ 被替换为 bio::issue_time_ns */
struct bio___7_0 {
    u64 issue_time_ns;
} __attribute__((preserve_access_index));
```

**对我们有什么意义**

注意一个反直觉的事实：**7.0 内核本身就发生过字段变更**。
huatuo 为此专门建了 `bpf_compat_7_0.h`。这说明"新内核 = 稳定"是错误假设，
字段漂移在任何版本都可能发生。

我们当前只读取 tracepoint 的 `format` 字段（由内核稳定导出），
**不直接访问内核结构体内部字段**，因此暂时不受 `struct page`/`folio`
这类变更影响。这是我们架构上的一处优势，应当明确记录。

但阶段 2 若需要访问 `struct page`（例如把 kmalloc 对象映射到物理页，
或分析 slab 的 per-cpu 缓存），就会直接面对这类漂移。

**判断：记录为设计预案，不实现。** 触发条件：开始直接访问内核结构体字段时。

#### 借鉴点 ③：vmlinux.h 的多架构组织方式

**他们的做法**：

```c
/* bpf/include/vmlinux.h */
#ifdef __TARGET_ARCH_x86
#include "vmlinux_x86.h"
#elif defined(__TARGET_ARCH_arm64)
#include "vmlinux_arm64.h"
#endif
```

同时把两个架构的生成产物**都纳入仓库**：

| 文件 | 大小 |
|---|---|
| `vmlinux_x86.h` | 2.0 MB |
| `vmlinux_arm64.h` | 1.8 MB |

**这对我们此前建议的修正**

我此前建议"`vmlinux.h` 不入库、现场生成"。huatuo 的选择提供了反证：
**入库的唯一理由是支持在没有目标架构机器的条件下交叉编译**。

对我们的具体权衡：

| 方案 | 优点 | 缺点 |
|---|---|---|
| A. 不入库，现场生成（当前） | 永远与目标内核匹配，仓库轻 | **没有 ARM64 机器就无法编译 ARM64 BPF 对象** |
| B. 按架构入库 | 可交叉编译、可复现 | 仓库增加 2–4 MB；产物绑定特定内核，易误导使用者 |
| C. 折中：不入库，但保存生成元信息 | 兼顾 | 需额外维护元信息文件 |

**判断：维持方案 A（当前离线生成），但补充记录生成元信息。**

理由：我们当前只有 x86 场景，入库 2 MB 产物没有收益。
但必须解决"ARM64 如何编译"的问题——做法是：
**在 RK3588 上用 BTF 生成一次，把该文件与元信息一起归档到工程外部的快照目录**，
而不是塞进源码仓库。

需要记录的元信息（当前尚未落地）：
- 目标内核 release
- 目标架构
- 生成时间
- 生成命令（`bpftool btf dump file /sys/kernel/btf/vmlinux format c`）
- BTF 文件大小（可用于判断是否被裁剪）

#### 借鉴点 ④：BPF 侧限流（防止事件风暴）

**他们的做法**（`bpf/include/bpf_ratelimit.h`）：

```c
struct bpf_percpu_ratelimit_state {
    u64 window_start_ns;
    u32 events_in_window;
};

/* State must reside in a per-CPU map because updates are lockless. */
static __always_inline bool
bpf_percpu_ratelimited_ns(struct bpf_percpu_ratelimit_state *state,
                          u64 interval_ns, u32 burst)
{
    u64 now_ns = bpf_ktime_get_ns();
    if (!state->window_start_ns ||
        now_ns - state->window_start_ns >= interval_ns) {
        state->window_start_ns = now_ns;
        state->events_in_window = 0;
    }
    if (state->events_in_window >= burst)
        return true;
    state->events_in_window++;
    return false;
}
```

要点：**状态必须放 per-CPU map**，否则多核并发更新需要原子操作。

**我们的现状**

没有限流。高负载下的保护机制是：Ring Buffer `reserve` 失败 →
`kernel_submit_fail` 计数递增。

这符合设计文档 §9.3（丢失必须计数），但不理想：

| | 限流 | 我们当前 |
|---|---|---|
| 丢什么 | 主动丢弃超出突发的**低频优先级**事件 | Ring Buffer 满时随机丢 |
| 可观测性 | 有主动丢弃计数 | 有 `kernel_submit_fail` 计数 |
| 对账本的影响 | 可控（可设计为只丢桩事件） | 不可控（可能丢关键 free） |

**判断：不实现。** 当前实测 15 秒 8 万事件，`kernel_submit_fail = 0`，
16 MiB Ring Buffer 有充足余量。**没有观测到的事件风暴，不应预先优化。**

触发条件：压力测试出现 `kernel_submit_fail > 0` 且工作负载无法调整时。

#### 借鉴点 ⑤：BPF 编译选项（`-mcpu` 取值）

**他们的做法**（`build/clang.sh`）：

```sh
ARCH=$(uname --machine | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
DEFAULT_COMPILE_OPTIONS="-Wall -O2 -g -target bpf -D__TARGET_ARCH_${ARCH} -mcpu=v1 -c"
```

注意 **`-mcpu=v1`**，而我们用的是 **`-mcpu=v3`**。

| `-mcpu` | 要求 | 可用原子指令 | 兼容性 |
|---|---|---|---|
| `v1` | 所有支持 eBPF 的内核 | 无 | 最好 |
| `v2` | 4.13+ | `bpf_probe_read_kernel` 等 helper | 好 |
| `v3` | 5.1+ | `__sync_fetch_and_add` 等原子操作 | 中 |

我们在 `bpf/mem_events.bpf.c` 中使用了 `__sync_fetch_and_add()` 给
`submit_fail` 计数，因此**必须** `-mcpu=v3`（实测已验证可加载）。

**判断：保持 `v3`，但把取值改为可配置。**

理由：当前代码确实需要原子操作。若将来 RK3588 的 BSP 内核版本过低
（eBPF 已支持但缺少原子指令支持），`v3` 会加载失败。届时需要：
- 方案一：降到 `v2`，把 `submit_fail` 改为 per-CPU array，用户态求和
- 方案二：`-mcpu` 由 CMake 变量控制，按目标内核选择

**触发条件**：RK3588 上 verifier 报 `unknown opcode` 或
`invalid mem access` 时。

#### 借鉴点 ⑥：`format` 文件之外的参数访问（附带观察）

`bpf_tracepoint.h` 中还展示了处理 `__data_loc` 字符串字段的方式：

```c
static __always_inline char *__data_loc_address(char *ctx, u32 __data_loc)
{
    return ((char *)ctx + (__data_loc & 0xffff));
}
```

我们当前不读取任何 `__data_loc` 字段（`kmalloc`/`kfree` 的字段都是定长），
因此**无需求**。但如果阶段 2 之后要采集 `comm`（进程名）等字符串字段，
这是唯一正确的读法——`__data_loc` 是"低 16 位为偏移"的编码，
不能当作普通整数使用。

**判断：记录为知识储备，不实现。**

---

## 4. 明确不采纳的部分

为避免"看到什么就抄什么"，明确列出不采纳的内容及理由：

| huatuo 的做法 | 不采纳理由 |
|---|---|
| Go + C 双语言栈 | 本项目技术栈已定为 C11；引入 Go 会破坏单一构建体系，且简历叙事上"用 C 做系统级工具"更有说服力 |
| cgroup 级内存指标采集 | 与我们的对象级账本范式不同，合并会造成概念混乱 |
| DaemonSet / apiserver 部署形态 | 本项目定位单机诊断工具，不需要分布式组件 |
| Grafana 面板与 ES 存储 | 属于可视化层，本项目 P2 才考虑 |
| `DEFINE_PROFILER_MAPS` 宏体系 | 他们的宏是为多子系统复用设计的，我们只有一个采集程序，宏会降低可读性 |
| 直接 kprobe `page_add_new_anon_rmap` 等内核函数 | 内核函数签名跨版本变化频繁；我们优先用 tracepoint（由内核保证 `format` 稳定） |

**架构上的一处主动选择**：我们坚持用 Tracepoint 而非 Kprobe，
正是为了避免 huatuo 必须维护大量 `___compat` 结构体的问题。
代价是可见的观测点更少（Kprobe 可挂任意函数），
收益是字段布局可被 `format` 文件验证。这是有意识的取舍，
应写入设计决策记录。

---

## 5. RK3588 适配预置方案（设计预案，未实现）

基于本文调研，RK3588 适配时按以下顺序推进：

```
第 1 步：能力探测（不改代码，直接跑）
    sudo ./build/kmscope caps
    → 确认 BTF 是否存在、kmalloc/kfree 事件是否存在、Ring Buffer 是否支持

第 2 步：若 BTF 存在
    在板子上生成 ARM64 vmlinux.h
    → 按架构归档，记录元信息
    → 用 -D__TARGET_ARCH_arm64 重新编译 BPF 对象
    → 不需要改 BPF 源码

第 3 步：若 BTF 存在但 format 偏移与 x86 不同（极可能）
    → 用 layout_check 的报错定位具体字段
    → 若差异在字段偏移：修正期望表（改动小）
    → 若差异在 trace_entry 后追加字段：引入借鉴点 ① 的 tracepoint_arg
    → 若涉及内核结构体字段：引入借鉴点 ② 的 ___compat 模式

第 4 步：若 BTF 不存在（BSP 内核常见）
    → CO-RE 路线终止
    → 按设计文档 §21.2 转 Buddy-only
    → 在 README/报告/简历中如实声明不具备 Heap 对象级能力
```

**关键前置判断点**：第 1 步的 `caps` 输出即可决定是否值得投入第 2–3 步。
这与设计文档 §21 的 Gate 纪律一致——**先用探测结果决定投入，不凭假设。**

---

## 6. 本文档的落地状态

| 项目 | 文档记录 | 代码实现 |
|---|---|---|
| 借鉴点 ① tracepoint_arg | ✅ 本文第 3.2 节 | ❌ 未实现（待 RK3588 验证） |
| 借鉴点 ② ___compat 模式 | ✅ 本文第 3.2 节 | ❌ 未实现（待需要访问内核结构体） |
| 借鉴点 ③ vmlinux.h 多架构 | ✅ 本文第 3.2 节 | ⚠️ 部分（当前仅现场生成，无元信息） |
| 借鉴点 ④ BPF 限流 | ✅ 本文第 3.2 节 | ❌ 未实现（未观测到事件风暴） |
| 借鉴点 ⑤ -mcpu 可配置 | ✅ 本文第 3.2 节 | ❌ 未实现（当前硬编码 v3） |
| 借鉴点 ⑥ __data_loc 读取 | ✅ 本文第 3.2 节 | ❌ 无需（当前不读字符串字段） |
| Tracepoint 优先于 Kprobe 的取舍 | ✅ 本文第 4 节 | ✅ 已是当前实现 |

**综上：本次调研的全部产出均为文档，未改动任何代码。**
每项都标注了触发条件，避免无验证环境的盲目实现。

---

## 7. 调研带来的一个自我修正

上一轮我曾建议"`vmlinux.h` 不入库"。经过本次调研，该建议需要修正为：

> **不入库是对的，但必须补上"生成元信息记录"与"ARM64 产物归档位置"的约定，
> 否则 RK3588 适配时会陷入"有源码但无法编译 BPF 对象"的困境。**

这说明一个方法论：**技术建议必须包含"在什么条件下成立"，
否则看似正确的建议在场景变化后就是陷阱。**
本项目所有设计决策都应遵循这一原则——
这也是设计文档 §21 反复强调 Gate 与书面记录的原因。
