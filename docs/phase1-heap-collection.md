# 阶段 1：Heap 采集 PoC

对应设计文档 V1.1 §23「阶段 1」与 §21.2「Gate A：内核事件采集可行性」。

## 目标

在已验证的能力基础上，建立最小但完整的采集链路：

```
kmem/kmalloc ─┐
              ├─ eBPF tracepoint 程序 ── Ring Buffer ── libbpf 轮询
kmem/kfree   ─┘                                          │
                                                         v
                                            有界队列（背压 + 丢失计数）
                                                         │
                                                         v
                                              事件校验 ── 分层统计
```

## 组件

| 文件 | 职责 |
|---|---|
| `bpf/mem_events.bpf.c` | 内核侧：提取 ptr/bytes_req/bytes_alloc，提交到 Ring Buffer，提交失败计数 |
| `bpf/CMakeLists.txt` | clang `-target bpf` 编译、`bpftool gen skeleton` 生成 |
| `include/event.h` | 内核/用户态共享的 `struct km_mem_event`（48 字节，8 字节对齐） |
| `include/collector.h` | 采集器统一接口（两条加载路径共用） |
| `include/event_queue.h` | 有界队列（容量上限 + 满时计数丢弃） |
| `include/layout_check.h` | Tracepoint format 与 eBPF 结构体的布局核对 |
| `src/collector/collector_manual.c` | 加载路径 B：手写 libbpf open/load/attach |
| `src/collector/collector_skeleton.c` | 加载路径 A：bpftool skeleton |
| `src/collector/collector_common.c` | 两条路径共用的事件校验与入队统计 |
| `src/collector/layout_check.c` | 布局核对实现 + 期望布局表 |
| `src/transport/event_queue.c` | 有界队列（pthread mutex + cond） |
| `src/cli/cli_collect.c` | `start` 子命令：采集、统计、Gate A 判读提示 |

## 两条加载路径的关系

两者**对外暴露完全相同的接口**（`collector.h`），差异只在"如何把程序挂上去"：

| | 路径 B（manual，默认） | 路径 A（skeleton） |
|---|---|---|
| 打开 | `bpf_object__open_file()` | `mem_events_bpf__open()`（内嵌对象） |
| 找 map/prog | 按名字字符串查找，失败需显式报错 | 编译期强类型字段 `skel->maps.events` |
| 附加 | `bpf_program__attach_tracepoint(prog, "kmem", "kmalloc")` | `mem_events_bpf__attach()` 全量附加 |
| 优点 | 每一步可解释、可打印，便于展示完整链路 | 代码少、名字拼错在编译期就报错 |
| 缺点 | 名字靠字符串匹配，改名会静默失效 | 受 bpftool 与系统 libbpf 版本差异影响 |

**共用部分**：事件校验、`km_collector_enqueue_event()` 统计、Ring Buffer 回调、
布局核对。因此不存在"两条路径行为不一致"的风险。

选择方式：

```bash
cmake -S . -B build -DKMSCOPE_LOADER=manual    # 默认
cmake -S . -B build -DKMSCOPE_LOADER=skeleton
```

## 布局核对：为什么必须做

eBPF 程序里的 tracepoint 上下文结构体是**按字段偏移硬编码**的：

```c
struct kmalloc_trace_ctx {
    __u16 common_type;   /* offset 0  */
    ...
    __u64 ptr;           /* offset 16 */
    __u64 bytes_req;     /* offset 24 */
};
```

如果目标内核字段顺序或大小变化，程序会读到**错误的偏移**，产生"加载成功但数据错乱"的事件。
这比加载失败更危险。因此 `layout_check.c` 会在 attach **之前**读 `format` 文件逐字段核对，
不匹配就拒绝附加：

```
kmem/kmalloc 布局核对失败: 字段 'bytes_req' 偏移不匹配：内核=32，程序假定=24
```

本机（7.0.0-43-generic）实测布局与期望表一致，核对通过。

## 构建

```bash
cd ~/shared/XRY/KERNEL-MEMORY-SCOPE

# 首次需要生成 vmlinux.h（也可让 CMake 自动生成）
./scripts/gen_vmlinux.sh

cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j"$(nproc)"
```

产物：
- `build/bpf/vmlinux.h` —— 从目标内核 BTF 导出，**不入库**
- `build/bpf/mem_events.bpf.o` —— BPF 字节码
- `build/bpf/mem_events.skel.h` —— 仅 skeleton 路径需要
- `build/kmscope`、`build/test_phase1`

> **关于 vmlinux.h 是否入库**：当前选择不入库、现场生成，理由是永远与目标内核匹配。
> 但这带来一个限制：**没有 ARM64 机器就无法编译出 ARM64 的 BPF 对象**。
> RK3588 适配时需在板子上生成一次并归档到工程外部，同时记录生成元信息
> （内核 release、架构、生成命令、BTF 文件大小）。
> 详见 `docs/reference-projects-and-lessons.md` 第 3.2 节借鉴点 ③。

## 运行

```bash
# 需要 root（CAP_BPF / CAP_SYS_ADMIN）
sudo ./build/kmscope start --duration 15
```

### 关键：什么样的负载才会触发 kmem/kmalloc

`kmem/kmalloc` 跟踪的是**内核内部**的动态堆分配。这一点必须说清楚：

| 负载类型 | 是否触发 kmem/kmalloc | 原因 |
|---|---|---|
| 用户态 `malloc` / `bytearray` / `new` | **否** | 走 glibc 堆 + brk/mmap，不进入内核 kmalloc |
| `dd` 大文件写入 | 部分 | page cache 元数据、buffer head 部分走 kmalloc |
| 网络收发（ping/curl） | **是** | skb 分配、协议栈缓冲区 |
| 大量 `cat /proc/*` | **是** | seq_file 缓冲区就是 `kmalloc(PAGE_SIZE)` |
| 创建/删除大量文件 | 部分 | dentry/inode 主要走 `kmem_cache_alloc`，非本事件源 |
| 内核模块/驱动工作 | 视实现 | 设备缓冲区常用 kmalloc |

因此验证时应使用**能让内核自己分配内存**的负载。推荐组合（在另一个终端执行）：

```bash
# 1) seq_file 缓冲区：每个 cat 都会 kmalloc，最稳定
for i in $(seq 1 300); do cat /proc/meminfo > /dev/null; cat /proc/vmstat > /dev/null; done

# 2) 网络栈：skb 分配
ping -c 2000 -i 0.001 127.0.0.1 > /dev/null 2>&1

# 3) 文件写入：page cache 元数据
dd if=/dev/zero of=/tmp/kmscope_io_test bs=64k count=4000 2>/dev/null
rm -f /tmp/kmscope_io_test
```

> 若系统有 `stress-ng`，`sudo stress-ng --vm 1 --vm-bytes 200M --timeout 15s` 也能产生大量内核分配，
> 但要注意它的分配路径可能偏向 `kmem_cache_alloc`，不一定命中本事件源。

## Gate A 判读

`start` 结束后会打印分层统计与判读提示。判定要点（§21.2）：

- [ ] 至少一条 alloc/free 路径经**实际验证**（事件真实产生）
- [ ] 字段映射和事件语义有证据（alloc/free 数量关系合理）
- [ ] 加载、运行、停止稳定
- [ ] 丢失统计可用（三层计数都能读到）
- [ ] 采集范围和限制有记录

**注意**：「收到了事件」不等于 Gate A 通过。字段语义仍需用可控工作负载核对
（§20.5），例如确认 alloc/free 数量级匹配、size 分布合理。

## 当前限制（必须如实声明）

1. **未采集调用栈**：`stack_id` 恒为 -1，`flags` 置 `STACK_MISSING`。
   因此 Fingerprint（P1）尚无法工作。
2. **只覆盖 kmalloc/kfree**：不含 `kmem_cache_alloc` 系列、`vmalloc`、
   `kmalloc_node` 等路径。报告不得声称覆盖系统全部内存分配。
3. **kfree 事件无大小**：`size` 为 0 且置 `SIZE_UNKNOWN`，释放字节数必须查
   alloc 记录，不能按 0 统计。
4. **`kfree(NULL)` 占事件总量约 60%**：实测 80989 条事件中 50056 条为
   零地址 free。这是内核真实行为（`kfree(NULL)` 是合法 no-op，且内核中
   大量代码直接 `kfree(p)` 不判空），不是数据异常。
   这些事件单独计入 `null_addr_free`，不进入账本、不影响质量判定。
5. **start 为前台运行**：工具不 daemon 化（有意为之）；需要后台时交给
   `nohup`，`status`/`stop` 通过 pid 文件工作，已实现，见
   `docs/phase12-status-stop.md`。
6. **`--alloc-only` / `--free-only` 在 skeleton 路径下不生效**：skeleton 的
   `attach` 会附加全部程序，选择性附加属于后续改进。
7. **ARM64 未验证**：`-mcpu` 是 BPF 指令集版本（v1–v4），不是宿主架构；
   移植 RK3588 需用目标内核 BTF 重新生成 `vmlinux.h`，
   `__TARGET_ARCH_arm64` 会按 `CMAKE_SYSTEM_PROCESSOR` 自动选择；
   老内核 verifier 可用 `-DKMSCOPE_BPF_MCPU=v1|v2`。运行时行为**未实测**。

## 实测数据（x86_64, 7.0.0-43-generic, 15 秒）

```
ringbuf_consumer_event : 80989
event_size_mismatch    : 0
event_zero_timestamp   : 0
malformed_event_count  : 0
null_addr_free         : 50056   (61%，kfree(NULL))
null_addr_alloc        : 0
userspace_queue_drop   : 0
ledger_processed_event : 30933   (= 80989 - 50056)

alloc : 15213
free  : 15720
```

数据自洽：`50056 + 30933 = 80989`，`15213 + 15720 = 30933`。
`free` 略多于 `alloc` 属正常——`kfree` 会释放采集开始前已存在的对象。

## 测试

```bash
./build/test_phase1
```

覆盖：队列容量/满时丢弃/关闭唤醒、事件结构校验、三层丢失计数分离、
布局核对（匹配 / 偏移不匹配 / 缺字段）、期望表与 eBPF 结构体一致性锚点。

## 下一步（阶段 2）

在 Ledger 中实现地址哈希表与生命周期配对，把 §20.2 的 12 个必测用例
（含重复 alloc、未匹配 free、丢 alloc 后收 free、地址复用）逐一覆盖。
