# 目标板适配与交叉构建设计（Portability Design）

设计依据：设计文档 V1.1 §4.3（P2 扩展）、§6.3（CO-RE 边界）、§7（能力驱动兼容）、
§19.3（安全）、§23（阶段验收）。本文件定义“同一代码库 → 多块板子”的配置、构建、
运行与验收流程。

> 现状定位：当前版本已在一台 x86_64 / 7.0.0 内核上完成全功能验证。
> 本文描述的流水线把“板子差异”收敛为声明式配置，使同一代码库可以面向不同
> 目标内核与架构构建；**M1（本文件对应的实现）先打通“配置 → 生成 → 构建 →
> 运行”的骨架，并在验证机上以“本机即目标板”走通全流程**。

---

## 1. 设计目标

1. **单一代码库、N 个目标**：不为每块板拉分支，差异全部进 profile 与生成物。
2. **配置驱动**：目标架构、工具链、内核来源、BPF 指令集版本、构建目录都可交互配置。
3. **构建可复现**：profile 与探测结果随产物一起落盘，任何一次构建都能回答
   “用哪个内核、哪个工具链、哪些能力编出来的”。
4. **编译期决定“能否编”，运行期决定“能否用”**：不靠内核版本号猜功能，
   由 `caps` 用 `format`、`kallsyms`、实际加载测试判定。
5. **失败可解释**：布局不符、符号缺失、传输不支持时必须显式降级或拒绝，
   并写进能力矩阵与报告。

## 2. 关键事实（决定方案边界）

- eBPF 程序由 `clang -target bpf` 编译，**字节码与宿主 CPU 架构无关**；
  真正需要交叉编译器的是用户态程序与 libbpf。
- BPF 侧编译需要**目标内核的 vmlinux.h**：由目标内核 BTF 或带调试信息的
  `vmlinux` 生成，不能复用宿主机的。
- Ring Buffer 需要内核 **≥ 5.8**；更老内核需要 perf buffer 回退。
- 32 位 ARM 的指针宽度为 4，tracepoint 上下文偏移与 64 位不同；
  当前 BPF 侧 ctx 结构体是手写固定布局，必须在 M2 改为由 format 驱动。
- `kfree_rcu` sheaf（≥6.18）与 page-fail 分配器符号随内核版本变化，
  必须按符号存在性选择，而不是按版本号硬编码。

## 3. 总体架构

```
┌──────────────────────────────────────────────────────────────────┐
│ 1. 配置（交互或文件）                                             │
│    kmscope target config  ──▶  profiles/<name>.json            │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ 2. 目标事实探测（板上执行，或对验证机执行）                         │
│    kmscope target probe   ──▶  profiles/<name>.probe.json      │
│    · uname / arch / page_size / word_size                         │
│    · BTF、tracefs、候选 tracepoint 的 format 字段表                │
│    · 关键符号（sheaf / bulk / alloc_pages 系列）                   │
│    · 内核配置、安全策略、Ring Buffer 版本条件                      │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ 3. 生成构建输入（主机执行）                                        │
│    kmscope target gen     ──▶  build/targets/<name>/           │
│    · vmlinux.h（来自目标 BTF / vmlinux）                           │
│    · build_features.h（字宽、ringbuf、sheaf…）                     │
│    · target.cmake（vmlinux.h 路径、BPF ISA、工具链、构建目录）      │
│    · manifest.json（profile + probe 摘要 + 哈希）                  │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ 4. 构建（用户态交叉编译 + BPF 宿主编译）                           │
│    cmake -B <build> -DKMSCOPE_TARGET_CMAKE=.../target.cmake       │
│    cmake --build <build>                                          │
│    产物：kmscope（目标架构） + mem_events.bpf.o（架构无关）        │
└───────────────────────────────┬──────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────┐
│ 5. 板端运行                                                       │
│    kmscope caps            → 实测能力矩阵（可用/不可用/降级）      │
│    kmscope start           → 按能力选传输、探针、功能             │
│    kmscope report --session ...                                   │
└──────────────────────────────────────────────────────────────────┘
```

### 3.1 构建期与运行期的职责划分

| 决策 | 构建期 | 运行期 |
|---|---|---|
| 目标架构、工具链 | ✅ profile | — |
| vmlinux.h / 类型 | ✅ 目标内核生成 | 仅 CO-RE 需要时读取运行时 BTF |
| BPF 指令集版本 | ✅ `KMSCOPE_BPF_MCPU` | — |
| tracepoint 字段是否可用 | 生成期记录候选 | ✅ 加载前用 format 复核 |
| ringbuf / perf 传输 | 能力宏提示 | ✅ 实测后选择 |
| sheaf / page-fail 符号 | 探测期记录 | ✅ 附加前确认 |
| 质量等级与降级 | — | ✅ 质量体系 |

## 4. Target Profile

文件：`profiles/<name>.json`。所有字段都能由 `kmscope target config` 交互生成。

```json
{
  "schema_version": 1,
  "name": "vm-native",
  "mode": "native",
  "arch": "x86_64",
  "word_size": 8,
  "toolchain": {
    "prefix": "",
    "sysroot": "",
    "static_libbpf": false
  },
  "kernel": {
    "btf": "/sys/kernel/btf/vmlinux",
    "vmlinux": "",
    "source": ""
  },
  "bpf": {
    "mcpu": "v3",
    "target_arch": "x86"
  },
  "build_dir": "build-target/vm-native"
}
```

字段语义：

| 字段 | 说明 | 校验 |
|---|---|---|
| `mode` | `native`（板端自编/验证机）或 `cross` | 交叉模式必须给 `toolchain.prefix` |
| `arch` | `x86_64` / `aarch64` / `armv7l` … | 与 `bpf.target_arch` 一致 |
| `kernel.btf` | 目标 BTF 文件 | 存在且可读 |
| `kernel.vmlinux` | 目标 `vmlinux`（含 BTF） | 与 btf 二选一 |
| `kernel.source` | 内核源码/构建树 | 解析 `<source>/vmlinux` |
| `bpf.mcpu` | BPF 指令集版本 v1–v4 | 不是宿主架构 |
| `build_dir` | 构建输出目录 | 默认 `build-target/<name>` |

## 5. 流水线各步骤

### 5.1 `kmscope target config`（交互）

- 依次询问：名称、模式（native/cross）、架构、工具链前缀、sysroot、
  内核来源（BTF / vmlinux / 源码树）、BPF 指令集版本、构建目录；
- 写入 `profiles/<name>.json`；CI 可直接手写该 JSON（字段见第 4 节）；
- 工具链存在性需人工确认：配置脚本只记录前缀，构建时由 cmake 报错。

### 5.2 `kmscope target probe`（在目标上执行）

输出 `profiles/<name>.probe.json`，只记录事实：

- `uname`、`arch`、`page_size`；
- BTF 是否可读；tracefs 根目录；
- 候选对照：`kmem/kmalloc`、`kmem/kfree`、`kmem/kmem_cache_free` 的
  `format` **字段表**（名/偏移/大小/有符号）；
- 关键符号存在性：`__kfree_rcu_sheaf`、`kmem_cache_free_bulk`、
  `__alloc_frozen_pages_noprof`、`__alloc_pages_noprof`、`__alloc_pages`；
- 内核配置项（`CONFIG_BPF_SYSCALL`、`CONFIG_KPROBE_EVENTS`、`CONFIG_BPF_JIT`、
  `CONFIG_DEBUG_INFO_BTF` 等，能读到才记录）；
- 安全策略线索（`unprivileged_bpf_disabled`、lockdown、SELinux/AppArmor 状态）。

> 读取 tracefs 与部分 kallsyms 通常需要 root；脚本在非 root 时会明确提示
> 哪些项不可读，而不是把它们当成“不存在”。

### 5.3 `kmscope target gen`（在主机执行）

1. 解析内核来源，按 `btf → vmlinux → source/vmlinux` 顺序取输入；
   （读取 `/sys/kernel/btf/vmlinux` 通常需要 root；非 root 时脚本会给出 sudo 提示，
   生成后可用 `sudo chown -R "$USER" build/targets` 把产物交还给自己）
2. 调 `bpftool btf dump file <input> format c` 生成 `vmlinux.h`；
3. 由 `probe.json` 生成 `build_features.h`（构建时用 `-include` 强制包含，
   使目标能力在编译期可见；M2 起据此裁剪代码路径）：
   ```c
   #define KM_WORD_SIZE 8
   #define KM_HAVE_RINGBUF 1
   #define KM_HAVE_SHEAF 1
   #define KM_HAVE_PAGE_FAIL 1
   #define KM_HAVE_BTF_RUNTIME 1

   /* 目标 tracepoint 字段偏移（来自 probe 的 format 解析）：
      32 位与 64 位、字段重排都按此读取，不再依赖手写结构体。*/
   #define KM_FMT_KMALLOC 1
   #define KM_KMALLOC_EXPECTED {"common_type",0,2}, ...
   #define KM_KMALLOC_PTR_OFF 16
   #define KM_KMALLOC_PTR_SIZE 8
   #define KM_KMALLOC_SIZE_OFF 24
   #define KM_KMALLOC_SIZE_SIZE 8
   #define KM_FMT_KFREE 1
   #define KM_KFREE_PTR_OFF 16
   #define KM_KFREE_PTR_SIZE 8
   #define KM_FMT_CACHE_FREE 1
   #define KM_CACHE_FREE_PTR_OFF 16
   #define KM_CACHE_FREE_PTR_SIZE 8
   ```
   构建时 `build_features.h` 会被 `-include` 到用户态与 BPF 两侧：
   BPF 按偏移读取（`bpf_probe_read_kernel`），布局核对表换成目标 format 中
   **BPF ctx 结构体声明字段**的实际偏移/大小（内核后续追加的字段不纳入，
   避免内核增减无关字段时把正常布局判成漂移）；未生成宏的普通构建仍沿用
   x86_64 固定布局（M1 行为）。
4. 生成 `target.cmake`：
   ```cmake
   set(KMSCOPE_TARGET_NAME "vm-native")
   set(KMSCOPE_VMLINUX_H "<abs>/vmlinux.h" CACHE FILEPATH "" FORCE)
   set(KMSCOPE_BPF_MCPU "v3" CACHE STRING "" FORCE)
   set(KMSCOPE_TARGET_ARCH "x86" CACHE STRING "" FORCE)
   # 交叉模式追加：
   # set(CMAKE_C_COMPILER "<prefix>gcc" CACHE FILEPATH "" FORCE)
   ```
5. 写 `manifest.json`（profile/probe 路径、内核输入、能力宏；用于事后追溯
   本次构建面向哪个目标）。

### 5.4 构建

```bash
# 推荐：由工具读取 profile 并调用 cmake（交叉模式自动带 toolchain）
kmscope target build --profile profiles/vm-native.json

# 等价的手工方式
cmake -S . -B build-target/vm-native \
      -DKMSCOPE_TARGET_CMAKE=build/targets/vm-native/target.cmake
cmake --build build-target/vm-native -j
```

- 用户态：按 profile 的编译器/架构构建；
- BPF：宿主 clang，`-target bpf`，ISA 由 `KMSCOPE_BPF_MCPU`，
  `__TARGET_ARCH_*` 由 `KMSCOPE_TARGET_ARCH` 决定（x86 / arm / arm64）；
- 外部 `vmlinux.h` 通过 `KMSCOPE_VMLINUX_H` 注入，不再使用宿主内生生成的那份。

### 5.5 板端运行

```bash
kmscope caps
kmscope start --duration 30 --session-dir /data/kmscope/sessions
kmscope report --session /data/kmscope/sessions/<id>

# 或统一界面（纯 C，同一二进制）
kmscope tui --session-dir /data/kmscope/sessions
```

`caps` 必须同时给出“可用 / 不可用 / 降级”三类结论；`start` 不读取
profile 的“期望值”做决定，只以实测能力为准。

### 5.6 打包与部署

```bash
scripts/package.sh vm-native [build-dir]
```

产物 `dist/kmscope-<target>-<version>-<UTC时间>.tar.gz` 包含：

```
bin/kmscope            目标架构二进制
bpf/mem_events.bpf.o   eBPF 对象（架构无关）
target/                profile / probe / manifest / 能力宏 / target.cmake
config/                default.json / buddy-only.json
README.txt             部署与运行说明
```

并生成 `.sha256` 校验文件。部署包**不含** `vmlinux.h`（构建期使用，体积大）。

打包在 `/tmp`（原生文件系统）暂存，并固定目录 0755 / 文件 0644 / 二进制 0755：
虚拟机共享目录（vboxsf/hgfs）会忽略 `chmod`，直接在那里打包会产出世界可写的
二进制。脚本在出包前用 `stat` 断言 `bin/kmscope == 755`，不满足就拒绝生成。

## 6. 运行时能力协商

| 维度 | 判定 | 不满足 |
|---|---|---|
| Heap 事件 | `kmem/kmalloc` format 字段齐备 + 传输可用 | 禁用 Heap，Buddy-only |
| 传输 | 内核 ≥5.8 且 ringbuf 创建成功 | 构建期切 perf buffer（`--transport perf` 可强制验证） |
| 调用栈 | `bpf_get_stackid` + 配置支持 | 无热点，其余照常 |
| sheaf 补采 | `__kfree_rcu_sheaf` 或 `kmem_cache_free_bulk` 存在 | 关闭补采，质量 DEGRADED |
| page-fail | 三个分配器符号任一存在 + kprobe 权限 | 只输出风险信号 |
| CMA | 数据源语义可验证 | 只探测，不分析（P2） |

## 7. 32 位与无 BTF 的边界

- **32 位（armv7）**：指针 4 字节。现已改为**构建期偏移**：
  `kmscope target gen` 从目标 `probe.json` 的 format 字段表生成
  `KM_*_PTR_OFF/SIZE` 等宏，BPF 侧用 `bpf_probe_read_kernel` 按偏移读取，
  布局核对表也换成目标 format 的实际字段。因此代码路径不再依赖
  “8 字节指针”假设；但**32 位运行时仍未实测**（缺 armv7 目标）。
- **无运行时 BTF**：本项目 tracepoint 程序不依赖内核类型，可以用
  “目标内核 vmlinux 生成 vmlinux.h” 的方式构建；但 CO-RE 类型重定位不可用，
  kprobe 的 `struct pt_regs` 需在构建期固定，必须在目标内核上实测。
- **无 Ring Buffer（<5.8）**：已实现 perf buffer 回退（`KM_HAVE_RINGBUF=0`
  时 BPF 使用 `perf_event_array`，用户态用 `perf_buffer__poll`）。
  **已在 7.0 上通过 `kmscope target gen --transport perf` 强制验证**：5 秒采集守恒成立
  （`1360 = 392 零地址 + 0 + 0 + 968`）、`submit_fail=0`、`event_size_mismatch=0`。
  真实 <5.8 内核仍未实测。
  实现要点：perf 记录在不同 libbpf/内核组合下的封装不一致（实测 7.0 +
  libbpf 1.3 交付 52 字节：48 字节事件 + 4 字节尾随），回调用
  “事件字段校验”（timestamp 非 0 + type/order 合法）选择布局，
  不按固定偏移硬编码。
- **skeleton 加载路径暂不支持 perf 传输**：`-DKMSCOPE_LOADER=skeleton` 与
  `KM_HAVE_RINGBUF=0` 的组合会在编译期明确报错；<5.8 目标请用默认的
  manual 加载路径。

## 8. 兼容性矩阵与验收

每块板子必须产出并保存一张矩阵：

| 能力 | 依据 | 结果 |
|---|---|---|
| BTF（运行时） | `/sys/kernel/btf/vmlinux` | |
| tracefs / 事件 | `events/.../format` | |
| Heap 采集 | 加载 + 事件数 > 0 + 守恒 | |
| 传输 | ringbuf / perf | |
| 指纹 | 栈获取率 | |
| sheaf 补采 | 符号存在 + 命中数 | |
| page-fail | 符号存在 + 失败计数 | |

板级验收（L2）：`caps` 矩阵符合预期 → 10 秒采集守恒成立 →
`report` 可重放 → 质量状态与能力一致。

## 9. 本机演练：把验证机当目标板

以下步骤在当前的 x86_64 验证机上执行，用“本机即目标板”走完整条流水线：

```bash
# 1) 交互生成 profile（选择 native，内核来源选“当前系统 BTF”）
./build/kmscope target config --name vm-native

# 2) 探测本机能力（读取 tracefs / kallsyms 需要 root）
sudo ./build/kmscope target probe --profile profiles/vm-native.json

# 3) 生成 vmlinux.h / build_features.h / target.cmake
#    （/sys/kernel/btf 通常只有 root 可读；工具会把产物交还 SUDO_USER）
sudo ./build/kmscope target gen --profile profiles/vm-native.json

# 4) 用目标配置构建（独立 build 目录，不污染现有 build/）
./build/kmscope target build --profile profiles/vm-native.json

# 5) 运行（或用交互界面：sudo ./build-target/vm-native/kmscope tui）
./build-target/vm-native/kmscope caps
sudo ./build-target/vm-native/kmscope start --duration 10 \
     --session-dir build-target/sessions
./build-target/vm-native/kmscope report \
     --session build-target/sessions/<会话目录>
```

预期：`caps` 显示与本机一致的能力矩阵；`start` 的守恒等式成立；
`report` 可重放；`manifest.json` 记录本次构建使用的内核与工具链。

### 9.1 构建环境注意（实测踩到）

某些共享目录（虚拟机共享文件夹）会把源码的 mtime 固定为
`1970-01-01`，`touch` 也改不动；此时 make 认为 `.o` 比源码新，
**静默跳过编译**，跑出来的是旧二进制。

处置：

1. 每次改代码后 `rm -rf <build-dir>` 再重新配置/构建；
2. 用 `strings <binary> | grep -c "<新加的字符串>"` 确认新代码真的进了二进制；
3. 交叉/目标构建目录建议放在本地磁盘，而不是共享目录。

## 10. 里程碑

| 阶段 | 内容 | 状态 |
|---|---|---|
| M1 | profile 交互配置、probe、gen、CMake 外部 vmlinux.h / arch、本机演练 | ✅ 已在验证机跑通 |
| M2 | tracepoint 偏移由 format 驱动（32/64 位） | ✅ 构建期偏移已实现（gen → 宏 → BPF 按偏移读取 & 布局核对）；**32 位运行时未实测** |
| M3 | perf buffer 回退（<5.8） | ✅ 已在 7.0 强制 perf 验证（守恒成立）；真实 <5.8 未实测 |
| M4 | 符号缺失时关闭补采并降级 | ✅ 已实现（sheaf/bulk 均不可用时只告警并关闭，不中断采集） |
| M5 | 打包与部署 | ✅ `scripts/package.sh`（binary + bpf.o + target 配置 + SHA256） |

## 11. 风险

1. 厂商内核回移特性导致“版本号不可信”——一切以 format/符号/加载测试为准；
2. 32 位 verifier 的指令数、栈深限制需要逐项实测；
3. 无运行时 BTF 时 CO-RE 不可用，需在构建期固定类型；
4. perf buffer 的丢失率高于 ringbuf，质量体系必须如实反映；
5. 交叉工具链与 sysroot 差异（musl/glibc、libbpf 版本）需要随 profile 固化。

## 12. 当前实现范围（避免误解）

- 已实现（全部纯 C，无 Python 依赖）：`kmscope target config/probe/gen/build`、
  `kmscope tui`（板端终端界面 + 实时显示）、`start --live-status`、
  CMake 的 `KMSCOPE_TARGET_CMAKE` / `KMSCOPE_VMLINUX_H` /
  `KMSCOPE_TARGET_ARCH` / `KMSCOPE_BUILD_FEATURES_H`、
  BPF 侧按偏移读取、布局核对表目标化、sheaf/bulk 全缺失时关闭补采、
  perf buffer 回退（`KM_HAVE_RINGBUF=0`）、`scripts/package.sh` 打包；
- **未实测**：32 位 ARM 运行时、交叉工具链 + sysroot 组合、无运行时 BTF 的目标、
  真实 <5.8 内核（perf 路径已在 7.0 上通过 `--transport perf` 强制验证）。
  这些在矩阵与文档中必须保持“未实测”标记，不得写成已支持。
