cmake_minimum_required(VERSION 3.16)

project(kmscope
        VERSION 0.1.0
        DESCRIPTION "Linux 内核内存全链路观测与智能诊断系统"
        LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
# gnu11：阶段 0/1 使用 POSIX 接口（strtok_r / gmtime_r / mkstemp / pthread）
set(CMAKE_C_EXTENSIONS ON)

# ---------------------------------------------------------------------------
# 目标板配置（docs/portability-design.md）
# ---------------------------------------------------------------------------
# scripts/target/gen.py 会生成 target.cmake，里面设置：
#   KMSCOPE_TARGET_NAME / KMSCOPE_VMLINUX_H / KMSCOPE_BPF_MCPU /
#   KMSCOPE_TARGET_ARCH
# 通过 -DKMSCOPE_TARGET_CMAKE=<path> 引入。未提供时行为与原来完全一致。
set(KMSCOPE_TARGET_CMAKE "" CACHE FILEPATH "目标板生成的 target.cmake 路径")
if(KMSCOPE_TARGET_CMAKE)
    if(EXISTS "${KMSCOPE_TARGET_CMAKE}")
        include("${KMSCOPE_TARGET_CMAKE}")
        message(STATUS "目标板配置: ${KMSCOPE_TARGET_NAME}")
    else()
        message(WARNING "KMSCOPE_TARGET_CMAKE 指向的文件不存在: "
                        "${KMSCOPE_TARGET_CMAKE}")
    endif()
endif()

set(KMSCOPE_VMLINUX_H "" CACHE FILEPATH
    "外部 vmlinux.h（由目标内核生成）；为空时使用宿主 BTF 生成")
set(KMSCOPE_TARGET_ARCH "" CACHE STRING
    "BPF 目标架构 x86/arm/arm64；为空时按 CMAKE_SYSTEM_PROCESSOR 推断")
set(KMSCOPE_BUILD_FEATURES_H "" CACHE FILEPATH
    "gen.py 生成的能力宏头文件；存在时强制包含，便于编译期核对目标能力")

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "构建类型" FORCE)
endif()

add_compile_options(-Wall -Wextra)

# 目标能力宏：gen.py 生成后强制包含，保证“这次构建面向哪个目标、
# 目标具备哪些能力”在编译期可见（M2 起将据此裁剪代码路径）。
if(NOT KMSCOPE_BUILD_FEATURES_H AND KMSCOPE_VMLINUX_H)
    # 兼容旧 target.cmake：build_features.h 与 vmlinux.h 在同一目录
    get_filename_component(_km_feat_dir "${KMSCOPE_VMLINUX_H}" DIRECTORY)
    if(EXISTS "${_km_feat_dir}/build_features.h")
        set(KMSCOPE_BUILD_FEATURES_H "${_km_feat_dir}/build_features.h")
    endif()
endif()

if(KMSCOPE_BUILD_FEATURES_H AND EXISTS "${KMSCOPE_BUILD_FEATURES_H}")
    add_compile_options(-include "${KMSCOPE_BUILD_FEATURES_H}")
    message(STATUS "目标能力宏: ${KMSCOPE_BUILD_FEATURES_H}")
endif()

# ---------------------------------------------------------------------------
# 合成失败注入（仅仪器验证，默认关闭）
# ---------------------------------------------------------------------------
# 开发机若未启用 CONFIG_FAULT_INJECTION，就无法制造真实的 Order 9 分配失败。
# 设为 >= 0 时，允许 CLI 的 --inject-synthetic 把该 Order 及以上的成功返回
# 在探针内伪装成失败，用于验证 观测→上报 全链路是否自洽。
#
# 生产构建必须保持 -1；一旦启用，会话文件中 synthetic=true，
# 报告会给出醒目警告，不得作为真实失败的证据。
set(KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER -1 CACHE STRING
    "合成失败注入的最小 Order（-1 关闭；例如 9）")

# ---------------------------------------------------------------------------
# 依赖探测
# ---------------------------------------------------------------------------
include(CheckIncludeFile)
check_include_file("linux/bpf.h" KMSCOPE_HAVE_LINUX_BPF_H)

find_package(Threads REQUIRED)

# libbpf（用户态加载器依赖）。缺失时只构建阶段 0 能力探测部分。
find_package(PkgConfig QUIET)
set(KMSCOPE_HAVE_LIBBPF OFF)
if(PkgConfig_FOUND)
    pkg_check_modules(LIBBPF QUIET libbpf)
    if(LIBBPF_FOUND)
        set(KMSCOPE_HAVE_LIBBPF ON)
    endif()
endif()
if(NOT KMSCOPE_HAVE_LIBBPF)
    find_path(LIBBPF_INCLUDE_DIR bpf/libbpf.h)
    find_library(LIBBPF_LIBRARY NAMES bpf)
    if(LIBBPF_INCLUDE_DIR AND LIBBPF_LIBRARY)
        set(KMSCOPE_HAVE_LIBBPF ON)
        set(LIBBPF_INCLUDE_DIRS ${LIBBPF_INCLUDE_DIR})
        set(LIBBPF_LIBRARIES ${LIBBPF_LIBRARY})
    endif()
endif()

# ---------------------------------------------------------------------------
# 核心库：能力探测与通用工具（不依赖 libbpf）
# ---------------------------------------------------------------------------
add_library(kmscope_core STATIC
    src/util/common.c
    src/util/fsutil.c
    src/util/strbuf.c
    src/util/procfs.c
    src/util/perf.c
    src/util/symtab.c
    src/util/json.c
    src/util/json_scan.c
    src/util/pidfile.c
    src/util/pagetypeinfo.c
    src/capability/tracefs.c
    src/capability/capability.c
    src/capability/capability_report.c
    src/capability/probe_env.c
    src/capability/probe_btf.c
    src/capability/probe_tracefs.c
    src/capability/probe_ebpf.c
    src/capability/probe_buddy.c
    src/capability/probe_cma.c
)
target_include_directories(kmscope_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kmscope_core PUBLIC Threads::Threads)

if(KMSCOPE_HAVE_LINUX_BPF_H)
    target_compile_definitions(kmscope_core PRIVATE KMSCOPE_HAVE_LINUX_BPF=1)
    message(STATUS "linux/bpf.h 存在：启用 bpf() 实测探测")
else()
    message(STATUS "linux/bpf.h 缺失：eBPF 探测将退化为 UNKNOWN")
endif()

# 合成失败注入宏：必须与 BPF 侧使用同一个值。
# 两侧不一致会导致 CLI 以为已启用、BPF 实际未注入（或反之），
# 这是无法在运行时纠正的错误，因此在配置阶段统一注入。
if(KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER GREATER 0)
    target_compile_definitions(kmscope_core PRIVATE
        KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER=${KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER})
    message(STATUS
        "合成失败注入已启用：order >= ${KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER}"
        "（仪器验证专用，产物必须标注为合成数据）")
endif()

# ---------------------------------------------------------------------------
# 采集传输层与账本：不依赖 libbpf，始终构建
# ---------------------------------------------------------------------------
target_sources(kmscope_core PRIVATE
    src/transport/event_queue.c
    src/collector/layout_check.c
    src/collector/collector_common.c
    src/collector/page_fail.c
    src/ledger/ledger.c
    src/ledger/ledger_diag.c
    src/buddy/buddy_analyzer.c
    src/analyzer/quality.c
    src/analyzer/rule_engine.c
    src/analyzer/fingerprint.c
    src/analyzer/session_diff.c
    src/analyzer/window_tracker.c
    src/report/report_json.c
    src/report/snapshot_report.c
    src/session/session.c
    src/session/config.c
)

# ---------------------------------------------------------------------------
# eBPF 程序（需要 clang + vmlinux.h）
# ---------------------------------------------------------------------------
set(KMSCOPE_CAN_BUILD_BPF OFF)
add_subdirectory(bpf)

# ---------------------------------------------------------------------------
# 加载路径选择：A=skeleton，B=manual（默认 B）
# ---------------------------------------------------------------------------
set(KMSCOPE_LOADER "manual" CACHE STRING "BPF 加载路径: manual | skeleton")
set_property(CACHE KMSCOPE_LOADER PROPERTY STRINGS manual skeleton)

if(KMSCOPE_HAVE_LIBBPF AND KMSCOPE_CAN_BUILD_BPF)
    if(KMSCOPE_LOADER STREQUAL "skeleton")
        if(NOT EXISTS ${KMSCOPE_BPF_SKEL_H})
            message(STATUS "skeleton 尚未生成，构建时将先编译 BPF 对象再生成")
        endif()
        target_sources(kmscope_core PRIVATE src/collector/collector_skeleton.c)
        target_include_directories(kmscope_core PRIVATE ${CMAKE_BINARY_DIR}/bpf)
        add_dependencies(kmscope_core kmscope_bpf_skeleton)
        message(STATUS "采集器加载路径: skeleton（bpftool gen skeleton）")
    else()
        target_sources(kmscope_core PRIVATE src/collector/collector_manual.c)
        add_dependencies(kmscope_core kmscope_bpf)
        message(STATUS "采集器加载路径: manual（手写 libbpf 加载流程）")
    endif()

    target_compile_definitions(kmscope_core PUBLIC KMSCOPE_HAVE_COLLECTOR=1)
    target_include_directories(kmscope_core PRIVATE ${LIBBPF_INCLUDE_DIRS})
    target_link_libraries(kmscope_core PUBLIC ${LIBBPF_LIBRARIES})
    message(STATUS "libbpf: 已找到，采集器可用")

    # 把 BPF 对象的绝对路径注入 CLI，避免依赖运行时的当前工作目录
    set(KMSCOPE_BPF_OBJ_ABS ${KMSCOPE_BPF_OBJ})
    if(NOT IS_ABSOLUTE ${KMSCOPE_BPF_OBJ_ABS})
        set(KMSCOPE_BPF_OBJ_ABS ${CMAKE_BINARY_DIR}/${KMSCOPE_BPF_OBJ})
    endif()
else()
    message(WARNING
        "采集器未构建。原因：libbpf=${KMSCOPE_HAVE_LIBBPF}，BPF 可编译=${KMSCOPE_CAN_BUILD_BPF}。"
        "kmscope start/stop/status 将返回「未构建」错误；caps 与报告功能不受影响。")
endif()

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
add_executable(kmscope
    src/main.c
    src/cli/cli_caps.c
    src/cli/cli_collect.c
    src/cli/cli_report.c
    src/cli/cli_tui.c
    src/cli/cli_target.c
)
target_include_directories(kmscope PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/cli)
target_link_libraries(kmscope PRIVATE kmscope_core)

# 合成注入宏对 CLI 同样可见：--inject-synthetic 的存在性由它决定。
if(KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER GREATER 0)
    target_compile_definitions(kmscope PRIVATE
        KM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER=${KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER})
endif()

# 注入 BPF 对象绝对路径（仅当采集器已构建时可用）
if(DEFINED KMSCOPE_BPF_OBJ_ABS)
    target_compile_definitions(kmscope PRIVATE
        KMSCOPE_DEFAULT_BPF_OBJ="${KMSCOPE_BPF_OBJ_ABS}")
endif()

install(TARGETS kmscope RUNTIME DESTINATION bin)

# ---------------------------------------------------------------------------
# 测试
# ---------------------------------------------------------------------------
option(KMSCOPE_BUILD_TESTS "构建单元测试" ON)
if(KMSCOPE_BUILD_TESTS)
    enable_testing()

    add_executable(test_phase0 tests/unit/test_phase0.c)
    target_link_libraries(test_phase0 PRIVATE kmscope_core)
    add_test(NAME unit_phase0 COMMAND test_phase0)

    add_executable(test_phase1 tests/unit/test_phase1.c)
    target_link_libraries(test_phase1 PRIVATE kmscope_core)
    add_test(NAME unit_phase1 COMMAND test_phase1)

    add_executable(test_phase2 tests/unit/test_phase2.c)
    target_link_libraries(test_phase2 PRIVATE kmscope_core)
    add_test(NAME unit_phase2 COMMAND test_phase2)

    add_executable(test_phase3 tests/unit/test_phase3.c)
    target_link_libraries(test_phase3 PRIVATE kmscope_core)
    add_test(NAME unit_phase3 COMMAND test_phase3)

    add_executable(test_phase4 tests/unit/test_phase4.c)
    target_link_libraries(test_phase4 PRIVATE kmscope_core)
    add_test(NAME unit_phase4 COMMAND test_phase4)

    add_executable(test_phase5 tests/unit/test_phase5.c)
    target_link_libraries(test_phase5 PRIVATE kmscope_core)
    add_test(NAME unit_phase5 COMMAND test_phase5)

    add_executable(test_phase6 tests/unit/test_phase6.c)
    target_link_libraries(test_phase6 PRIVATE kmscope_core)
    add_test(NAME unit_phase6 COMMAND test_phase6)

    add_executable(test_phase7 tests/unit/test_phase7.c)
    target_link_libraries(test_phase7 PRIVATE kmscope_core)
    add_test(NAME unit_phase7 COMMAND test_phase7)

    add_executable(test_phase8 tests/unit/test_phase8.c)
    target_link_libraries(test_phase8 PRIVATE kmscope_core)
    add_test(NAME unit_phase8 COMMAND test_phase8)

    add_executable(test_phase9 tests/unit/test_phase9.c)
    target_link_libraries(test_phase9 PRIVATE kmscope_core)
    add_test(NAME unit_phase9 COMMAND test_phase9)

    add_executable(test_phase10 tests/unit/test_phase10.c)
    target_link_libraries(test_phase10 PRIVATE kmscope_core)
    add_test(NAME unit_phase10 COMMAND test_phase10)

    add_executable(test_phase11 tests/unit/test_phase11.c)
    target_link_libraries(test_phase11 PRIVATE kmscope_core)
    add_test(NAME unit_phase11 COMMAND test_phase11)

    add_executable(test_phase12 tests/unit/test_phase12.c)
    target_link_libraries(test_phase12 PRIVATE kmscope_core)
    add_test(NAME unit_phase12 COMMAND test_phase12)

    add_executable(test_phase13 tests/unit/test_phase13.c)
    target_link_libraries(test_phase13 PRIVATE kmscope_core)
    add_test(NAME unit_phase13 COMMAND test_phase13)

    add_executable(test_phase14 tests/unit/test_phase14.c)
    target_link_libraries(test_phase14 PRIVATE kmscope_core)
    add_test(NAME unit_phase14 COMMAND test_phase14)

    add_executable(test_phase15 tests/unit/test_phase15.c)
    target_link_libraries(test_phase15 PRIVATE kmscope_core)
    add_test(NAME unit_phase15 COMMAND test_phase15)

    add_executable(test_phase16 tests/unit/test_phase16.c)
    target_link_libraries(test_phase16 PRIVATE kmscope_core)
    add_test(NAME unit_phase16 COMMAND test_phase16)
endif()