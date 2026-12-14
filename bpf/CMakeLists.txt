# bpf/CMakeLists.txt - eBPF 程序编译规则
#
# 设计依据：设计文档 V1.1 §6.2（eBPF C）、§24（工程目录）
#
# 关键事实：
#   - BPF 目标文件必须用 clang 编译，gcc 不支持 -target bpf；
#   - 需要 vmlinux.h（从目标内核 BTF 生成），否则 CO-RE 重定位无从谈起；
#   - 输出为 bpf 字节码，与宿主 CPU 架构无关，可在 x86 编译后拿到 ARM64 加载。

find_program(CLANG_EXECUTABLE NAMES clang)
find_program(BPFTOOL_EXECUTABLE NAMES bpftool)

# BPF 指令集版本（v1/v2/v3/v4），【不是】宿主 CPU 架构。
# -mcpu=v3 在 x86_64 与 ARM64 上含义相同；老内核的 verifier 对新指令
# 支持有限，迁移到 5.x / 较早 6.x 时用 -DKMSCOPE_BPF_MCPU=v1 或 v2。
set(KMSCOPE_BPF_MCPU "v3" CACHE STRING "BPF 指令集版本：v1/v2/v3/v4")

set(BPF_OUT_DIR ${CMAKE_BINARY_DIR}/bpf)
if(KMSCOPE_VMLINUX_H AND EXISTS "${KMSCOPE_VMLINUX_H}")
    set(VMLINUX_H "${KMSCOPE_VMLINUX_H}")
    message(STATUS "使用目标内核 vmlinux.h: ${VMLINUX_H}")
else()
    set(VMLINUX_H ${BPF_OUT_DIR}/vmlinux.h)
endif()
get_filename_component(VMLINUX_H_DIR "${VMLINUX_H}" DIRECTORY)
set(BPF_OBJ ${BPF_OUT_DIR}/mem_events.bpf.o)
set(BPF_SKEL_H ${BPF_OUT_DIR}/mem_events.skel.h)

set(KMSCOPE_CAN_BUILD_BPF OFF)

if(NOT CLANG_EXECUTABLE)
    message(WARNING "未找到 clang：eBPF 程序无法编译（gcc 不支持 -target bpf）")
else()
    file(MAKE_DIRECTORY ${BPF_OUT_DIR})

    # 尝试生成 vmlinux.h：优先工程脚本，其次直接调用 bpftool
    if(NOT EXISTS ${VMLINUX_H})
        if(BPFTOOL_EXECUTABLE AND EXISTS /sys/kernel/btf/vmlinux)
            message(STATUS "从目标内核 BTF 生成 vmlinux.h")
            execute_process(
                COMMAND sh -c "${BPFTOOL_EXECUTABLE} btf dump file /sys/kernel/btf/vmlinux format c"
                OUTPUT_FILE ${VMLINUX_H}
                RESULT_VARIABLE BTF_RC
                ERROR_VARIABLE BTF_ERR
            )
            if(NOT BTF_RC EQUAL 0)
                message(WARNING
                    "vmlinux.h 生成失败：${BTF_ERR}")
                file(REMOVE ${VMLINUX_H})
            endif()
        else()
            message(WARNING
                "缺少 vmlinux.h 且无法自动生成（需 bpftool 与 /sys/kernel/btf/vmlinux）。\n"
                "可手动执行 scripts/gen_vmlinux.sh 后重新 cmake 配置。")
        endif()
    endif()
endif()

if(CLANG_EXECUTABLE AND EXISTS ${VMLINUX_H})
    set(KMSCOPE_CAN_BUILD_BPF ON)

    # BPF 编译选项：
    #   -g          生成 BTF/调试信息，CO-RE 必需
    #   -O2         verifier 对未优化代码容忍度低
    #   -target bpf 输出 BPF 字节码
    #   -mcpu=v3    BPF 指令集版本（不是宿主架构），可用
    #               -DKMSCOPE_BPF_MCPU=v1/v2 适配老内核 verifier
    #
    # __TARGET_ARCH_*：bpf_tracing.h 需要它来选择 PT_REGS_PARMx 的寄存器约定。
    #   -target bpf 下编译器不定义 __x86_64__ / __aarch64__，
    #   老版本 bpf_tracing.h 会直接 #error，新版本才能靠编译器宏回退。
    #   这里显式注入，避免依赖 libbpf 头文件版本差异。
    if(KMSCOPE_TARGET_ARCH)
        set(_bpf_arch "${KMSCOPE_TARGET_ARCH}")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)")
        set(_bpf_arch "arm64")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv7|armv6)")
        set(_bpf_arch "arm")
    else()
        set(_bpf_arch "x86")
    endif()

    if(_bpf_arch STREQUAL "arm64")
        set(BPF_TARGET_ARCH_DEF -D__TARGET_ARCH_arm64)
    elseif(_bpf_arch STREQUAL "arm")
        set(BPF_TARGET_ARCH_DEF -D__TARGET_ARCH_arm)
    elseif(_bpf_arch STREQUAL "x86")
        set(BPF_TARGET_ARCH_DEF -D__TARGET_ARCH_x86)
    else()
        message(WARNING "未知 KMSCOPE_TARGET_ARCH=${_bpf_arch}，按 x86 处理")
        set(BPF_TARGET_ARCH_DEF -D__TARGET_ARCH_x86)
    endif()

    set(BPF_CFLAGS
        -g -O2 -target bpf
        -mcpu=${KMSCOPE_BPF_MCPU}
        ${BPF_TARGET_ARCH_DEF}
        -Wall
        -Wno-unused-value
        -Wno-pointer-sign
        -Wno-compare-distinct-pointer-types
        # vmlinux.h 由 bpftool 生成，含 `struct foo;` 形式的前向声明，
        # 会触发 -Wmissing-declarations，属生成代码的已知噪声
        -Wno-missing-declarations
    )

    # 目标能力宏与 tracepoint 字段偏移（gen.py 生成）：
    # BPF 侧据此选择"按偏移读取"而不是固定结构体，从而支持 32 位 ARM。
    set(BPF_FEATURE_HEADER "")
    if(KMSCOPE_BUILD_FEATURES_H AND EXISTS "${KMSCOPE_BUILD_FEATURES_H}")
        set(BPF_FEATURE_HEADER "${KMSCOPE_BUILD_FEATURES_H}")
    elseif(KMSCOPE_VMLINUX_H AND EXISTS "${KMSCOPE_VMLINUX_H}")
        get_filename_component(_km_feat "${KMSCOPE_VMLINUX_H}" DIRECTORY)
        if(EXISTS "${_km_feat}/build_features.h")
            set(BPF_FEATURE_HEADER "${_km_feat}/build_features.h")
        endif()
    endif()
    if(BPF_FEATURE_HEADER)
        list(APPEND BPF_CFLAGS -include ${BPF_FEATURE_HEADER})
    endif()

    # 合成失败注入：与用户态使用同一个 CMake 变量，保证宏值一致。
    # 宏为 -1（默认）时不传，BPF 侧整段注入逻辑被编译期折叠。
    if(KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER GREATER 0)
        list(APPEND BPF_CFLAGS
            -DKM_PAGE_FAIL_FORCE_FAIL_MIN_ORDER=${KMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER})
    endif()

    add_custom_command(
        OUTPUT ${BPF_OBJ}
        COMMAND ${CLANG_EXECUTABLE} ${BPF_CFLAGS}
                -I${VMLINUX_H_DIR}
                -I${BPF_OUT_DIR}
                -I${CMAKE_SOURCE_DIR}/include
                -c ${CMAKE_CURRENT_SOURCE_DIR}/mem_events.bpf.c
                -o ${BPF_OBJ}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/mem_events.bpf.c
                ${CMAKE_SOURCE_DIR}/include/event.h
                ${CMAKE_SOURCE_DIR}/include/page_fail.h
                ${VMLINUX_H}
                ${BPF_FEATURE_HEADER}
                # 编译选项由缓存变量决定，仅依赖源文件无法发现"只改了
                # -DKMSCOPE_SYNTHETIC_PAGE_FAIL_ORDER 而源文件未变"的情况，
                # 会导致旧字节码被继续使用（注入已启用但实际没有）。
                ${CMAKE_BINARY_DIR}/CMakeCache.txt
        COMMENT "编译 eBPF 程序 mem_events.bpf.o"
        VERBATIM
    )

    add_custom_target(kmscope_bpf ALL DEPENDS ${BPF_OBJ})

    # skeleton 生成（加载路径 A）。
    # 注意：< 和 > 重定向必须通过 sh -c 执行，add_custom_command 不解析重定向符。
    add_custom_command(
        OUTPUT ${BPF_SKEL_H}
        COMMAND sh -c "${BPFTOOL_EXECUTABLE} gen skeleton ${BPF_OBJ} > ${BPF_SKEL_H}"
        DEPENDS ${BPF_OBJ}
        COMMENT "生成 skeleton mem_events.skel.h"
        VERBATIM
    )
    add_custom_target(kmscope_bpf_skeleton DEPENDS ${BPF_SKEL_H})
else()
    message(STATUS "eBPF 程序不参与构建（clang 或 vmlinux.h 缺失）")
endif()

set(KMSCOPE_CAN_BUILD_BPF ${KMSCOPE_CAN_BUILD_BPF} PARENT_SCOPE)
set(KMSCOPE_BPF_OBJ ${BPF_OBJ} PARENT_SCOPE)
set(KMSCOPE_BPF_SKEL_H ${BPF_SKEL_H} PARENT_SCOPE)
set(KMSCOPE_VMLINUX_H ${VMLINUX_H} PARENT_SCOPE)
