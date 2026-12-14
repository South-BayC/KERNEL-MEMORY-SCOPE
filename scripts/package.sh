#!/usr/bin/env bash
# 打包目标板部署物：二进制 + BPF 对象 + 目标配置 + 说明。
#
# 用法：
#   scripts/package.sh <target> [build-dir]
# 例：
#   scripts/package.sh vm-native
#   scripts/package.sh rk3588 build-target/rk3588
#
# 产物：dist/kmscope-<target>-<version>-<UTC时间>.tar.gz
#       dist/<同名>.sha256
#
# 说明：vmlinux.h 只在构建期需要，不放进部署包（体积大且目标机用不到）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-}"
BUILD_DIR="${2:-$ROOT/build-target/${TARGET}}"

if [ -z "$TARGET" ]; then
    echo "用法: $0 <target> [build-dir]" >&2
    exit 2
fi

BIN="$BUILD_DIR/kmscope"
BPF_OBJ="$BUILD_DIR/bpf/mem_events.bpf.o"
TARGET_DIR="$ROOT/build/targets/$TARGET"

for f in "$BIN" "$BPF_OBJ"; do
    if [ ! -f "$f" ]; then
        echo "错误: 缺少 $f（先完成构建）" >&2
        exit 1
    fi
done
if [ ! -d "$TARGET_DIR" ]; then
    echo "错误: 缺少目标配置目录 $TARGET_DIR（先运行 kmscope target gen）" >&2
    exit 1
fi

VERSION="$(sed -n 's/^#define KMSCOPE_VERSION "\(.*\)"/\1/p' \
           "$ROOT/include/common.h" | head -1)"
[ -n "$VERSION" ] || VERSION="unknown"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="kmscope-$TARGET-$VERSION-$STAMP"
mkdir -p "$ROOT/dist"

# 暂存区必须放在原生文件系统（/tmp）：
# 共享目录 vboxsf/hgfs 不支持 chmod，会把文件打成 0777，
# 部署后 bin/kmscope 变成世界可写（root 执行的二进制尤其危险）。
STAGE_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/kmscope-pkg.XXXXXX")"
trap 'rm -rf "$STAGE_PARENT"' EXIT
STAGE="$STAGE_PARENT/$NAME"

mkdir -p "$STAGE/bin" "$STAGE/bpf" "$STAGE/target" "$STAGE/config"

cp "$BIN" "$STAGE/bin/kmscope"
chmod 0755 "$STAGE/bin/kmscope"
cp "$BPF_OBJ" "$STAGE/bpf/mem_events.bpf.o"
chmod 0644 "$STAGE/bpf/mem_events.bpf.o"

for f in profile.json probe.json manifest.json build_features.h target.cmake; do
    if [ -f "$TARGET_DIR/$f" ]; then
        cp "$TARGET_DIR/$f" "$STAGE/target/$f"
    fi
done

# target gen 的输出目录不一定带 profile/probe；从 profiles/ 补齐，
# 否则部署包只有 target.cmake，无法复现“这次是按哪份目标配置构建的”。
if [ ! -f "$STAGE/target/profile.json" ] && [ -f "$ROOT/profiles/$TARGET.json" ]; then
    cp "$ROOT/profiles/$TARGET.json" "$STAGE/target/profile.json"
fi
if [ ! -f "$STAGE/target/probe.json" ] && [ -f "$ROOT/profiles/$TARGET.probe.json" ]; then
    cp "$ROOT/profiles/$TARGET.probe.json" "$STAGE/target/probe.json"
fi

# 默认配置样例，便于目标机直接 --config
if [ -f "$ROOT/config/default.json" ]; then
    cp "$ROOT/config/default.json" "$STAGE/config/default.json"
fi
if [ -f "$ROOT/config/buddy-only.json" ]; then
    cp "$ROOT/config/buddy-only.json" "$STAGE/config/buddy-only.json"
fi

ARCH="$(file -b "$BIN" 2>/dev/null | cut -c1-80 || echo unknown)"

cat > "$STAGE/README.txt" <<EOF
KERNEL-MEMORY-SCOPE 目标板部署包
================================

目标      : $TARGET
版本      : $VERSION
构建时间  : $STAMP (UTC)
二进制    : $ARCH
构建清单  : target/manifest.json（内核来源、能力宏、文件哈希）

目录
----
  bin/kmscope          用户态程序（目标架构）
  bpf/mem_events.bpf.o eBPF 对象（架构无关）
  target/              本次构建的目标配置与能力快照
  config/              配置样例

目标机运行
----------
  sudo ./bin/kmscope caps                 # 先看能力矩阵
  sudo ./bin/kmscope start --duration 30 --session-dir ./sessions
  ./bin/kmscope report --session ./sessions/<会话目录>

注意
----
1. 需要 root（eBPF）；无权限时可用 --config config/buddy-only.json 走 Buddy-only；
2. bpf/mem_events.bpf.o 必须与 bin/kmscope 一起保留在相对路径 bpf/ 下，
   否则 start 会提示找不到对象（可用 --bpf 指定）；
3. 运行环境的实际能力以 caps 为准，构建期生成的能力宏只代表探测时状态。
EOF

# 统一权限：目录 0755、普通文件 0644、二进制 0755。
# 暂存区在 /tmp（原生文件系统），这里的 chmod 才真正生效；
# 若仍在共享目录上，stat 会读到 777，下面的断言会直接拒绝出包。
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/bin/kmscope"

mode="$(stat -c '%a' "$STAGE/bin/kmscope" 2>/dev/null || echo '?')"
if [ "$mode" != "755" ]; then
    echo "错误: 暂存区 chmod 未生效（bin/kmscope=$mode），拒绝生成权限错误的部署包" >&2
    exit 1
fi

tar -C "$STAGE_PARENT" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
( cd "$ROOT/dist" && sha256sum "$NAME.tar.gz" > "$NAME.sha256" )

echo "已生成: dist/$NAME.tar.gz"
echo "校验值: dist/$NAME.sha256"
