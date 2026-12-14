#!/usr/bin/env python3
"""A/B 实验负载：反复创建/关闭 timerfd，制造"kmalloc 对象经 kfree_rcu 释放"。

为什么选 timerfd：
  fs/timerfd.c 里 struct timerfd_ctx 由 kzalloc_obj() 分配（走 kmalloc），
  timerfd_release() 用 kfree_rcu(ctx, rcu) 释放。
  所以它同时满足：
    1) 对象在 kmalloc 账本的覆盖范围内；
    2) 释放走 kfree_rcu，正好落在待验证的漏采路径上。

为什么先创建一大批再统一关闭：
  同一大小、同一批释放，最容易让后续分配复用相同 slab 槽位。
  若账本没采到释放，复用就会表现为 duplicate_alloc —— 这正是要复现的偏差。

为什么用 ctypes 而不是 os.timerfd_create：
  Python 的 os 模块从未提供 timerfd_create（只有 memfd_create 等），
  直接调用会抛 AttributeError。因此改为调用 glibc 的
  timerfd_create(2) 包装函数（glibc >= 2.8）。

用法：
  python3 scripts/exp_kfree_rcu_load.py --seconds 25
  python3 scripts/exp_kfree_rcu_load.py --seconds 25 --batch 900

注意：batch 受 RLIMIT_NOFILE 限制，运行前先 `ulimit -n 8192`。
"""
import ctypes
import errno
import os
import sys
import time


def parse_args(argv):
    seconds = 25.0
    batch = 900
    i = 1

    while i < len(argv):
        if argv[i] == "--seconds" and i + 1 < len(argv):
            seconds = float(argv[i + 1])
            i += 2
        elif argv[i] == "--batch" and i + 1 < len(argv):
            batch = int(argv[i + 1])
            i += 2
        elif argv[i] in ("-h", "--help"):
            print(__doc__)
            sys.exit(0)
        else:
            print("未知参数: %s" % argv[i], file=sys.stderr)
            sys.exit(2)

    if seconds <= 0 or batch <= 0:
        print("seconds/batch 必须为正数", file=sys.stderr)
        sys.exit(2)
    return seconds, batch


def load_timerfd_create():
    """返回带正确签名的 libc.timerfd_create。

    优先加载 libc.so.6；某些精简环境只有 NULL 句柄可用，故做回落。
    取不到该符号时明确报错，避免又退化成 AttributeError。
    """
    last_err = None
    for soname in ("libc.so.6", None):
        try:
            libc = ctypes.CDLL(soname, use_errno=True)
        except (OSError, TypeError) as exc:
            # Windows 上传 None 会抛 TypeError（LoadLibrary 只接受 str），
            # 非 glibc 的 Linux 环境抛 OSError，两者都视为"此路不通"。
            last_err = exc
            continue
        fn = getattr(libc, "timerfd_create", None)
        if fn is None:
            last_err = AttributeError("libc 不提供 timerfd_create")
            continue
        fn.argtypes = [ctypes.c_int, ctypes.c_int]
        fn.restype = ctypes.c_int
        return fn, libc
    raise RuntimeError("无法加载 timerfd_create: %s" % last_err)


def main():
    seconds, batch = parse_args(sys.argv)
    try:
        # _libc 是 CDLL 句柄：必须持有，避免库被提前卸载。
        timerfd_create, _libc = load_timerfd_create()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    deadline = time.monotonic() + seconds
    rounds = 0
    objects = 0

    while time.monotonic() < deadline:
        fds = []
        failed = False

        while len(fds) < batch:
            fd = timerfd_create(time.CLOCK_MONOTONIC, 0)
            if fd < 0:
                # 最常见的是 EMFILE：batch 超过 RLIMIT_NOFILE。
                # 必须显式提示，否则看起来像"负载没跑起来"。
                err = ctypes.get_errno()
                for old in fds:
                    os.close(old)
                print("创建 timerfd 失败: %s（当前 batch=%d，"
                      "请先执行 ulimit -n 8192 或调小 --batch）"
                      % (os.strerror(err), batch), file=sys.stderr)
                failed = True
                break
            fds.append(fd)

        if failed:
            return 3

        for fd in fds:
            os.close(fd)  # timerfd_release -> kfree_rcu(ctx, rcu)
        rounds += 1
        objects += len(fds)

        # 留出时间让 RCU 宽限期推进：否则对象一直不可复用，
        # 基线轮也观察不到"复用导致的 duplicate_alloc"。
        time.sleep(0.02)

    print("kfree_rcu 负载结束: rounds=%d objects=%d batch=%d"
          % (rounds, objects, batch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
