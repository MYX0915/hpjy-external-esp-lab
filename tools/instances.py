# -*- coding: utf-8 -*-
r"""
实例审计：这一次开机里到底载入了几个驱动实例、谁还在写、绑的是哪个进程

为什么需要：kdmapper / KDU 的 -map 都是手工映射，**载入一次就多一份内核镜像**，
而且旧实例无法卸载。反复试 provider / 反复 -map 会在内核里堆多份，
它们共用 sc_req.txt / sc_rd.bin / sc_ang.bin / sc_feed.bin，会互相抢。

审计依据（全部来自 kmaplog.txt，驱动自己写的）：
  · "=== entry ==="            每次载入一条
  · "gen=N declared"           每个实例启动时声明代号
  · "superseded ..."           旧实例让位
  · "[mdump] feed scan mb=0x… local=0x… ent=…"   数据线程绑定到的模块基址/实体数
      → mb 不同 = 不同实例绑到了不同进程映像，说明多实例并存
  · 日志是否还在增长（末尾 mtime + 5s 采样）→ 是否有线程在活动

用法：
    python tools\instances.py
    python tools\instances.py --window 5000      # 统计最后 5000 行
    python tools\instances.py --live 6           # 观察 6 秒日志增长
"""

from __future__ import annotations

import argparse
import collections
import os
import re
import time

PD = os.environ.get("ProgramData", r"C:\ProgramData")
LOG = os.path.join(PD, "kmaplog.txt")
GEN = os.path.join(PD, "mdump_gen.txt")

EV_ENTRY = "=== entry ==="
EV_SUPERSEDED = "superseded"
EV_HALT = "HALT"


def boot_time():
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    return time.time() - int(k32.GetTickCount64()) / 1000.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=int, default=3000, help="统计尾部行数")
    ap.add_argument("--live", type=float, default=4.0, help="观察日志增长的秒数")
    args = ap.parse_args()

    if not os.path.exists(LOG):
        raise SystemExit("没有 kmaplog.txt")
    boot = boot_time()
    print("=" * 78)
    print("本次开机 : %s" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(boot)))
    print("日志     : %.1f MB  最后写入 %s"
          % (os.path.getsize(LOG) / 1048576,
             time.strftime("%H:%M:%S", time.localtime(os.path.getmtime(LOG)))))

    # ---- 全量统计 entry / gen
    entries, gens, halts, sups = 0, [], 0, 0
    with open(LOG, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if EV_ENTRY in ln:
                entries += 1
            elif "declared" in ln and "gen=" in ln:
                m = re.search(r"gen=(\d+)", ln)
                if m:
                    gens.append(int(m.group(1)))
            if "HALT" in ln:
                halts += 1
            if EV_SUPERSEDED in ln:
                sups += 1

    cur = None
    if os.path.exists(GEN):
        try:
            cur = int(open(GEN, encoding="utf-8").read().strip())
        except ValueError:
            cur = None

    print("\n--- 载入历史（本次开机累计）---")
    print("  '=== entry ===' : %d 次   ← 每次 -map / kdmapper 都算一次" % entries)
    print("  声明过的 gen    : %s" % (gens[-10:] if gens else "无"))
    print("  gen 文件（主人）: %s" % cur)
    print("  让位消息        : %d 条   HALT: %d 条" % (sups, halts))

    # ---- 尾部：谁在写 / 绑到哪
    with open(LOG, "rb") as f:
        f.seek(max(0, os.path.getsize(LOG) - 400000))
        tail = f.read().decode("utf-8", "replace").splitlines()
    tail = tail[-args.window:]

    mbs = collections.Counter()
    locals_ = collections.Counter()
    for ln in tail:
        m = re.search(r"feed scan mb=0x([0-9A-Fa-f]+).*?local=0x([0-9A-Fa-f]+)", ln)
        if m:
            mbs[m.group(1)] += 1
            locals_[m.group(2)] += 1

    print("\n--- 数据线程绑定（尾部 %d 行）---" % len(tail))
    if mbs:
        for mb, c in mbs.most_common():
            print("  模块基址 0x%-14s 出现 %d 次" % (mb, c))
    else:
        print("  没有 feed scan 行（目标进程没在跑，或实例没绑定）")

    # ---- 活跃度
    size1 = os.path.getsize(LOG)
    time.sleep(args.live)
    size2 = os.path.getsize(LOG)
    print("\n--- 活跃度（%.0fs 采样）---" % args.live)
    print("  日志增长 %d 字节 %s" % (size2 - size1, "（有线程在写）" if size2 > size1 else "（完全静默）"))

    print("\n" + "=" * 78)
    if entries > 1:
        print("结论：本次开机已载入 %d 次，内核里有 %d 份镜像（旧的无卸载手段）。" % (entries, entries))
        print("      · 只读/静默时无害，但共用 IPC 文件，多实例同时活着会抢请求")
        print("      · 想要干净基线：重启 → 只 -map 一次 → 别再重复载入")
        print("      · 继续干活的判断：日志出现两个不同 'mb=' 才是真的多实例并存")
    else:
        print("结论：本次开机只有 1 次载入，干净。")
    if len(mbs) > 1:
        print("⚠ 检测到多个不同的 mb（模块基址）→ 确认有多个实例都绑到了活着的进程，必须重启。")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
