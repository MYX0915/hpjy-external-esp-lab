# -*- coding: utf-8 -*-
r"""
FTransform 差分：找出"会随你移动而变"的那个 RootComponent

思路：scanf4 已经能扫出所有 FTransform 候选（平移+四元数+缩放三合一）。
      但里面既有你，也有地图常量、其它 Actor。
      唯一有区分度的是：**你走的时候它在变**。

用法：
    python tools\ftdiff.py snap     # 站定，记录当前所有 FTransform（约 25 秒）
    # 走 3~4 秒
    python tools\ftdiff.py diff     # 再扫一遍，只报"平移变了"的地址
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
PD = os.environ.get("ProgramData", r"C:\ProgramData")
OUT = os.path.join(PD, "sc_scanf4.txt")
STATE = os.path.join(HERE, "logs", "ft_state.json")
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def scan(drv, rounds_note=""):
    from lib.drv import Driver  # noqa: F401
    res = {}
    for lo, hi in RANGES:
        if os.path.exists(OUT):
            os.remove(OUT)
        t0 = time.time()
        drv.cmd("scanf4 0x%X 0x%X" % (lo, hi), wait=None, timeout=20)
        while time.time() - t0 < 280 and not os.path.exists(OUT):
            time.sleep(0.3)
        if not os.path.exists(OUT):
            print("    [warn] range 0x%X 超时" % lo)
            continue
        txt = open(OUT, "rb").read().decode("utf-8", "replace")
        n = 0
        for ln in txt.splitlines():
            if not ln.startswith("hit="):
                continue
            try:
                a = int(ln.split()[0][4:], 16)
                x = float(ln.split("x=")[1].split()[0])
                y = float(ln.split("y=")[1].split()[0])
                z = float(ln.split("z=")[1].split()[0])
            except Exception:
                continue
            res[a] = (x, y, z)
            n += 1
        print("    range 0x%X-0x%X: %d 条" % (lo, hi, n))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "list"])
    ap.add_argument("--min-d", type=float, default=1.0)
    args = ap.parse_args()

    from lib.drv import Driver
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    if args.cmd == "snap":
        print("[ft] 记录 FTransform 快照（保持静止）…")
        res = scan(drv)
        json.dump({str(k): v for k, v in res.items()}, open(STATE, "w"))
        print("[ft] 已记录 %d 个；现在走 3~4 秒，然后 diff" % len(res))
        return 0

    if not os.path.exists(STATE):
        sys.exit("先 snap")
    old = {int(k): tuple(v) for k, v in json.load(open(STATE)).items()}

    if args.cmd == "list":
        items = sorted(old.items(), key=lambda kv: -(abs(kv[1][0]) + abs(kv[1][1])))
        print("[ft] 上次快照 %d 个（按 |x|+|y| 降序前 20）：" % len(old))
        for a, v in items[:20]:
            print("    0x%-12X (%.1f, %.1f, %.1f)" % (a, v[0], v[1], v[2]))
        return 0

    print("[ft] 重新扫描并对比…")
    now = scan(drv)
    moved = []
    for a, v in now.items():
        if a in old:
            d = max(abs(v[0] - old[a][0]), abs(v[1] - old[a][1]), abs(v[2] - old[a][2]))
            if d >= args.min_d:
                moved.append((a, old[a], v, d))
    moved.sort(key=lambda t: -t[3])
    print("\n[ft] 平移发生变化的 FTransform：%d 个" % len(moved))
    for a, o, n, d in moved[:20]:
        print("    0x%-12X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f)  Δmax=%.1f"
              % (a, o[0], o[1], o[2], n[0], n[1], n[2], d))
    if moved and moved[0][3] > 20:
        a, o, n, d = moved[0]
        print("\n[ft] ★ 最可能是你的 RootComponent：0x%X" % a)
        print("        世界坐标 (%.1f, %.1f, %.1f)" % n)
        json.dump({"addr": a, "old": o, "new": n}, open(os.path.join(HERE, "logs", "ft_pick.json"), "w"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
