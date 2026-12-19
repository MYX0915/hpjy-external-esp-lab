# -*- coding: utf-8 -*-
r"""
把 scan_move.py 的候选聚合成 (x, y, z) 三元组

为什么单独一个脚本：scan_move.py 里 report 分支和 diff 分支的顺序被改乱了，
直接写个只读状态的小工具，避免再动主脚本。

判据：
    · 三个 float 紧邻（偏移相差 4 字节）
    · 至少两个在候选集里（= 会随移动变化）
    · 量级：|x|,|y| 在 50~400000，|z| < 50000（UE4 的 Z 轴是高度）

用法：
    python tools\report_move.py
    python tools\report_move.py --top 40 --need 2
"""

from __future__ import annotations

import argparse
import os
import pickle
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
SNAP = os.path.join(LOGS, "move_snap.f32")
STATE = os.path.join(LOGS, "move_state.pkl")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--need", type=int, default=2, help="三元组里至少几个在候选集")
    args = ap.parse_args()

    if not (os.path.exists(SNAP) and os.path.exists(STATE)):
        sys.exit("缺状态：先 scan_move.py snap / diff")
    st = pickle.load(open(STATE, "rb"))
    idx = st.get("addr_idx")
    if idx is None or len(idx) == 0:
        sys.exit("没有候选")
    lo = st["lo"]
    cur = np.fromfile(SNAP, dtype=np.float32)
    s = set(int(i) for i in idx)
    print("[rep] 候选 %d 个，区间 0x%X ~ 0x%X" % (len(s), st["lo"], st["hi"]))

    trip = []
    seen = set()
    for i in sorted(s):
        for start in (i - 2, i - 1, i):
            if start < 0 or start + 3 > cur.size:
                continue
            cnt = sum(1 for k in range(3) if (start + k) in s)
            if cnt < args.need:
                continue
            x, y, z = (float(cur[start]), float(cur[start + 1]), float(cur[start + 2]))
            if any(v != v for v in (x, y, z)):
                continue
            if not (50 < abs(x) < 400000 and 50 < abs(y) < 400000 and abs(z) < 50000):
                continue
            if start in seen:
                continue
            seen.add(start)
            trip.append((cnt, start, x, y, z))

    trip.sort(key=lambda t: (-t[0], abs(t[4])))
    print("\n[rep] (x,y,z) 三元组候选（按命中数降序、|z| 升序）：")
    for cnt, start, x, y, z in trip[:args.top]:
        addr = lo + start * 4
        print("    %d/3  地址 0x%-12X  (%11.2f, %11.2f, %10.2f)" % (cnt, addr, x, y, z))
    if not trip:
        print("    没有三元组：坐标可能不是紧邻排列，或需要再走一轮 diff 收敛")
    return 0


if __name__ == "__main__":
    sys.exit(main())
