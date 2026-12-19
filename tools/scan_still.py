# -*- coding: utf-8 -*-
r"""
"站着不动"过滤：把移动候选里"静止时完全不变"的挑出来

逻辑：
    你移动时，坐标会变（已被 scan_move 的候选集抓到）；
    你**站着不动**时，坐标必须**逐位相同**，而动画时间、粒子、网络时间戳、
    随机数这些也在变的东西会继续变。
    所以两次静止读取中"值完全相等"的候选，几乎只剩下坐标。

用法：
    python tools\scan_still.py            # 默认读两遍（间隔 15 秒）
    python tools\scan_still.py --gap 20
"""

from __future__ import annotations

import argparse
import os
import pickle
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
STATE = os.path.join(LOGS, "move_state.pkl")
CHUNK = 0x200000


def read_band(drv, lo, hi):
    buf = np.zeros((hi - lo) // 4, dtype=np.float32)
    p = lo
    while p < hi:
        n = min(CHUNK, hi - p)
        b = drv.read_batch([(p, n)], timeout=1.0)[0]
        if b:
            k = len(b) // 4 * 4
            arr = np.frombuffer(b[:k], dtype=np.float32)
            i0 = (p - lo) // 4
            buf[i0:i0 + arr.size] = arr
        p += n
    return buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gap", type=int, default=15, help="两次读取间隔秒数")
    args = ap.parse_args()

    st = pickle.load(open(STATE, "rb"))
    idx = st.get("addr_idx")
    if idx is None or len(idx) == 0:
        sys.exit("没有候选：先 scan_move.py snap → 走 → diff")
    lo, hi = st["lo"], st["hi"]

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    print("[still] 保持**完全静止**（不要转视角、不要开枪）。读第一遍…")
    a = read_band(drv, lo, hi)
    print("[still] 等 %d 秒…" % args.gap)
    time.sleep(args.gap)
    print("[still] 读第二遍…")
    b = read_band(drv, lo, hi)

    same = (a == b) & (a == a)                      # 位级相等、非 NaN
    cand = np.zeros(same.shape, dtype=bool)
    cand[idx] = True
    frozen = np.nonzero(same & cand)[0]
    print("[still] 移动候选 %d 个 → 静止时完全不变的 %d 个" % (idx.size, frozen.size))

    if frozen.size == 0:
        print("      0 个：可能两次读取之间你动过，或坐标被写入了新值（引擎每帧回写）")
        return 1

    # 按三元组聚合
    s = set(int(i) for i in frozen)
    trip = []
    seen = set()
    for i in sorted(s):
        for start in (i - 1, i, i - 2):
            if start < 0 or start + 3 > a.size or start in seen:
                continue
            if all((start + k) in s for k in range(3)):
                x, y, z = float(a[start]), float(a[start + 1]), float(a[start + 2])
                if any(v != v for v in (x, y, z)):
                    continue
                if not (abs(x) < 3_000_000 and abs(y) < 3_000_000 and abs(z) < 200000):
                    continue
                seen.add(start)
                trip.append((start, x, y, z))

    trip.sort(key=lambda t: -(abs(t[1]) + abs(t[2])))
    print("\n[still] 三元组（按 |x|+|y| 降序，世界坐标一般比较大）：")
    for start, x, y, z in trip[:30]:
        print("    0x%-12X  (%12.2f, %12.2f, %10.2f)" % (lo + start * 4, x, y, z))
    if not trip:
        print("    没有三元组；下面列出前 20 个散点：")
        for i in frozen[:20]:
            print("    0x%-12X  %12.2f" % (lo + int(i) * 4, float(a[i])))

    st["frozen_idx"] = frozen
    pickle.dump(st, open(STATE, "wb"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
