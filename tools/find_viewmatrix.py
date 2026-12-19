# -*- coding: utf-8 -*-
r"""
找 4x4 投影/视图矩阵（比找坐标更硬的指纹）

为什么矩阵比坐标好找：
    透视投影矩阵的形状是固定的：
        m[3]=m[7]=0, m[15]=0, m[11]=-1（或左手系 +1）, m[0]、m[5] 在 0.3~5
    这种"特定槽位恰好是 ±1 / 0"的组合在随机数据里极难出现，
    所以一次全带扫描就能筛到个位数。

        UE4 行主序：屏幕坐标 = P * V * world，矩阵里通常存的是 ViewProjection。
        找到之后：
          · 直接用 w2s 投任何世界坐标 → 画框
          · 相机世界坐标 ≈ 矩阵反推（或邻近的 POV.Location 三元组）

用法：
    python tools\find_viewmatrix.py
    python tools\find_viewmatrix.py --lo 0x100000000 --hi 0x120000000
"""

from __future__ import annotations

import argparse
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

CHUNK = 0x200000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x100000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x120000000)
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    hits = []
    p = args.lo
    rd = bad = 0
    while p < args.hi:
        b = drv.read_batch([(p, CHUNK)], timeout=1.0)[0]
        if not b:
            bad += 1
            p += CHUNK
            continue
        rd += 1
        k = len(b) // 4 * 4
        v = np.frombuffer(b[:k], dtype=np.float32)
        # 先找 |x|==1 的位置，再按 m[11]/m[15] 两种假设回溯
        cand = np.nonzero(np.abs(np.abs(v) - 1.0) < 1e-6)[0]
        for i in cand:
            for back, m11_is_one in ((11, True), (15, False)):
                s = int(i) - back
                if s < 0 or s + 16 > v.size:
                    continue
                m = v[s:s + 16]
                if m11_is_one:
                    if abs(abs(m[11]) - 1.0) > 1e-6:
                        continue
                else:
                    if abs(abs(m[15]) - 1.0) > 1e-6:
                        continue
                if abs(m[3]) > 1e-3 or abs(m[7]) > 1e-3:
                    continue
                if not (0.2 < abs(m[0]) < 12 and 0.2 < abs(m[5]) < 12):
                    continue
                if not (abs(m[10]) < 100 and abs(m[14]) < 1e6):
                    continue
                addr = p + s * 4
                hits.append((addr, [float(x) for x in m]))
        p += CHUNK
        if (rd + bad) % 64 == 0:
            print("    0x%X 读 %d 失败 %d 命中 %d" % (p, rd, bad, len(hits)), flush=True)

    print("\n[mx] 扫描完成：读 %d 块 / 失败 %d，矩阵候选 %d 个" % (rd, bad, len(hits)))
    for addr, m in hits[:args.top]:
        print("    0x%X" % addr)
        print("        [%9.4f %9.4f %9.4f %9.4f]" % tuple(m[0:4]))
        print("        [%9.4f %9.4f %9.4f %9.4f]" % tuple(m[4:8]))
        print("        [%9.4f %9.4f %9.4f %9.4f]" % tuple(m[8:12]))
        print("        [%9.4f %9.4f %9.4f %9.4f]" % tuple(m[12:16]))
    if not hits:
        print("    没有候选：换个区间，或放宽 m[0]/m[5] 范围")
    return 0


if __name__ == "__main__":
    sys.exit(main())
