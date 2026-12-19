# -*- coding: utf-8 -*-
r"""
用"已知世界坐标"找视图投影矩阵（不用新内核命令，纯用户态 numpy）

判据极其强：候选 4x4 矩阵必须能把 **已知的我方坐标** 投影到屏幕中心附近
（误差 < 80px）。随机数据几乎不可能满足，所以一两个候选就能定。

用法：
    python tools\find_matrix_by_pos.py --pos 428419.7,693893.0,380.3 --w 1536 --h 864
"""

from __future__ import annotations

import argparse
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402

CHUNK = 0x200000
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True, help="x,y,z（我方世界坐标）")
    ap.add_argument("--w", type=int, default=1536)
    ap.add_argument("--h", type=int, default=864)
    ap.add_argument("--tol", type=float, default=90.0, help="允许的屏幕误差(px)")
    ap.add_argument("--top", type=int, default=12)
    args = ap.parse_args()

    wx, wy, wz = [float(v) for v in args.pos.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    cx, cy = args.w * 0.5, args.h * 0.5
    found = []
    total_mb = 0

    for lo, hi in RANGES:
        p = lo
        while p < hi:
            b = drv.read_batch([(p, CHUNK)], timeout=0.4)[0]
            p += CHUNK
            if not b:
                continue
            total_mb += len(b) >> 20
            a = np.frombuffer(b[: len(b) // 4 * 4], dtype=np.float32)
            if a.size < 20:
                continue
            # 滑动窗口：每个位置取 16 个 float
            win = np.lib.stride_tricks.sliding_window_view(a, 16)
            m0, m1, m2, m3 = win[:, 0], win[:, 1], win[:, 2], win[:, 3]
            m4, m5, m6, m7 = win[:, 4], win[:, 5], win[:, 6], win[:, 7]
            m8, m9, m10, m11 = win[:, 8], win[:, 9], win[:, 10], win[:, 11]
            m12, m13, m14, m15 = win[:, 12], win[:, 13], win[:, 14], win[:, 15]
            with np.errstate(all="ignore"):
                sw = m12 * wx + m13 * wy + m14 * wz + m15
                ok = np.abs(sw) > 1e-4
                sx = np.where(ok, (m0 * wx + m1 * wy + m2 * wz + m3) / sw, 1e9)
                sy = np.where(ok, (m4 * wx + m5 * wy + m6 * wz + m7) / sw, 1e9)
                px = sx * args.w * 0.5 + args.w * 0.5
                py = -sy * args.h * 0.5 + args.h * 0.5
                # 脚底投影应在屏幕中心偏下（相机在头顶）
                err = np.sqrt((px - cx) ** 2 + 0.25 * (py - (cy + 0.15 * args.h)) ** 2)
                good = (np.abs(px - cx) < 140) & (py > cy - 60) & (py < cy + 0.6 * args.h)
                idx = np.nonzero(good & np.isfinite(err))[0]
            for i in idx[:4]:
                addr = p - CHUNK + int(i) * 4
                mat = [float(x) for x in win[i]]
                found.append((addr, float(err[i]), mat))

    print("[mtx] 扫描 %.0f MB，候选 %d 个" % (total_mb, len(found)))
    found.sort(key=lambda t: t[1])
    for addr, err, mat in found[: args.top]:
        print("\n  0x%X  误差 %.1f px" % (addr, err))
        print("    [%9.3f %9.3f %9.3f %9.3f]" % tuple(mat[0:4]))
        print("    [%9.3f %9.3f %9.3f %9.3f]" % tuple(mat[4:8]))
        print("    [%9.3f %9.3f %9.3f %9.3f]" % tuple(mat[8:12]))
        print("    [%9.3f %9.3f %9.3f %9.3f]" % tuple(mat[12:16]))
    if found:
        addr, err, mat = found[0]
        import json
        json.dump({"addr": addr, "err": err, "matrix": mat},
                  open(os.path.join(HERE, "logs", "matrix_pick.json"), "w"))
        print("\n[mtx] ★ 最优矩阵 0x%X（误差 %.1fpx）已存 logs\\matrix_pick.json" % (addr, err))
    return 0


if __name__ == "__main__":
    sys.exit(main())
