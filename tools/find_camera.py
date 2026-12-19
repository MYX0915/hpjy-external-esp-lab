# -*- coding: utf-8 -*-
r"""
找相机状态（CameraCache.POV）：Location + Rotation(Pitch/Yaw/Roll) + FOV

为什么用特征扫描而不是偏移链：
  · 这版引擎的 UWorld/PlayerController 偏移我们还没拿到，猜偏移等于赌
  · 但相机状态本身的**数值特征极强**，且可以锚定在"我方坐标"上：
        Location  ≈ 我方 RootComponent 位置（相机在头顶，差 60~150 单位）
        Rotation   = (Pitch ∈ [-89,89], Yaw ∈ [-180,180], Roll ≈ 0) 单位是**度**
        FOV        ∈ [30, 120]
  · 转动视角时 Rotation 实时变化 —— 这就是校验条件，静态常量骗不过去

用法：
    python tools\find_camera.py --pos 429717.4,691115.4,337.3
    python tools\find_camera.py --pos ... --range 0x100000000-0x200000000
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402

CHUNK = 0x200000
DEFAULT_RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True, help="我方世界坐标 x,y,z")
    ap.add_argument("--range", action="append", default=None, help="lo-hi（hex）")
    ap.add_argument("--loc-tol", type=float, default=400.0, help="相机与脚底的距离容差")
    ap.add_argument("--top", type=int, default=12)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    ranges = DEFAULT_RANGES
    if args.range:
        ranges = []
        for s in args.range:
            lo, hi = s.split("-")
            ranges.append((int(lo, 0), int(hi, 0)))

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    hits = []
    total_mb = 0
    for lo, hi in ranges:
        p = lo
        while p < hi:
            b = drv.read_batch([(p, CHUNK)], timeout=0.4)[0]
            p += CHUNK
            if not b:
                continue
            total_mb += len(b) >> 20
            a = np.frombuffer(b[: len(b) // 4 * 4], dtype=np.float32)
            n = a.size
            if n < 8:
                continue
            # 窗口：loc(3) + rot(3) + fov(1)
            lx, ly, lz = a[0:n - 7], a[1:n - 6], a[2:n - 5]
            pitch, yaw, roll = a[3:n - 4], a[4:n - 3], a[5:n - 2]
            fov = a[6:n - 1]
            with np.errstate(all="ignore"):
                ok = (
                    (np.abs(lx - px) < args.loc_tol) & (np.abs(ly - py) < args.loc_tol)
                    & (np.abs(lz - pz) < args.loc_tol)
                    & (pitch > -89.5) & (pitch < 89.5)
                    & (yaw > -180.5) & (yaw < 180.5)
                    & (np.abs(roll) < 5.0)
                    & (fov > 25.0) & (fov < 130.0)
                )
                idx = np.nonzero(ok)[0]
            for i in idx[:6]:
                addr = p - CHUNK + int(i) * 4
                hits.append((addr, float(lx[i]), float(ly[i]), float(lz[i]),
                             float(pitch[i]), float(yaw[i]), float(roll[i]), float(fov[i])))

    print("[cam] 扫描 %.0f MB，候选 %d 个" % (total_mb, len(hits)))
    # 相机在头顶：z 比脚底高 40~200，水平差 < 100
    hits.sort(key=lambda h: (abs(h[4]) + abs(h[7] - 90.0)))
    for addr, x, y, z, pit, yaw, rol, fv in hits[: args.top]:
        print("    0x%-12X loc=(%10.1f,%10.1f,%8.1f)  rot=(%6.1f,%7.1f,%5.1f)  fov=%.1f"
              % (addr, x, y, z, pit, yaw, rol, fv))
    if hits:
        json.dump([{"addr": h[0], "loc": h[1:4], "rot": h[4:7], "fov": h[7]} for h in hits[:200]],
                  open(os.path.join(HERE, "logs", "camera_cands.json"), "w"), indent=2)
        print("\n[cam] 已存 logs\\camera_cands.json（前 200 个）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
