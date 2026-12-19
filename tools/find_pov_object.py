# -*- coding: utf-8 -*-
r"""
从 UObject 里搜 CameraCache.POV（对象稳定，POV 字段原地更新）

思路：
  · 临时缓冲里的 loc/rot 会被反复拷贝，地址一直在变（今天实测多次）
  · 但 PlayerCameraManager 这类 UObject 是稳定的；它的 CameraCache 字段原地刷新
  · 所以：先枚举堆里所有"首 8 字节像 vtable"的对象，再逐个体检它的窗口里
    有没有 (loc ≈ 我方坐标) + (rot 像角度) 的组合

用法：
    python tools\find_pov_object.py --pos 427966.8,693974.3,352.3
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

CHUNK = 0x200000
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--tol", type=float, default=600.0)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x400)
    ap.add_argument("--max-obj", type=int, default=40000)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    rdata = list(info.rdata_ranges(0x1000))
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b, s in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b and s:
                try:
                    rdata += pemod.from_memory(drv, b).rdata_ranges(0x1000)
                except Exception:
                    pass
    print("[pov] rdata 段 %d" % len(rdata))

    # ① 枚举对象（首 8 字节落在 rdata = vtable）
    objs = []
    for lo, hi in RANGES:
        p = lo
        while p < hi and len(objs) < args.max_obj:
            b = drv.read_batch([(p, CHUNK)], timeout=0.4)[0]
            p += CHUNK
            if not b:
                continue
            q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
            mask = np.zeros(q.shape, dtype=bool)
            for s, e in rdata:
                mask |= (q >= np.uint64(s)) & (q < np.uint64(e))
            for i in np.nonzero(mask)[0]:
                objs.append(p - CHUNK + int(i) * 8)
                if len(objs) >= args.max_obj:
                    break
    print("[pov] 对象候选 %d 个" % len(objs))
    if not objs:
        sys.exit("没枚举到对象")

    # ② 逐个体检窗口里是否有 POV
    hits = []
    for k in range(0, len(objs), 128):
        part = objs[k:k + 128]
        wins = drv.read_batch([(o, args.window) for o in part], timeout=0.4)
        for o, w in zip(part, wins):
            if not w or len(w) < 28:
                continue
            a = np.frombuffer(w[: len(w) // 4 * 4], dtype=np.float32)
            n = a.size
            if n < 7:
                continue
            lx, ly, lz = a[0:n - 6], a[1:n - 5], a[2:n - 4]
            pit, yaw, rol = a[3:n - 3], a[4:n - 2], a[5:n - 1]
            with np.errstate(all="ignore"):
                ok = ((np.abs(lx - px) < args.tol) & (np.abs(ly - py) < args.tol)
                      & (np.abs(lz - pz) < args.tol)
                      & (pit > -89.5) & (pit < 89.5)
                      & (yaw > -180.5) & (yaw < 180.5)
                      & (np.abs(rol) < 20.0)
                      & ((np.abs(pit) > 0.5) | (np.abs(yaw) > 1.0)))
                idx = np.nonzero(ok)[0]
            for i in idx[:2]:
                hits.append((o, int(i) * 4, float(lx[i]), float(ly[i]), float(lz[i]),
                             float(pit[i]), float(yaw[i]), float(rol[i])))

    print("[pov] 命中 %d 个对象内的 POV 候选" % len(hits))
    for o, off, x, y, z, pi, ya, ro in hits[:20]:
        print("    对象 0x%-12X +0x%-4X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f)"
              % (o, off, x, y, z, pi, ya, ro))
    if hits:
        json.dump([{"obj": h[0], "off": h[1], "loc": h[2:5], "rot": h[5:8]} for h in hits],
                  open(os.path.join(HERE, "logs", "pov_objects.json"), "w"), indent=2)
        print("\n[pov] 已存 logs\\pov_objects.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
