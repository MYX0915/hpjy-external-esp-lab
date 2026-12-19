# -*- coding: utf-8 -*-
r"""
按社区偏移校验 PlayerCameraManager（偏移 + 值 双重匹配）

社区偏移（见 docs\26）：
    APlayerController + 0x548 → APlayerCameraManager      （x64 版本）
    APlayerCameraManager + 0x520 → FCameraCacheEntry      （另有 0x3C0 / 0x420 等变体）
    FMinimalViewInfo: Location +0x00, Rotation +0x0C, FOV +0x18

判据：Location ≈ 我方坐标（±tol），Rotation 三个分量像角度（Pitch±89 / Yaw±180 / |Roll|<25）

用法：
    python tools\offset_cam_check.py --pos 430460.1,692488.1,365.1
    python tools\offset_cam_check.py --pos ... --ctrl 0x548 --cache 0x520,0x3C0,0x420
"""

from __future__ import annotations

import argparse
import json
import os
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
    ap.add_argument("--ctrl", default="0x548,0x410")
    ap.add_argument("--cache", default="0x520,0x3C0,0x420,0x4A8")
    ap.add_argument("--tol", type=float, default=600.0)
    ap.add_argument("--max-obj", type=int, default=60000)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    ctrls = [int(v, 0) for v in args.ctrl.split(",")]
    caches = [int(v, 0) for v in args.cache.split(",")]

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    rdata = list(info.rdata_ranges(0x1000))
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    import re
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b, s in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b and s:
                try:
                    rdata += pemod.from_memory(drv, b).rdata_ranges(0x1000)
                except Exception:
                    pass
    print("[cam] rdata 段 %d，ctrl 候选 %s，cache 候选 %s"
          % (len(rdata), [hex(c) for c in ctrls], [hex(c) for c in caches]))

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
    print("[cam] 对象候选 %d" % len(objs))
    if not objs:
        sys.exit("没枚举到对象")

    hits = []
    step = max(1, 128 // max(1, len(ctrls)))
    for k in range(0, len(objs), step):
        part = objs[k:k + step]
        # 一次读该对象所有 ctrl 偏移
        ops = [(o + off, 8) for o in part for off in ctrls]
        res = drv.read_batch(ops, timeout=0.4)
        idx = 0
        for o in part:
            for off in ctrls:
                b = res[idx]; idx += 1
                if not b or len(b) < 8:
                    continue
                p1, = np.frombuffer(b, dtype=np.uint64)
                if not (0x10000 < p1 < 0x7FFF_FFFF_FFFF):
                    continue
                for coff in caches:
                    t = drv.read_batch([(int(p1) + coff, 0x20)], timeout=0.4)[0]
                    if not t or len(t) < 0x20:
                        continue
                    vals = [float(v) for v in np.frombuffer(t, dtype=np.float32)[:6]]
                    lx, ly, lz, pit, yaw, rol = vals
                    import math as _m
                    if not all(_m.isfinite(v) for v in vals):
                        continue
                    if abs(float(lx) - px) > args.tol or abs(float(ly) - py) > args.tol \
                            or abs(float(lz) - pz) > args.tol:
                        continue
                    if not (-89.5 < pit < 89.5 and -180.5 < yaw < 180.5 and abs(rol) < 25):
                        continue
                    hits.append({"obj": o, "ctrl_off": off, "ctrl": int(p1), "cache_off": coff,
                                 "loc": [float(lx), float(ly), float(lz)],
                                 "rot": [float(pit), float(yaw), float(rol)]})
                    print("[cam] ★ obj=0x%X +0x%X → 0x%X  +0x%X  loc=(%.1f,%.1f,%.1f) rot=(%.1f,%.1f,%.1f)"
                          % (o, off, p1, coff, lx, ly, lz, pit, yaw, rol), flush=True)

    print("[cam] 命中 %d 个" % len(hits))
    if hits:
        json.dump(hits, open(os.path.join(HERE, "logs", "cam_offset_hits.json"), "w"), indent=2)
        print("[cam] 已存 logs\\cam_offset_hits.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
