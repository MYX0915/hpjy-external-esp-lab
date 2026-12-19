# -*- coding: utf-8 -*-
r"""
定位我方 Pawn / PlayerCameraManager（低堆、分阶段批量、searchsorted 加速）

链路（sdk/offsets_key.md）：
    Pawn +0x600 → Controller +0x658 → CameraManager
    Manager +0x650 = POV.Location, +0x668 = Rotation, +0x680 = FOV

用法：
    python tools/find_pawn.py --pos 352533.2,463918.6,2185.8
    python tools/find_pawn.py --pos ... --lo 0x02000000 --hi 0x20000000
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

CHUNK = 0x200000
OFF_CTRL, OFF_CAM, OFF_LOC = 0x0600, 0x0658, 0x0650


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x02000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x20000000)
    ap.add_argument("--tol", type=float, default=900.0)
    ap.add_argument("--max-obj", type=int, default=80000)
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
        for nm, b2, s2 in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b2 and s2:
                try:
                    rdata += pemod.from_memory(drv, b2).rdata_ranges(0x1000)
                except Exception:
                    pass
    lo_a = np.array(sorted(s for s, _ in rdata), dtype=np.uint64)
    hi_a = np.array([e for _, e in [(s, e) for s, e in rdata]], dtype=np.uint64)
    # 注意：rdata 已排序，hi 与之对应
    pairs = sorted(rdata)
    lo_a = np.array([p[0] for p in pairs], dtype=np.uint64)
    hi_a = np.array([p[1] for p in pairs], dtype=np.uint64)
    print("[pawn] rdata 段 %d" % len(pairs))

    # ① 枚举 vtable 候选（searchsorted 加速）
    objs = []
    p = args.lo
    while p < args.hi and len(objs) < args.max_obj:
        b = drv.read_batch([(p, CHUNK)], timeout=0.4)[0]
        p += CHUNK
        if not b:
            continue
        q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
        idx = np.searchsorted(lo_a, q, side="right") - 1
        valid = idx >= 0
        valid[valid] &= q[valid] < hi_a[idx[valid]]
        for i in np.nonzero(valid)[0]:
            objs.append(p - CHUNK + int(i) * 8)
            if len(objs) >= args.max_obj:
                break
    print("[pawn] 对象候选 %d" % len(objs))
    if not objs:
        sys.exit("没枚举到对象")

    def stage(read_off, cand, size):
        """批量读 cand 的 [read_off, read_off+size)，返回 [(item, bytes)]"""
        out = []
        for k in range(0, len(cand), 128):
            part = cand[k:k + 128]
            res = drv.read_batch([(it[0] + read_off, size) for it in part], timeout=0.3)
            for it, b in zip(part, res):
                if b and len(b) >= size:
                    out.append((it, b))
        return out

    # ② obj+0x600 → ctrl
    s1 = stage(OFF_CTRL, [(o, o) for o in objs], 8)
    c1 = []
    for (it, _), b in s1:
        v, = np.frombuffer(b, dtype=np.uint64)
        if 0x10000 < v < 0x7FFF_FFFF_FFFF:
            c1.append((it, int(v)))
    print("[pawn] Controller 指针合格 %d" % len(c1))

    # ③ ctrl+0x658 → mgr
    s2 = stage(OFF_CAM, c1, 8)
    c2 = []
    for (it, ctrl), b in s2:
        v, = np.frombuffer(b, dtype=np.uint64)
        if 0x10000 < v < 0x7FFF_FFFF_FFFF:
            c2.append((it, ctrl, int(v)))
    print("[pawn] CameraManager 指针合格 %d" % len(c2))

    # ④ mgr+0x650 → POV
    s3 = stage(OFF_LOC, c2, 0x38)
    hits = []
    for (it, ctrl, mgr), b in s3:
        f = [float(x) for x in np.frombuffer(b, dtype=np.float32)]
        if not all(math.isfinite(x) for x in f):
            continue
        if abs(f[0] - px) > args.tol or abs(f[1] - py) > args.tol or abs(f[2] - pz) > args.tol:
            continue
        hits.append({"obj": it, "ctrl": ctrl, "mgr": mgr,
                     "loc": f[0:3], "rot": f[6:9], "fov": f[12]})
        print("[pawn] ★ obj=0x%X ctrl=0x%X mgr=0x%X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
              % (it, ctrl, mgr, f[0], f[1], f[2], f[6], f[7], f[8], f[12]), flush=True)

    print("[pawn] 命中 %d" % len(hits))
    if hits:
        json.dump(hits, open(os.path.join(HERE, "logs", "pawn_hits.json"), "w"), indent=2)
        print("[pawn] 已存 logs\\pawn_hits.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
