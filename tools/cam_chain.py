# -*- coding: utf-8 -*-
r"""
按 SDK 真实偏移读相机链（和平精英 SDK，见 docs\26）

链路（来自 SDK Class.cpp / Struct.cpp）：
    APawn::Controller                      +0x0600
    APlayerController::PlayerCameraManager  +0x0658
    APlayerCameraManager::CameraCache       +0x0640  （FCameraCacheEntry, 0x6B0）
    FCameraCacheEntry.POV = CameraCache + 0x10（0x6B0-0x6A0）
        FMinimalViewInfo: Location +0x00 / Rotation +0x18 / FOV +0x30
    ⇒ 绝对偏移：Location = mgr+0x650, Rotation = mgr+0x668, FOV = mgr+0x680

用法：
    python tools\cam_chain.py --obj 0x<character>            # 单个对象验证
    python tools\cam_chain.py --pos x,y,z --scan            # 扫堆找角色对象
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
from lib import pe as pemod                  # noqa: E402

OFF_CTRL = 0x0600
OFF_CAM = 0x0658
OFF_LOC = 0x0650
OFF_ROT = 0x0668
OFF_FOV = 0x0680

CHUNK = 0x200000
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def chain(drv, obj, px=None, py=None, pz=None, tol=800.0):
    """返回 (ok, info dict)"""
    b = drv.read_batch([(obj + OFF_CTRL, 8), (obj + OFF_CTRL, 8)], timeout=0.5)[0]
    if not b:
        return False, "读不到 Controller 字段"
    ctrl, = np.frombuffer(b, dtype=np.uint64)
    if not (0x10000 < ctrl < 0x7FFF_FFFF_FFFF):
        return False, "Controller 不是堆指针"
    cam = drv.read_batch([(int(ctrl) + OFF_CAM, 8)], timeout=0.5)[0]
    if not cam:
        return False, "读不到 CameraManager"
    mgr, = np.frombuffer(cam, dtype=np.uint64)
    if not (0x10000 < mgr < 0x7FFF_FFFF_FFFF):
        return False, "CameraManager 不是堆指针"
    t = drv.read_batch([(int(mgr) + OFF_LOC, 0x40)], timeout=0.5)[0]
    if not t or len(t) < 0x38:
        return False, "读不到 POV"
    v = [float(x) for x in np.frombuffer(t, dtype=np.float32)[:13]]
    if not all(math.isfinite(x) for x in v):
        return False, "POV 含 NaN"
    loc = v[0:3]
    rot = v[6:9]        # +0x668 - 0x650 = 0x18 → 第 6 个 float 起
    fov = v[12]         # +0x680 - 0x650 = 0x30 → 第 12 个 float
    info = {"obj": obj, "ctrl": int(ctrl), "mgr": int(mgr),
            "loc": loc, "rot": rot, "fov": fov}
    if px is not None:
        if abs(loc[0] - px) > tol or abs(loc[1] - py) > tol or abs(loc[2] - pz) > tol:
            return False, "位置不匹配 (%.0f,%.0f,%.0f)" % tuple(loc)
    return True, info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--obj", default=None)
    ap.add_argument("--pos", default=None)
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--tol", type=float, default=800.0)
    ap.add_argument("--max-obj", type=int, default=30000)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    px = py = pz = None
    if args.pos:
        px, py, pz = [float(x) for x in args.pos.split(",")]

    if args.obj:
        ok, info = chain(drv, int(args.obj, 0), px, py, pz, args.tol)
        print("[chain] %s %s" % ("命中" if ok else "未命中", info))
        return 0 if ok else 1

    if not args.scan:
        sys.exit("需要 --obj 或 --scan（配合 --pos）")

    base = drv.module_base(refresh=True)
    info_pe = pemod.from_memory(drv, base)
    rdata = list(info_pe.rdata_ranges(0x1000))
    import re
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b2, s2 in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b2 and s2:
                try:
                    rdata += pemod.from_memory(drv, b2).rdata_ranges(0x1000)
                except Exception:
                    pass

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
    print("[chain] 对象候选 %d，逐个试 Controller 链…" % len(objs))

    hits = []
    for o in objs:
        ok, info = chain(drv, o, px, py, pz, args.tol)
        if ok:
            print("[chain] ★ obj=0x%X ctrl=0x%X mgr=0x%X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
                  % (o, info["ctrl"], info["mgr"], info["loc"][0], info["loc"][1], info["loc"][2],
                     info["rot"][0], info["rot"][1], info["rot"][2], info["fov"]), flush=True)
            hits.append(info)
            if len(hits) >= 5:
                break

    print("[chain] 命中 %d 个" % len(hits))
    if hits:
        json.dump(hits, open(os.path.join(HERE, "logs", "cam_chain_hits.json"), "w"), indent=2)
        print("[chain] 已存 logs\\cam_chain_hits.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
