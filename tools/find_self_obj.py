# -*- coding: utf-8 -*-
r"""
用世界坐标在 UObject 表里反查"我方 Pawn"

链路（SDK 核实）：
    AActor::RootComponent                 +0x268   (FSceneComponent*)
    FSceneComponent::ComponentToWorld     +0x1F0   (FTransform，Translation 在 +0)
    FPawn::Controller                     +0x600

判据是**两段独立事实**：坐标命中 + 该对象的 RootComponent 确实是组件对象，
最后再读 +0x600 看能否接上 Controller（三条都对才认）。

用法：
    python tools\find_self_obj.py --pos 352992.1,464347.3,2185.8
    python tools\find_self_obj.py --pos ... --tol 400 --all
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                                   # noqa: E402
from tools.uobj_scan import read_group, batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

O_ROOT = 0x268
O_C2W = 0x1F0
O_CTRL = 0x600
O_PAWN = 0x5D0
O_MGR = 0x658
O_PCOWNER = 0x5C8

PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--tol", type=float, default=400.0)
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    px, py, pz = [float(x) for x in args.pos.split(",")]
    print("[self] 目标坐标 (%.1f, %.1f, %.1f)  tol=%.0f" % (px, py, pz, args.tol))

    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
    else:
        keep = list(zip(objs, clss))
    print("[self] 真对象 %d" % len(keep))
    objs = [o for o, _ in keep]
    clsmap = dict(keep)

    # ① 读 AActor::RootComponent
    res = batch_read(drv, [(o + O_ROOT, 8) for o in objs], tmo=3.0)
    pairs = []
    for o, b in zip(objs, res):
        if not b:
            continue
        v = struct.unpack("<Q", b)[0]
        if PLAUS(v):
            pairs.append((o, v))
    print("[self] RootComponent 像指针 %d / %d" % (len(pairs), len(objs)))

    # ② 读 RootComponent->ComponentToWorld.Translation
    res2 = batch_read(drv, [(r + O_C2W, 12) for _, r in pairs], tmo=3.0)
    hits = []
    for (o, r), b in zip(pairs, res2):
        if not b or len(b) < 12:
            continue
        x, y, zz = struct.unpack("<3f", b)
        if not all(np.isfinite([x, y, zz])):
            continue
        d = max(abs(x - px), abs(y - py), abs(zz - pz))
        if d <= args.tol:
            hits.append((o, r, (x, y, zz), d))
    hits.sort(key=lambda t: t[3])
    print("[self] ★ 坐标命中 %d 个" % len(hits))
    for o, r, loc, d in hits[:20]:
        print("    obj=0x%-12X root=0x%-12X loc=(%.2f,%.2f,%.2f) Δ=%.1f"
              % (o, r, loc[0], loc[1], loc[2], d))

    # ③ 命中对象读 +0x580..0x6C0，看 Controller / CameraManager 链
    out = []
    for o, r, loc, d in hits[:20]:
        b = drv.read(o + 0x580, 0x140)
        if not b:
            continue
        rec = {"obj": o, "root": r, "loc": loc, "delta": d, "cls": clsmap.get(o)}
        print("\n  === obj=0x%X (class=0x%X) ===" % (o, clsmap.get(o, 0)))
        for off in (0x5C8, 0x5D0, 0x5E0, 0x5E8, 0x5F0, 0x5F8, 0x600, 0x608, 0x610, 0x618,
                    0x620, 0x628, 0x630, 0x638, 0x640, 0x648, 0x650, 0x658, 0x660, 0x668):
            i = off - 0x580
            if i + 8 <= len(b):
                v, = struct.unpack_from("<Q", b, i)
                f = struct.unpack_from("<2f", b, i)
                tag = ""
                if PLAUS(v):
                    tag = "← 像指针"
                    cb = drv.read(v, 0x28)
                    if cb and len(cb) >= 0x28:
                        cvt, = struct.unpack_from("<Q", cb, 0)
                        cidx = struct.unpack_from("<I", cb, 0xC)[0]
                        cname = struct.unpack_from("<I", cb, 0x18)[0]
                        tag += " (目标vt=0x%X idx=%d nameIdx=%d)" % (cvt, cidx, cname)
                print("    +0x%03X  q=0x%-14X f=(%.2f, %.2f) %s" % (off, v, f[0], f[1], tag))
        out.append(rec)

    if out:
        json.dump(out, open(os.path.join(LOGS, "self_obj.json"), "w"), indent=1)
        print("\n[self] 已存 logs\\self_obj.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
