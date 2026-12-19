# -*- coding: utf-8 -*-
r"""
用 SDK 链路验证相机（快速版）

链路（sdk/offsets_key.md）：
    Pawn +0x600 → Controller
    Controller +0x658 → PlayerCameraManager
    Manager +0x650 → POV.Location（CameraCache 0x640 + POV 0x10）
             +0x668 → POV.Rotation
             +0x680 → POV.FOV

快速定位"我方 Pawn"：
    我方坐标所在的普通结构有指针指向它（ptrin），
    从这些槽往回找到对象头，再对每个对象试上面三跳链，
    最后用"POV.Location ≈ 我方坐标"确认。

用法：
    python tools\verify_cam.py --pos 428841.0,693212.7,365.1 --addr 0x296312E0
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
PTRIN = os.path.join(PD, "sc_scanptrin.txt")

OFF_CTRL = 0x0600
OFF_CAM = 0x0658
OFF_LOC = 0x0650
OFF_ROT = 0x0668
OFF_FOV = 0x0680


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--addr", required=True, help="我方坐标某个副本的地址（ftdiff 输出）")
    ap.add_argument("--span", type=lambda s: int(s, 0), default=0x4000)
    ap.add_argument("--tol", type=float, default=900.0)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    A = int(args.addr, 0)
    lo_t, hi_t = A - args.span, A + args.span

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    img = (base, base + info.size_of_image)

    def in_img(x):
        return img[0] <= x < img[1]

    # ① ptrin：谁指向我方坐标附近
    txt = ""
    for lo, hi in ((0x100000000, 0x200000000), (0x02000000, 0x40000000)):
        if os.path.exists(PTRIN):
            os.remove(PTRIN)
        import time
        t0 = time.time()
        drv.cmd("ptrin 0x%X 0x%X 0x%X 0x%X" % (lo_t, hi_t, lo, hi), wait=None, timeout=20)
        while time.time() - t0 < 200 and not os.path.exists(PTRIN):
            time.sleep(0.25)
        if os.path.exists(PTRIN):
            txt += open(PTRIN, "rb").read().decode("utf-8", "replace")
    slots = sorted({int(m, 16) for m in re.findall(r"slot=0x([0-9A-Fa-f]+)", txt)})
    print("[cam] 指向我方坐标附近的槽位 %d 个" % len(slots))
    if not slots:
        sys.exit("ptrin 无命中")

    # ② 槽位 → 对象头
    objs = {}
    for s in slots:
        lo = max(0x10000, s - 0x4000)
        b = drv.read_batch([(lo, s - lo)], timeout=0.6)[0]
        if not b:
            continue
        for i in range(len(b) - 0x28, -8, -8):
            v, = struct.unpack_from("<Q", b, i)
            if in_img(v) and v % 8 == 0:
                objs.setdefault(lo + i, s)
                break
    print("[cam] 反推到对象头 %d 个" % len(objs))

    # ③ 三跳链 + 位置校验
    hits = []
    for o in objs:
        ch = drv.read_batch([(o + OFF_CTRL, 8)], timeout=0.5)[0]
        if not ch:
            continue
        ctrl, = struct.unpack("<Q", ch)
        if not (0x10000 < ctrl < 0x7FFF_FFFF_FFFF):
            continue
        cm = drv.read_batch([(int(ctrl) + OFF_CAM, 8)], timeout=0.5)[0]
        if not cm:
            continue
        mgr, = struct.unpack("<Q", cm)
        if not (0x10000 < mgr < 0x7FFF_FFFF_FFFF):
            continue
        t = drv.read_batch([(int(mgr) + OFF_LOC, 0x38)], timeout=0.5)[0]
        if not t or len(t) < 0x38:
            continue
        f = [float(x) for x in np.frombuffer(t, dtype=np.float32)]
        if not all(math.isfinite(x) for x in f):
            continue
        loc = f[0:3]
        if abs(loc[0] - px) > args.tol or abs(loc[1] - py) > args.tol:
            print("    obj=0x%X ctrl=0x%X mgr=0x%X  loc=(%.0f,%.0f,%.0f)  ← 不匹配"
                  % (o, ctrl, mgr, loc[0], loc[1], loc[2]))
            continue
        info_h = {"obj": o, "ctrl": int(ctrl), "mgr": int(mgr),
                  "loc": loc, "rot": f[6:9], "fov": f[12]}
        print("[cam] ★ obj=0x%X ctrl=0x%X mgr=0x%X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
              % (o, ctrl, mgr, loc[0], loc[1], loc[2], f[6], f[7], f[8], f[12]), flush=True)
        hits.append(info_h)

    print("[cam] 命中 %d" % len(hits))
    if hits:
        json.dump(hits, open(os.path.join(HERE, "logs", "cam_verified.json"), "w"), indent=2)
        print("[cam] 已存 logs\\cam_verified.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
