# -*- coding: utf-8 -*-
r"""
按任意偏移对全对象表做"走动差分"：自动判定该偏移是不是世界坐标

为什么需要它：
  这版引擎里 FSceneComponent::ComponentToWorld 的 +0x1F0 在 CDO 上是单位变换，
  但在活体组件上上一局实测 **平移出现在 +0x1B0**（走动时变成地图量级新值）。
  与其猜偏移，不如把 12 字节读完、走两步、看谁在变。

用法：
    python tools\off_move.py --off 0x1B0 --walk 1500
    python tools\off_move.py --off 0x1F0         # 对照
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402


def load_objs():
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        return [o for o, _ in keep], dict(keep)
    return objs, dict(zip(objs, clss))


def sample(drv, objs, off):
    res = batch_read(drv, [(o + off, 12) for o in objs], tmo=3.0)
    out = {}
    for o, b in zip(objs, res):
        if not b or len(b) < 12:
            continue
        f = struct.unpack("<3f", b)
        if not (np.isfinite(f[0]) and np.isfinite(f[1]) and np.isfinite(f[2])):
            continue
        out[o] = f
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--off", type=lambda x: int(x, 0), default=0x1B0)
    ap.add_argument("--walk", type=int, default=1500)
    ap.add_argument("--min-d", type=float, default=50.0)
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--no-walk", action="store_true")
    args = ap.parse_args()

    drv = get_driver()
    objs, clsmap = load_objs()
    print("[off] 对象 %d，偏移 +0x%X" % (len(objs), args.off))

    a = sample(drv, objs, args.off)
    finite = {o: v for o, v in a.items()}
    mapish = {o: v for o, v in finite.items()
              if 500.0 < abs(v[0]) < 3.0e6 and 500.0 < abs(v[1]) < 3.0e6
              and -20000.0 < v[2] < 200000.0}
    print("[off] 读到有限三元组 %d；地图量级 %d" % (len(finite), len(mapish)))
    for o, v in list(mapish.items())[:8]:
        print("    obj=0x%-12X cls=0x%-10X (%.1f, %.1f, %.1f)"
              % (o, clsmap.get(o, 0), v[0], v[1], v[2]))

    if args.no_walk:
        return 0

    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus("和平精英模拟器高清版")
    time.sleep(0.3)
    IS.key(0x57)
    time.sleep(args.walk / 1000.0)
    IS.key(0x57, up=True)
    time.sleep(0.5)
    print("[off] 已走动 %d ms" % args.walk)

    b = sample(drv, objs, args.off)
    moved = []
    for o, v in b.items():
        q = a.get(o)
        if not q:
            continue
        d = max(abs(v[i] - q[i]) for i in range(3))
        if d >= args.min_d and abs(v[0]) + abs(v[1]) > 1000.0:
            moved.append((o, q, v, d))
    moved.sort(key=lambda t: -t[3])
    print("\n[off] 位移 >= %.0f 且为地图量级：%d 个" % (args.min_d, len(moved)))
    for o, q, v, d in moved[:args.top]:
        print("    obj=0x%-12X cls=0x%-10X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f) Δ=%.1f"
              % (o, clsmap.get(o, 0), q[0], q[1], q[2], v[0], v[1], v[2], d))
    json.dump([{"obj": o, "cls": clsmap.get(o), "old": q, "new": v, "d": d}
               for o, q, v, d in moved],
              open(os.path.join(LOGS, "off_moved.json"), "w"), indent=1)
    print("\n[off] 已存 logs\\off_moved.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
