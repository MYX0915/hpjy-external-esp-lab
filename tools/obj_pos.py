# -*- coding: utf-8 -*-
r"""
对象表级位置快照：直接对 574k 个 UObject 读 ComponentToWorld 平移做差分

为什么不用 ftdiff：scanf4 命中的大量是渲染线程的临时 FTransform 副本，
在训练场里会抓到 11 个同值的 UI/画面副本，坐标不可信（本轮已复现）。

这里只读对象表里的对象自身：
    FSceneComponent::ComponentToWorld +0x1F0 → Translation(3 float)
再按"地图坐标量级"过滤，两帧差分 → 走动的那批对象就是我方 Pawn（及相关组件）。

用法：
    python tools\obj_pos.py snap              # 一帧（约 70~90 秒）
    # 走两步
    python tools\obj_pos.py diff              # 再一帧并给出位移榜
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

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

O_C2W = 0x1F0
SNAP = os.path.join(LOGS, "obj_pos.npz")


def read_positions(drv, objs, tag=""):
    res = batch_read(drv, [(o + O_C2W, 12) for o in objs], tmo=3.0)
    out = {}
    n_ok = 0
    for o, b in zip(objs, res):
        if not b or len(b) < 12:
            continue
        x, y, z = struct.unpack("<3f", b)
        if not (np.isfinite(x) and np.isfinite(y) and np.isfinite(z)):
            continue
        # 地图坐标量级过滤（本站实测：十万到百万级，z 在千米内）
        if not (500.0 < abs(x) < 3.0e6 and 500.0 < abs(y) < 3.0e6):
            continue
        if not (-20000.0 < z < 200000.0):
            continue
        n_ok += 1
        out[o] = (x, y, z)
    print("[pos] %s 读出坐标量级对象 %d / %d" % (tag, n_ok, len(objs)))
    return out


def load_objs():
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        return [o for o, _ in keep], dict(keep)
    return objs, dict(zip(objs, clss))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "list"])
    ap.add_argument("--min-d", type=float, default=5.0)
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    drv = get_driver()
    objs, clsmap = load_objs()
    print("[pos] 对象 %d" % len(objs))

    if args.cmd == "snap":
        cur = read_positions(drv, objs, "snap")
        np.savez_compressed(SNAP, obj=np.array(list(cur.keys()), dtype=np.uint64),
                            pos=np.array(list(cur.values()), dtype=np.float64))
        print("[pos] 已存 %s（%d 个）" % (SNAP, len(cur)))
        return 0

    if not os.path.exists(SNAP):
        sys.exit("先 snap")
    z = np.load(SNAP)
    old = {int(o): tuple(p) for o, p in zip(z["obj"], z["pos"])}
    print("[pos] 上次快照 %d 个" % len(old))

    if args.cmd == "list":
        items = sorted(old.items(), key=lambda kv: -(abs(kv[1][0]) + abs(kv[1][1])))
        for o, p in items[:args.top]:
            print("    0x%-12X (%.1f, %.1f, %.1f)" % (o, p[0], p[1], p[2]))
        return 0

    cur = read_positions(drv, objs, "diff")
    moved = []
    for o, p in cur.items():
        q = old.get(o)
        if not q:
            continue
        d = max(abs(p[0] - q[0]), abs(p[1] - q[1]), abs(p[2] - q[2]))
        if d >= args.min_d:
            moved.append((o, q, p, d))
    moved.sort(key=lambda t: -t[3])
    print("\n[pos] 位移 >= %.0f 的对象：%d 个" % (args.min_d, len(moved)))
    for o, q, p, d in moved[:args.top]:
        print("    0x%-12X cls=0x%-10X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f)  Δmax=%.1f"
              % (o, clsmap.get(o, 0), q[0], q[1], q[2], p[0], p[1], p[2], d))
    json.dump([{"obj": o, "cls": clsmap.get(o), "old": q, "new": p, "d": d}
               for o, q, p, d in moved[:200]],
              open(os.path.join(LOGS, "obj_pos_moved.json"), "w"), indent=1)
    print("\n[pos] 已存 logs\\obj_pos_moved.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
