# -*- coding: utf-8 -*-
r"""
世界内 Actor 枚举器（按 RootComponent 的 FTransform 判定"在场景里"）

背景（本轮实测）：
  · UObject 表里绝大多数是元对象（UClass/UFunction/UProperty）；
    按类指针查 STExtraPlayerCharacter 只得到 1 个实例，且它是 **CDO**（变换全 0）。
  · 真正在场景里的 Actor 要通过 AActor::RootComponent(+0x268)
    → FSceneComponent::ComponentToWorld(+0x1F0) 的 FTransform 判定：
        Translation 为地图量级（|x|,|y| 十万级），Quat 归一 ≈1，Scale ≈1。
    CDO 的 ComponentToWorld 是单位变换 (0,0,0)+(0,0,0,1)→ 自然被排除。

子命令：
    snap    枚举当前世界内 Actor → logs\world_actors.npz
    list    只列出（不落盘）
    diff    与上次快照比较，报"会动"的 Actor（走动后跑）
    probe   对指定 actor 打印 +0x5C0~0x6C0（找 Controller/CameraManager）

用法：
    python tools\world_actors.py snap
    # 走动
    python tools\world_actors.py diff
    python tools\world_actors.py probe --actor 0x1234560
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

O_ROOT = 0x268
O_C2W = 0x1F0
FT_LEN = 0x28
SNAP = os.path.join(LOGS, "world_actors.npz")

PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def load_objects():
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        return [o for o, _ in keep], dict(keep)
    return objs, dict(zip(objs, clss))


def enumerate_actors(drv, objs, verbose=True):
    res = batch_read(drv, [(o + O_ROOT, 8) for o in objs], tmo=3.0)
    pairs = []
    for o, b in zip(objs, res):
        if not b:
            continue
        v, = struct.unpack("<Q", b)
        if PLAUS(v):
            pairs.append((o, v))
    if verbose:
        print("[world] RootComponent 像指针：%d / %d" % (len(pairs), len(objs)))
    res2 = batch_read(drv, [(r + O_C2W, FT_LEN) for _, r in pairs], tmo=3.0)
    out = []
    n_unit = n_bad = 0
    for (o, r), b in zip(pairs, res2):
        if not b or len(b) < FT_LEN:
            continue
        f = np.frombuffer(b, dtype=np.float32)
        if not np.all(np.isfinite(f)):
            n_bad += 1
            continue
        x, y, z = float(f[0]), float(f[1]), float(f[2])
        qn = float(np.sqrt((f[3:7] ** 2).sum()))
        sn = float(np.abs(f[7:10] - 1.0).max())
        if not (500.0 < abs(x) < 3.0e6 and 500.0 < abs(y) < 3.0e6):
            continue
        if not (-20000.0 < z < 200000.0):
            continue
        if not (0.9 < qn < 1.1) or sn > 0.05:
            n_unit += 1        # 常见于"单位变换"的 CDO 或非场景组件
            continue
        out.append({"actor": o, "root": r, "pos": (x, y, z),
                    "quat": tuple(float(v) for v in f[3:7]),
                    "scale": tuple(float(v) for v in f[7:10])})
    if verbose:
        print("[world] ★ 世界内 Actor：%d（单位变换/非场景 %d，非有限 %d）"
              % (len(out), n_unit, n_bad))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "list", "probe"])
    ap.add_argument("--actor", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--min-d", type=float, default=2.0)
    ap.add_argument("--top", type=int, default=30)
    args = ap.parse_args()

    drv = get_driver()
    objs, clsmap = load_objects()
    print("[world] 对象表 %d" % len(objs))

    if args.cmd == "probe":
        a = args.actor
        if not a:
            sys.exit("需要 --actor 0x...")
        b = drv.read(a + 0x580, 0x150)
        if not b:
            sys.exit("读失败")
        for off in range(0x580, 0x6D0, 8):
            i = off - 0x580
            if i + 8 > len(b):
                break
            q, = struct.unpack_from("<Q", b, i)
            f = struct.unpack_from("<2f", b, i)
            tag = ""
            if PLAUS(q):
                tag = "ptr=0x%X" % q
                if q in clsmap:
                    tag += " (对象, class=0x%X)" % clsmap[q]
            print("    +0x%03X  0x%-14X  (%.2f, %.2f)  %s" % (off, q, f[0], f[1], tag))
        return 0

    actors = enumerate_actors(drv, objs)
    for a in actors[:args.top]:
        print("    actor=0x%-12X root=0x%-12X cls=0x%-10X (%.1f, %.1f, %.1f)"
              % (a["actor"], a["root"], clsmap.get(a["actor"], 0), *a["pos"]))

    if args.cmd == "snap":
        np.savez_compressed(SNAP,
                            actor=np.array([a["actor"] for a in actors], dtype=np.uint64),
                            root=np.array([a["root"] for a in actors], dtype=np.uint64),
                            pos=np.array([a["pos"] for a in actors], dtype=np.float64))
        print("[world] 已存 %s（%d 个）" % (SNAP, len(actors)))
        return 0

    if args.cmd == "diff":
        if not os.path.exists(SNAP):
            sys.exit("先 snap")
        z = np.load(SNAP)
        old = {int(a): tuple(p) for a, p in zip(z["actor"], z["pos"])}
        print("[world] 上次快照 %d 个" % len(old))
        moved = []
        for a in actors:
            q = old.get(a["actor"])
            if not q:
                continue
            d = max(abs(a["pos"][i] - q[i]) for i in range(3))
            if d >= args.min_d:
                moved.append((a["actor"], q, a["pos"], d))
        moved.sort(key=lambda t: -t[3])
        print("\n[world] 位移 >= %.1f 的 Actor：%d 个" % (args.min_d, len(moved)))
        for o, q, p, d in moved[:args.top]:
            print("    actor=0x%-12X cls=0x%-10X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f) Δ=%.1f"
                  % (o, clsmap.get(o, 0), q[0], q[1], q[2], p[0], p[1], p[2], d))
        json.dump([{"actor": o, "cls": clsmap.get(o), "old": q, "new": p, "d": d}
                   for o, q, p, d in moved],
                  open(os.path.join(LOGS, "world_moved.json"), "w"), indent=1)
        print("\n[world] 已存 logs\\world_moved.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
