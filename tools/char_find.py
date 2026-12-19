# -*- coding: utf-8 -*-
r"""
按 SDK 的 FCharacter 字段结构找"角色对象"，不依赖类名、不依赖坐标

SDK（offsets_key / Class.cpp 核实）：
    FCharacter::Mesh                +0x650  (FSkeletalMeshComponent*)
    FCharacter::CharacterMovement   +0x658  (FCharacterMovementComponent*)
    FCharacter::CapsuleComponent    +0x660  (FCapsuleComponent*)
    FCharacter::CrouchedEyeHeight   +0x718
    FPawn::Controller               +0x600
    FActor::RootComponent           +0x268
    FSceneComponent::ComponentToWorld +0x1F0  (Translation +0)

判据：三连指针**全部指向对象表里的真对象**，且 Capsule 的 ComponentToWorld
     落在天文坐标量级（地图）——两个独立事实，避免 docs\22 的循环论证。

用法：
    python tools\char_find.py            # 列出候选角色
    python tools\char_find.py --pos      # 同时打印每个角色的世界坐标
    python tools\char_find.py --snap     # 存坐标快照 logs\char_pos.npz
    python tools\char_find.py --diff     # 与快照比较，报位移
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

O_MESH, O_MOVE, O_CAP = 0x650, 0x658, 0x660
O_CTRL = 0x600
O_ROOT = 0x268
O_C2W = 0x1F0
SNAP = os.path.join(LOGS, "char_pos.npz")

PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def load():
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    good = None
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        objs = [o for o, _ in keep]
        clss = [c for _, c in keep]
    return objs, clss, good


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", action="store_true")
    ap.add_argument("--snap", action="store_true")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--top", type=int, default=60)
    args = ap.parse_args()

    drv = get_driver()
    objs, clss, good = load()
    outset = set(objs)
    print("[char] 真对象 %d" % len(objs))

    # ① 三连指针：+0x650/+0x658/+0x660
    res = batch_read(drv, [(o + O_MESH, 0x18) for o in objs], tmo=3.0)
    cand = []
    for o, b in zip(objs, res):
        if not b or len(b) < 0x18:
            continue
        m, mv, cap = struct.unpack("<3Q", b)
        if m in outset and mv in outset and cap in outset:
            cand.append((o, m, mv, cap))
    print("[char] ★ 三连指针全指向真对象：%d 个" % len(cand))
    if not cand:
        print("[char] 说明 FCharacter 偏移与本版本不符，或对象表缺组件对象")
        return 1

    # ② 顺带看 Pawn::Controller / Actor::RootComponent 是否也成立
    res2 = batch_read(drv, [(o, 0x608) for o, _, _, _ in cand], tmo=3.0)
    ok_ctrl = ok_root = 0
    keep = []
    for (o, m, mv, cap), b in zip(cand, res2):
        if not b or len(b) < 0x270:
            continue
        ctrl, = struct.unpack_from("<Q", b, O_CTRL)
        root, = struct.unpack_from("<Q", b, O_ROOT)
        c1 = ctrl in outset
        c2 = root in outset
        ok_ctrl += c1
        ok_root += c2
        if c1 and c2:
            keep.append((o, m, mv, cap, ctrl, root))
    print("[char]   其中 +0x600 也指向真对象 %d；+0x268 也指向真对象 %d；两者都成立 %d"
          % (ok_ctrl, ok_root, len(keep)))

    # ③ Capsule 的 ComponentToWorld → 世界坐标
    res3 = batch_read(drv, [(cap + O_C2W, 12) for _, _, _, cap, _, _ in keep], tmo=3.0)
    rows = []
    nzero = nbad = 0
    for (o, m, mv, cap, ctrl, root), b in zip(keep, res3):
        if not b or len(b) < 12:
            continue
        x, y, z = struct.unpack("<3f", b)
        if not all(np.isfinite([x, y, z])):
            nbad += 1
            continue
        if abs(x) + abs(y) < 1000.0:
            nzero += 1        # 变换为原点 → 类默认对象(CDO)，不是场景实例
            continue
        rows.append({"obj": o, "cap": cap, "pos": (x, y, z),
                     "mesh": m, "move": mv, "ctrl": ctrl, "root": root})
    print("[char] 坐标为零(CDO) %d / 非有限 %d / ★ 场景内真实例 %d" % (nzero, nbad, len(rows)))
    for r in rows[:args.top]:
        print("    obj=0x%-12X cap=0x%-12X ctrl=0x%-12X (%.1f, %.1f, %.1f)"
              % (r["obj"], r["cap"], r["ctrl"], r["pos"][0], r["pos"][1], r["pos"][2]))

    if args.snap:
        np.savez_compressed(SNAP,
                            obj=np.array([r["obj"] for r in rows], dtype=np.uint64),
                            pos=np.array([r["pos"] for r in rows], dtype=np.float64))
        print("[char] 已存 %s（%d 个）" % (SNAP, len(rows)))
        return 0

    if args.diff:
        if not os.path.exists(SNAP):
            sys.exit("先 --snap")
        z = np.load(SNAP)
        old = {int(o): tuple(p) for o, p in zip(z["obj"], z["pos"])}
        print("[char] 上次快照 %d 个" % len(old))
        moved = []
        for r in rows:
            q = old.get(r["obj"])
            if not q:
                continue
            d = max(abs(r["pos"][0] - q[0]), abs(r["pos"][1] - q[1]), abs(r["pos"][2] - q[2]))
            if d > 1.0:
                moved.append((r["obj"], q, r["pos"], d))
        moved.sort(key=lambda t: -t[3])
        print("\n[char] 位移：%d 个" % len(moved))
        for o, q, p, d in moved[:args.top]:
            print("    0x%-12X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f)  Δ=%.1f"
                  % (o, q[0], q[1], q[2], p[0], p[1], p[2], d))
        json.dump([{"obj": o, "old": q, "new": p, "d": d} for o, q, p, d in moved],
                  open(os.path.join(LOGS, "char_moved.json"), "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
