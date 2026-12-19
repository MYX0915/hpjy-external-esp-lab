# -*- coding: utf-8 -*-
r"""
在"结构合格的角色对象"集合里走 Controller → CameraManager → POV

为什么要限定集合：
  全表 616k 对象里 99% 是元对象，全表差分只会得到噪声（本轮 turn3 实测 6.6 万条可逆命中，全是哨兵/常量）。
  先用**结构判据**把集合缩到 5,294 个角色类对象（FCharacter 的
  Mesh/CharacterMovement/CapsuleComponent 三连指针全部指向真对象），
  再在这一小撮里走 +0x600（Pawn::Controller）→ +0x658（PlayerCameraManager）。

输出：每个候选的 pawn / controller / manager / 世界坐标 / POV（若可读）

用法：
    python tools\pawn_chain.py
    python tools\pawn_chain.py --pov      # 额外读 manager+0x640 区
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
O_PAWN = 0x5D0
O_MGR = 0x658
O_PCOWNER = 0x5C8
O_ROOT = 0x268
O_C2W = 0x1F0

PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pov", action="store_true")
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        objs = [o for o, _ in keep]
        clss = [c for _, c in keep]
    clsmap = dict(zip(objs, clss))
    outset = set(objs)
    print("[pc] 真对象 %d" % len(objs))

    # ① 结构判据：FCharacter 三连指针
    res = batch_read(drv, [(o + O_MESH, 0x18) for o in objs], tmo=3.0)
    chars = []
    for o, b in zip(objs, res):
        if not b or len(b) < 0x18:
            continue
        m, mv, cap = struct.unpack("<3Q", b)
        if m in outset and mv in outset and cap in outset:
            chars.append(o)
    print("[pc] 结构合格角色对象 %d" % len(chars))

    # ② 读 +0x600（Pawn::Controller）与 +0x268（RootComponent）
    res2 = batch_read(drv, [(o, 0x608) for o in chars], tmo=3.0)
    pawns = []
    for o, b in zip(chars, res2):
        if not b or len(b) < 0x608:
            continue
        ctrl, = struct.unpack_from("<Q", b, O_CTRL)
        root, = struct.unpack_from("<Q", b, O_ROOT)
        if ctrl in outset:
            pawns.append((o, ctrl, root if PLAUS(root) else 0))
    print("[pc] ★ +0x600 指向真对象（活体 Pawn 候选）%d" % len(pawns))

    # ③ Controller +0x658 → CameraManager，并回读 +0x5D0 做互指
    ctrls = sorted({c for _, c, _ in pawns})
    res3 = batch_read(drv, [(c + 0x658 + 8, 8) for c in ctrls], tmo=3.0)
    # 上面只读到 +0x660；分开读更清晰
    res3 = batch_read(drv, [(c + O_MGR, 8) for c in ctrls], tmo=3.0)
    mgr_of = {}
    for c, b in zip(ctrls, res3):
        if b:
            m, = struct.unpack("<Q", b)
            if PLAUS(m):
                mgr_of[c] = m
    res4 = batch_read(drv, [(c + O_PAWN, 8) for c in ctrls], tmo=3.0)
    back_of = {}
    for c, b in zip(ctrls, res4):
        if b:
            back_of[c] = struct.unpack("<Q", b)[0]
    res5 = batch_read(drv, [(m + O_PCOWNER, 8) for m in mgr_of.values()], tmo=3.0)
    mgrback = {}
    for (c, m), b in zip(mgr_of.items(), res5):
        if b:
            mgrback[m] = struct.unpack("<Q", b)[0]

    print("\n[pc] 逐条验证（★ = Pawn↔Controller↔Manager 三方互指成立）")
    good = []
    for o, c, root in pawns[:args.top]:
        m = mgr_of.get(c, 0)
        ok1 = back_of.get(c, 0) == o
        ok2 = bool(m) and mgrback.get(m, 0) == c
        mark = "★" if (ok1 and ok2) else " "
        print("  %s pawn=0x%-12X cls=0x%-10X ctrl=0x%-12X mgr=0x%-12X  ctrl->pawn=%s  mgr->ctrl=%s"
              % (mark, o, clsmap.get(o, 0), c, m,
                 ("0x%X" % back_of.get(c, 0)) if back_of.get(c) else "-",
                 ("0x%X" % mgrback.get(m, 0)) if mgrback.get(m) else "-"))
        if ok1 and ok2:
            good.append((o, c, m, root))

    # ④ POV
    if args.pov and good:
        print("\n[pc] POV（manager+0x640 起 0x80 字节）：")
        for o, c, m, root in good:
            b = drv.read(m + 0x640, 0x80)
            if not b:
                print("    mgr=0x%X 读失败" % m)
                continue
            f = np.frombuffer(b, dtype=np.float32)
            print("    mgr=0x%-12X ts=%.2f loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
                  % (m, f[0], f[4], f[5], f[6], f[10], f[11], f[12], f[16]))

    # ⑤ 位置
    roots = [(o, r) for o, c, m, r in good if r]
    if roots:
        res6 = batch_read(drv, [(r + O_C2W, 0x28) for _, r in roots], tmo=3.0)
        print("\n[pc] RootComponent->ComponentToWorld(+0x1F0)：")
        for (o, r), b in zip(roots, res6):
            if not b or len(b) < 0x28:
                print("    pawn=0x%-12X root=0x%-12X 读失败" % (o, r))
                continue
            f = np.frombuffer(b, dtype=np.float32)
            print("    pawn=0x%-12X root=0x%-12X trans=(%.1f,%.1f,%.1f) quat=(%.3f,%.3f,%.3f,%.3f) scale=(%.2f,%.2f,%.2f)"
                  % (o, r, f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]))

    if good:
        json.dump([{"pawn": o, "ctrl": c, "mgr": m, "root": r} for o, c, m, r in good],
                  open(os.path.join(LOGS, "pawn_chain.json"), "w"), indent=1)
        print("\n[pc] 已存 logs\\pawn_chain.json（%d 条三方互指）" % len(good))
    return 0


if __name__ == "__main__":
    sys.exit(main())
