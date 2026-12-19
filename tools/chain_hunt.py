# -*- coding: utf-8 -*-
r"""
用 SDK 的**互指关系**锁定 Pawn / PlayerController / PlayerCameraManager

不需要类名，也不需要坐标，靠指针互指做双重验证（docs\22 教训：判据必须两个独立事实）：

    Pawn  +0x600  -> Controller      Controller +0x5D0 -> Pawn      （互指）
    Controller +0x658 -> CameraMgr   CameraMgr  +0x5C8 -> Controller（互指）
    CameraMgr +0x650 = POV.Location（3 float）
    CameraMgr +0x668 = POV.Rotation（3 float，度）
    CameraMgr +0x680 = POV.FOV
    Controller +0x5F8 = ControlRotation（3 float，度；应与相机 rot 接近）
    CameraMgr +0x5E0 = DefaultFOV（约 90）、+0x5F0 = DefaultAspectRatio（约 1.78）

用法：
    python tools\chain_hunt.py            # 全对象扫互指
    python tools\chain_hunt.py --verify   # 对命中的管理器做 POV 稳定性/转向验证
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from tools.uobj_scan import read_group, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

O_CTRL = 0x600      # FPawn::Controller
O_PAWN = 0x5D0      # FController::Pawn
O_MGR = 0x658       # FPlayerController::PlayerCameraManager
O_PCOWNER = 0x5C8   # FPlayerCameraManager::PCOwner
O_CROT = 0x5F8      # FController::ControlRotation
O_POV = 0x640       # CameraCache (FCameraCacheEntry)
P_POV_LOC = 0x650
P_POV_ROT = 0x668
P_POV_FOV = 0x680
O_DEF_FOV = 0x5E0
O_ASPECT = 0x5F0

PLAUSIBLE = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def q_at(b, off):
    return struct.unpack_from("<Q", b, off - 0)[0] if off + 8 <= len(b) else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()

    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs = [int(x) for x in z["obj"]]
    print("[chain] 候选对象 %d" % len(objs))

    # ---------- ① 收集 obj+0x600 / +0x658 ----------
    WIN, LN = 0x5C0, 0x100        # 0x5C0 ~ 0x6C0 覆盖 0x5C8/0x5D0/0x5E0/0x5F0/0x600/0x658
    res = []
    for i in range(0, len(objs), 128):
        part = objs[i:i + 128]
        res.extend(read_group(drv, [(o + WIN, LN) for o in part], tmo=3.0))
    q600, q658 = {}, {}
    for o, b in zip(objs, res):
        if not b or len(b) < LN:
            continue
        v6 = q_at(b, O_CTRL - WIN)
        if PLAUSIBLE(v6):
            q600[o] = v6
        v65 = q_at(b, O_MGR - WIN)
        if PLAUSIBLE(v65):
            q658[o] = v65
    print("[chain] obj+0x600 像指针 %d；obj+0x658 像指针 %d" % (len(q600), len(q658)))

    # ---------- ② 验证 Pawn<->Controller 互指 ----------
    pairs = sorted(q600.items())
    fwd = read_group(drv, [(t + O_PAWN, 8) for _, t in pairs], tmo=3.0)
    pawn_pc = []
    for (o, c), b in zip(pairs, fwd):
        if b and struct.unpack("<Q", b)[0] == o:
            pawn_pc.append((o, c))
    print("[chain] ★ Pawn<->Controller 互指 %d 对" % len(pawn_pc))
    for o, c in pawn_pc[:20]:
        print("    Pawn=0x%-12X Controller=0x%X" % (o, c))

    # ---------- ③ 验证 Controller<->CameraManager 互指 ----------
    pcs = sorted({c for _, c in pawn_pc} | set(q658.keys()))
    mgr_of = {}
    got = read_group(drv, [(c + O_MGR, 8) for c in pcs], tmo=3.0)
    cand = []
    for c, b in zip(pcs, got):
        if b:
            m = struct.unpack("<Q", b)[0]
            if PLAUSIBLE(m):
                cand.append((c, m))
    back = read_group(drv, [(m + O_PCOWNER, 8) for _, m in cand], tmo=3.0)
    pc_mgr = []
    for (c, m), b in zip(cand, back):
        if b and struct.unpack("<Q", b)[0] == c:
            pc_mgr.append((c, m))
    print("[chain] ★★ Controller<->CameraManager 互指 %d 对" % len(pc_mgr))
    for c, m in pc_mgr:
        pc2p = [(o, cc) for o, cc in pawn_pc if cc == c]
        print("    Controller=0x%-12X Manager=0x%-12X 配属 Pawn=%s"
              % (c, m, ",".join("0x%X" % o for o, _ in pc2p) or "无"))

    # ---------- ④ 读 POV ----------
    outs = []
    for c, m in pc_mgr:
        b = drv.read(m + O_POV, 0x80)
        cb = drv.read(c + O_CROT, 0x40)
        if not b:
            continue
        f = np.frombuffer(b, dtype=np.float32)
        loc = (float(f[0x10 // 4]), float(f[0x14 // 4]), float(f[0x18 // 4]))
        rot = (float(f[0x28 // 4]), float(f[0x2C // 4]), float(f[0x30 // 4]))
        fov = float(f[0x40 // 4])
        ts = float(f[0])
        crop = None
        if cb and len(cb) >= 12:
            cf = np.frombuffer(cb, dtype=np.float32)
            crop = (float(cf[0]), float(cf[1]), float(cf[2]))
        rec = {"pawn": [o for o, cc in pawn_pc if cc == c], "controller": c, "manager": m,
               "ts": ts, "loc": loc, "rot": rot, "fov": fov, "controlRot": crop}
        outs.append(rec)
        print("\n  Manager=0x%X" % m)
        print("    TimeStamp = %.3f" % ts)
        print("    POV.Loc   = (%.2f, %.2f, %.2f)" % loc)
        print("    POV.Rot   = (pitch %.3f, yaw %.3f, roll %.3f)" % rot)
        print("    POV.FOV   = %.3f" % fov)
        if crop:
            print("    CtrlRot   = (pitch %.3f, yaw %.3f, roll %.3f)  ← 应与 POV.Rot 接近" % crop)

    if outs:
        json.dump(outs, open(os.path.join(LOGS, "chain_hits.json"), "w"), indent=1)
        print("\n[chain] 已存 logs\\chain_hits.json")

    # ---------- ⑤ 可选：转向验证 ----------
    if args.verify and outs:
        rec = outs[0]
        m = rec["manager"]
        def snap(tag):
            b = drv.read(m + O_POV, 0x50)
            f = np.frombuffer(b, dtype=np.float32)
            return (float(f[0x28 // 4]), float(f[0x2C // 4]), float(f[0x40 // 4]))
        a0 = snap("before")
        print("\n[verify] 转视角前 POV rot/fov = %s" % (a0,))
        sys.path.insert(0, os.path.join(HERE, "tools"))
        import input_sim as IS
        IS.focus("和平精英模拟器高清版")
        time.sleep(0.3)
        IS.mouse_move(300, 0)
        time.sleep(0.5)
        a1 = snap("after")
        print("[verify] 转视角后 POV rot/fov = %s" % (a1,))
        d = max(abs(a1[0] - a0[0]), abs(a1[1] - a0[1]))
        print("[verify] %s" % ("★ yaw/pitch 确实随鼠标变化 → 这就是相机" if d > 0.5
                               else "✗ 没变化 → 不是活跃相机"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
