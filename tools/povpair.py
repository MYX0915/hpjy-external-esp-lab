# -*- coding: utf-8 -*-
r"""
"成对 POV"签名：用一个几乎不可能偶然成立的结构锁定相机管理器

依据（SDK 字段表）：
    FPlayerCameraManager::CameraCache           +0x640   FCameraCacheEntry (0x6B0)
    FPlayerCameraManager::LastFrameCameraCache  +0xCF0   同上
    ⇒ 两个 POV 结构**相距正好 0x6B0**，且内容高度相似（同一相机前后两帧）
    FCameraCacheEntry = { float TimeStamp; FMinimalViewInfo POV; }
    FMinimalViewInfo  = Location(+0x00) … Rotation(+0x18) … FOV(+0x30)   [相对 POV]

判据（三重，互相独立）：
    ① Location 为地图量级（|x|,|y| ∈ [1e4, 2e6]）
    ② Rotation 落在角度域：pitch∈(-89,89) yaw∈(-180,180) |roll|<1
    ③ FOV ∈ (30,130)，且**在 +0x6B0 处还有第二份 POV**，两处 Location 相差 < 500

用法：
    python tools\povpair.py --win 0x3800
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

PAIR = 0x6B0


def pov_mask(f: np.ndarray):
    """
    f: float32 视图。返回 (idx, 掩码)，idx 为 POV 起点（float 下标），
    掩码表示该位置满足 POV 特征。
    """
    n = f.size
    m = n - 20
    if m <= 0:
        return None, None
    lx, ly, lz = f[0:m], f[1:m + 1], f[2:m + 2]
    pit, yaw, rol = f[6:m + 6], f[7:m + 7], f[8:m + 8]
    fov = f[12:m + 12]
    ok = (np.isfinite(lx) & np.isfinite(ly) & np.isfinite(lz)
          & (np.abs(lx) > 1.0e4) & (np.abs(lx) < 2.0e6)
          & (np.abs(ly) > 1.0e4) & (np.abs(ly) < 2.0e6)
          & (lz > -5000.0) & (lz < 2.0e5)
          & (pit > -89.0) & (pit < 89.0)
          & (yaw > -180.0) & (yaw < 180.0)
          & (np.abs(rol) < 1.0)
          & (fov > 30.0) & (fov < 130.0))
    return np.arange(m), ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--win", type=lambda x: int(x, 0), default=0x3800)
    ap.add_argument("--tol", type=float, default=500.0)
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
    n = len(objs)
    print("[pair] 扫描 %d 个对象的前 0x%X 字节（找相距 0x%X 的成对 POV）"
          % (n, args.win, PAIR))

    pair_f = PAIR // 4
    hits = []
    done = 0
    B = 64
    for i in range(0, n, B):
        part = objs[i:i + B]
        res = batch_read(drv, [(o, args.win) for o in part], tmo=4.0)
        for o, b in zip(part, res):
            if not b or len(b) < args.win:
                continue
            f = np.frombuffer(b, dtype=np.float32)
            idx, ok = pov_mask(f)
            if ok is None or not ok.any():
                continue
            for k in np.nonzero(ok)[0]:
                k2 = int(k) + pair_f
                if k2 >= ok.size:
                    continue
                if not ok[k2]:
                    continue
                d = max(abs(float(f[k]) - float(f[k2])), abs(float(f[k + 1]) - float(f[k2 + 1])))
                if d > args.tol:
                    continue
                hits.append({"obj": o, "cls": clsmap.get(o, 0), "pov_off": int(k) * 4,
                             "loc": (float(f[k]), float(f[k + 1]), float(f[k + 2])),
                             "rot": (float(f[k + 6]), float(f[k + 7]), float(f[k + 8])),
                             "fov": float(f[k + 12]), "pair_d": d})
        done += len(part)
        if done % 5120 == 0:
            print("    %d/%d 命中 %d" % (done, n, len(hits)), flush=True)

    print("\n[pair] ★ 成对 POV 命中 %d" % len(hits))
    for h in hits[:30]:
        print("    obj=0x%-12X cls=0x%-10X pov@+0x%04X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f pairΔ=%.1f"
              % (h["obj"], h["cls"], h["pov_off"], *h["loc"], *h["rot"], h["fov"], h["pair_d"]))
    if hits:
        json.dump(hits, open(os.path.join(LOGS, "pov_pair.json"), "w"), indent=1)
        print("\n[pair] 已存 logs\\pov_pair.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
