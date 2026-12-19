# -*- coding: utf-8 -*-
r"""
三帧可逆性判据：全对象表找"真正跟视角绑定"的字段

原理（针对 docs\22 的教训：临时缓冲会让"转视角差分"抓到噪声）：
   转右 → 读 → 转回 → 读
   真正的角度字段满足  a → b → a（可逆），且 |a| 是小数（角度域 ±180）
   内存复用 / 池化缓冲只会 a → b → c，不会精确回到 a

用法：
    python tools\turn3.py --win 0x800 --dx 400
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402


def snap(drv, objs, win):
    res = batch_read(drv, [(o, win) for o in objs], tmo=4.0)
    return [b if b and len(b) >= win else None for b in res]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--win", type=lambda x: int(x, 0), default=0x800)
    ap.add_argument("--dx", type=int, default=400)
    ap.add_argument("--th", type=float, default=0.5)
    ap.add_argument("--lim", type=float, default=1.0e5)
    ap.add_argument("--top", type=int, default=20)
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
    print("[t3] 对象 %d，窗口 0x%X，鼠标 %+d px" % (len(objs), args.win, args.dx))

    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus("和平精英模拟器高清版")
    time.sleep(0.3)

    a = snap(drv, objs, args.win)
    IS.mouse_move(args.dx, 0)
    time.sleep(0.6)
    b = snap(drv, objs, args.win)
    IS.mouse_move(-args.dx, 0)
    time.sleep(0.6)
    c = snap(drv, objs, args.win)
    print("[t3] 三帧采集完成")

    hits = []
    nfloat = args.win // 4
    for o, xb, yb, zb in zip(objs, a, b, c):
        if xb is None or yb is None or zb is None:
            continue
        x = np.frombuffer(xb, dtype=np.float32)
        y = np.frombuffer(yb, dtype=np.float32)
        zz = np.frombuffer(zb, dtype=np.float32)
        fin = np.isfinite(x) & np.isfinite(y) & np.isfinite(zz)
        small = fin & (np.abs(x) < args.lim) & (np.abs(y) < args.lim) & (np.abs(zz) < args.lim)
        d1 = np.abs(y - x)
        d2 = np.abs(zz - y)
        back = np.abs(zz - x)
        m = small & (d1 > args.th) & (d2 > args.th) & (back < args.th * 0.5)
        for i in np.nonzero(m)[0]:
            hits.append({"obj": o, "cls": clsmap.get(o, 0), "off": int(i) * 4,
                         "v": (float(x[i]), float(y[i]), float(zz[i])),
                         "d1": float(d1[i]), "d2": float(d2[i])})
    print("[t3] ★ 可逆变化槽：%d" % len(hits))
    hits.sort(key=lambda h: -min(h["d1"], h["d2"]))
    for h in hits[:args.top]:
        print("    obj=0x%-12X cls=0x%-10X +0x%04X  %.3f → %.3f → %.3f  (Δ %.2f / %.2f)"
              % (h["obj"], h["cls"], h["off"], h["v"][0], h["v"][1], h["v"][2], h["d1"], h["d2"]))
        # 打印邻域，便于辨认"rot 三元组"还是噪声
        nb = drv.read(h["obj"] + h["off"] - 0x20, 0x50)
        if nb:
            vals = np.frombuffer(nb, dtype=np.float32)
            print("        邻域: " + " ".join("%.2f" % v for v in vals))
    json.dump(hits, open(os.path.join(LOGS, "turn3.json"), "w"), indent=1)
    print("\n[t3] 已存 logs\\turn3.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
