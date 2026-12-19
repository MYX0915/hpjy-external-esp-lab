# -*- coding: utf-8 -*-
r"""
转向差分：在 POV 候选对象内部找"真正随视角变的字段"

做法（两个独立事实交叉，避免 docs\22 的循环论证）：
  1) 对候选对象读窗口 → 转鼠标（合成输入）→ 再读窗口
  2) 只保留 |Δ| > 阈值的 float，按"偏移"聚合
  3) 再做一次反向转动，确认同一个偏移能反向变回来

用法：
    python tools\pov_turn.py --hits logs\pov_a.json --win 0x1000
    python tools\pov_turn.py --hits logs\pov_a.json --dy 300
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

from tools.uobj_scan import batch_read, LOGS, get_driver     # noqa: E402


def snap(drv, objs, win):
    res = batch_read(drv, [(o, win) for o in objs], tmo=3.0)
    return [np.frombuffer(b, dtype=np.float32) if b and len(b) >= win else None for b in res]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hits", default=os.path.join(LOGS, "pov_a.json"))
    ap.add_argument("--win", type=lambda x: int(x, 0), default=0x1000)
    ap.add_argument("--dy", type=int, default=0)
    ap.add_argument("--dx", type=int, default=400)
    ap.add_argument("--th", type=float, default=0.4)
    args = ap.parse_args()

    hits = json.load(open(args.hits))
    objs = sorted({h["obj"] for h in hits})
    print("[turn] 候选对象 %d，窗口 0x%X" % (len(objs), args.win))

    drv = get_driver()
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus("和平精英模拟器高清版")

    a = snap(drv, objs, args.win)
    time.sleep(0.4)
    IS.mouse_move(args.dx, args.dy)
    time.sleep(0.6)
    b = snap(drv, objs, args.win)
    time.sleep(0.4)
    IS.mouse_move(-args.dx, -args.dy)
    time.sleep(0.6)
    c = snap(drv, objs, args.win)
    print("[turn] 已采集 前/转后/回中 三帧")
    np.savez_compressed(os.path.join(LOGS, "pov_frames.npz"),
                        obj=np.array(objs, dtype=np.uint64),
                        a=np.array([x if x is not None else np.zeros(args.win // 4, dtype=np.float32)
                                    for x in a], dtype=np.float32),
                        b=np.array([x if x is not None else np.zeros(args.win // 4, dtype=np.float32)
                                    for x in b], dtype=np.float32),
                        c=np.array([x if x is not None else np.zeros(args.win // 4, dtype=np.float32)
                                    for x in c], dtype=np.float32))
    print("[turn] 原始帧已存 logs\\pov_frames.npz")

    # 偏移聚合：同一偏移在多个对象上变化才算结构字段
    agg = {}
    detail = []
    for o, x, y, z in zip(objs, a, b, c):
        if x is None or y is None or z is None:
            continue
        m = min(len(x), len(y), len(z))
        x, y, z = x[:m], y[:m], z[:m]
        d1 = np.abs(y - x)
        d2 = np.abs(z - y)
        # 只保留"三帧都是有限小数"的槽：角度/浮点参数才有意义；
        # 指针类槽（被当成 float 会是 1e19~1e38 这种量级）全部排除
        small = (np.isfinite(x) & np.isfinite(y) & np.isfinite(z)
                 & (np.abs(x) < 1.0e4) & (np.abs(y) < 1.0e4) & (np.abs(z) < 1.0e4))
        both = small & (d1 > args.th) & (d2 > args.th)
        for i in np.nonzero(both)[0]:
            off = int(i) * 4
            agg.setdefault(off, []).append(o)
            detail.append({"obj": o, "off": off,
                           "f0": float(x[i]), "f1": float(y[i]), "f2": float(z[i]),
                           "d1": float(d1[i]), "d2": float(d2[i])})

    print("\n[turn] 双向都变的偏移（按命中对象数排序）：")
    for off, lst in sorted(agg.items(), key=lambda kv: -len(kv[1]))[:20]:
        print("    +0x%04X  对象 %d 个  例: %s" % (off, len(lst), ",".join("0x%X" % v for v in lst[:4])))

    # 三连值快照：看具体数值如何变（最容易辨认角度域）
    print("\n[turn] 明细（前 25 条）：")
    for d in sorted(detail, key=lambda t: -max(t["d1"], t["d2"]))[:25]:
        print("    obj=0x%-12X +0x%04X  %.4f → %.4f → %.4f  (Δ %.3f / %.3f)"
              % (d["obj"], d["off"], d["f0"], d["f1"], d["f2"], d["d1"], d["d2"]))

    json.dump(detail, open(os.path.join(LOGS, "pov_turn.json"), "w"), indent=1)
    print("\n[turn] 已存 logs\\pov_turn.json（%d 条）" % len(detail))
    return 0


if __name__ == "__main__":
    sys.exit(main())
