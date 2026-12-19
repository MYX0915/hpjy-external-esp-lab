# -*- coding: utf-8 -*-
r"""
移动差分：不打任何偏移假设，直接找出"我一走动就变"的对象与字段

对象集合来自结构判据（FCharacter 的 Mesh/Movement/Capsule 三连指针），
而不是猜偏移。对这批对象 + 它们的组件，读整段 0x600 字节两帧对比：
  · 合成输入按 W 走动
  · 只有"会动的实体"才会在某些偏移上变化 → 那批对象就是我方 Pawn 侧的东西
  · 变化偏移的**连续三/四个 float** 就是位置（平移）

用法：
    python tools\move_diff.py            # 一帧 → 走动 → 一帧 → 报告
    python tools\move_diff.py --walk 1200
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

WIN = 0x600


def snapshot(drv, targets, win):
    res = batch_read(drv, [(t, win) for t in targets], tmo=3.0)
    return [b if b and len(b) >= win else None for b in res]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--walk", type=int, default=1500)
    ap.add_argument("--th", type=float, default=10.0)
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
    outset = set(objs)

    # 结构判据取出 ACharacter（三连指针）
    import struct
    res = batch_read(drv, [(o + 0x650, 0x18) for o in objs], tmo=3.0)
    chars = []
    comps = []
    for o, b in zip(objs, res):
        if not b or len(b) < 0x18:
            continue
        m, mv, cap = struct.unpack("<3Q", b)
        if m in outset and mv in outset and cap in outset:
            chars.append(o)
            comps.extend([m, mv, cap])
    comps = sorted(set(comps))
    print("[mv] ACharacter %d 个，组件 %d 个" % (len(chars), len(comps)))

    targets = chars + comps
    kind = ["char"] * len(chars) + ["comp"] * len(comps)
    print("[mv] 读第一帧…")
    a = snapshot(drv, targets, WIN)

    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus("和平精英模拟器高清版")
    time.sleep(0.3)
    IS.key(0x57)
    time.sleep(args.walk / 1000.0)
    IS.key(0x57, up=True)
    time.sleep(0.5)
    print("[mv] 已走动 %d ms，读第二帧…" % args.walk)
    b = snapshot(drv, targets, WIN)

    # 逐对象逐偏移比较（只比 float32）
    per_obj = []          # (target, kind, [(off, v0, v1)])
    off_votes = {}        # off -> 变化的对象数
    for t, k, x, y in zip(targets, kind, a, b):
        if x is None or y is None:
            continue
        fx = np.frombuffer(x, dtype=np.float32)
        fy = np.frombuffer(y, dtype=np.float32)
        d = np.abs(fy - fx)
        good = np.isfinite(fx) & np.isfinite(fy) & np.isfinite(d) & (np.abs(fx) < 1e7) & (np.abs(fy) < 1e7)
        ch = good & (d > args.th)
        idx = np.nonzero(ch)[0]
        if idx.size == 0:
            continue
        lst = [(int(i) * 4, float(fx[i]), float(fy[i])) for i in idx]
        per_obj.append((t, k, lst))
        for off, _, _ in lst:
            off_votes[off] = off_votes.get(off, 0) + 1

    per_obj.sort(key=lambda r: -len(r[2]))
    print("\n[mv] 发生变化的对象：%d 个" % len(per_obj))
    for t, k, lst in per_obj[:args.top]:
        print("    %s 0x%-12X 变化槽 %d 个: %s" % (k, t, len(lst),
              ", ".join("+0x%X %.1f→%.1f" % (o, v0, v1) for o, v0, v1 in lst[:6])))

    print("\n[mv] 变化偏移票数（前 15）：")
    for off, v in sorted(off_votes.items(), key=lambda kv: -kv[1])[:15]:
        print("    +0x%04X  对象 %d 个" % (off, v))

    json.dump([{"target": t, "kind": k, "chg": lst} for t, k, lst in per_obj],
              open(os.path.join(LOGS, "move_diff.json"), "w"), indent=1)
    print("\n[mv] 已存 logs\\move_diff.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
