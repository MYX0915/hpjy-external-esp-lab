# -*- coding: utf-8 -*-
r"""
在两份 dump 里扫描"两帧都是地图坐标、且发生了位移"的 float 三元组

离线版 find_self：不依赖现成的对象表（先用对象表把地址映射回 obj / 字段偏移）。

用法：
    python tools\dump_move_search.py --a logs\dumps\mem_X_...A --b ...B
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.dumpmem import DumpMem  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--npz", default=os.path.join(HERE, "logs", "uobj_dumpA.npz"))
    ap.add_argument("--min-d", type=float, default=3.0)
    ap.add_argument("--max-d", type=float, default=3000.0)
    ap.add_argument("--top", type=int, default=30)
    args = ap.parse_args()

    ma = DumpMem(args.a)
    mb = DumpMem(args.b)
    z = np.load(args.npz)
    ol = np.sort(z["obj"].astype(np.uint64)).tolist()
    clsm = dict(zip(z["obj"].astype(np.uint64).tolist(), z["cls"].astype(np.uint64).tolist()))
    print("[ms] A %d 块，B %d 块，对象 %d" % (len(ma.index), len(mb.index), len(ol)))

    cands = {}    # obj -> {off: (a, b)}
    nblk = 0
    for base, off, size in ma.index:
        ba = ma.read(base, size)
        if not ba:
            continue
        bb = mb.read(base, size)
        if not bb or len(bb) != len(ba):
            continue
        n = len(ba) // 4 * 4
        fa = np.frombuffer(ba[:n], dtype=np.float32)
        fb = np.frombuffer(bb[:n], dtype=np.float32)
        if fa.size < 4:
            continue
        # 连续三个 float：两帧都是有限的地图层级
        ax, ay, az = fa[:-2], fa[1:-1], fa[2:]
        bx, by, bz = fb[:-2], fb[1:-1], fb[2:]
        ok = (np.isfinite(ax) & np.isfinite(ay) & np.isfinite(az)
              & np.isfinite(bx) & np.isfinite(by) & np.isfinite(bz)
              & (np.abs(ax) > 1.0e4) & (np.abs(ax) < 2.0e6)
              & (np.abs(ay) > 1.0e4) & (np.abs(ay) < 2.0e6)
              & (np.abs(az) < 2.0e4)
              & (np.abs(bx) > 1.0e4) & (np.abs(bx) < 2.0e6)
              & (np.abs(by) > 1.0e4) & (np.abs(by) < 2.0e6)
              & (np.abs(bz) < 2.0e4))
        if not ok.any():
            continue
        d = np.maximum(np.abs(bx - ax), np.maximum(np.abs(by - ay), np.abs(bz - az)))
        m = ok & (d > args.min_d) & (d < args.max_d)
        for i in np.nonzero(m)[0]:
            va = base + int(i) * 4
            j = bisect.bisect_right(ol, va) - 1
            if j < 0:
                continue
            o = ol[j]
            if va - o > 0x4000:
                continue
            cands.setdefault(o, {})[va - o] = (
                (float(fa[i]), float(fa[i + 1]), float(fa[i + 2])),
                (float(fb[i]), float(fb[i + 1]), float(fb[i + 2])))
        nblk += 1

    print("\n[ms] ★ 候选对象 %d" % len(cands))
    ranked = sorted(cands.items(), key=lambda kv: -len(kv[1]))
    for o, mp in ranked[:args.top]:
        offs = sorted(mp)
        # 连续三元组优先
        shown = 0
        for k in offs:
            if k + 8 not in mp:
                continue
            a, b = mp[k]
            if abs(a[0] - b[0]) < 0.5 and abs(a[1] - b[1]) < 0.5:
                continue
            print("    obj=0x%-12X cls=0x%-11X +0x%-5X (%.1f,%.1f,%.1f) → (%.1f,%.1f,%.1f)"
                  % (o, clsm.get(o, 0), k, a[0], a[1], a[2], b[0], b[1], b[2]))
            shown += 1
            if shown >= 3:
                break
    json.dump({hex(o): {hex(k): [list(a), list(b)] for k, (a, b) in mp.items()}
               for o, mp in ranked}, open(os.path.join(HERE, "logs", "dump_move_cands.json"), "w"))
    print("[ms] 已存 logs\\dump_move_cands.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
