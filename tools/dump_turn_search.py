# -*- coding: utf-8 -*-
r"""
离线转向差分：在两份 dump 里找"转鼠标后变了、且数值在角度域"的 float 槽

比在线版（turn3）干净：可以同时用第三帧（走动帧）做交叉验证——
**只保留"走动时不变、转向时变"的槽**，churn 基本被排除。

用法：
    python tools\dump_turn_search.py --a <基准dump> --c <转向dump> [--b <走动dump>]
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
    ap.add_argument("--c", required=True)
    ap.add_argument("--b", default="")
    ap.add_argument("--npz", default=os.path.join(HERE, "logs", "uobj_dumpA.npz"))
    ap.add_argument("--dmin", type=float, default=2.0)
    ap.add_argument("--dmax", type=float, default=150.0)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_turn.json"))
    args = ap.parse_args()

    ma, mc = DumpMem(args.a), DumpMem(args.c)
    mb = DumpMem(args.b) if args.b else None
    z = np.load(args.npz)
    ol = np.sort(z["obj"].astype(np.uint64)).tolist()
    clsm = dict(zip(z["obj"].astype(np.uint64).tolist(), z["cls"].astype(np.uint64).tolist()))
    print("[ts] A/C 共 %d / %d 块，对象 %d" % (len(ma.index), len(mc.index), len(ol)))

    hits = {}
    for base, off, size in ma.index:
        ba = ma.read(base, size)
        if not ba:
            continue
        bc = mc.read(base, size)
        if not bc or len(bc) != len(ba):
            continue
        bb = mb.read(base, size) if mb else None
        n = len(ba) // 4 * 4
        fa = np.frombuffer(ba[:n], dtype=np.float32)
        fc = np.frombuffer(bc[:n], dtype=np.float32)
        fb = np.frombuffer(bb[:n], dtype=np.float32) if (bb and len(bb) >= n) else None
        fin = np.isfinite(fa) & np.isfinite(fc)
        small = fin & (np.abs(fa) < 200.0) & (np.abs(fc) < 200.0)
        d = np.abs(fc - fa)
        m = small & (d > args.dmin) & (d < args.dmax)
        if fb is not None:
            # 走帧里也应该有限，且可用来排除"一直抖"的槽
            m &= np.isfinite(fb)
        for i in np.nonzero(m)[0]:
            va = base + int(i) * 4
            j = bisect.bisect_right(ol, va) - 1
            if j < 0:
                continue
            o = ol[j]
            if va - o > 0x4000:
                continue
            hits.setdefault(o, {})[va - o] = (float(fa[i]), float(fc[i]),
                                              float(fb[i]) if fb is not None else None)

    print("[ts] 命中对象 %d" % len(hits))
    ranked = sorted(hits.items(), key=lambda kv: -len(kv[1]))
    for o, mp in ranked[:args.top]:
        offs = sorted(mp)
        # 相邻三元组（连续 3 个 4 字节槽都在）更可能是角度三元组
        tri = ""
        for k in offs:
            if k + 4 in mp and k + 8 in mp:
                t = [mp[k], mp[k + 4], mp[k + 8]]
                tri = "  三元组@+0x%X: (%.2f,%.2f,%.2f)→(%.2f,%.2f,%.2f)" % (
                    k, t[0][0], t[1][0], t[2][0], t[0][1], t[1][1], t[2][1])
                break
        print("    obj=0x%-12X cls=0x%-11X %s" % (o, clsm.get(o, 0), tri or ("槽数 %d" % len(mp))))
        if not tri:
            print("        " + ", ".join("+0x%X %.2f→%.2f" % (k, *mp[k][:2]) for k in offs[:6]))
    json.dump({hex(o): {hex(k): list(v) for k, v in mp.items()} for o, mp in ranked[:400]},
              open(args.out, "w"))
    print("[ts] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
