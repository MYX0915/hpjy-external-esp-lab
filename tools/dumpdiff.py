# -*- coding: utf-8 -*-
r"""
离线差分两份 dump：找出"走动前后变了"的 float 槽（定位我方位置/本体）

思路与在线版（move_diff / turn3）相同，但完全在磁盘上做，
不需要游戏/驱动在跑，重启也不丢数据。

用法：
    python tools\dumpdiff.py --a logs\dumps\mem_...A --b logs\dumps\mem_...B
    python tools\dumpdiff.py --a ... --b ... --npz logs\uobj_dumpA.npz --top 30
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
    ap.add_argument("--th", type=float, default=1.0)
    ap.add_argument("--lim", type=float, default=1.0e5)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_diff.json"))
    args = ap.parse_args()

    ma = DumpMem(args.a)
    mb = DumpMem(args.b)
    print("[diff] A 块 %d，B 块 %d" % (len(ma.index), len(mb.index)))

    objs = []
    if os.path.exists(args.npz):
        z = np.load(args.npz)
        objs = np.sort(z["obj"].astype(np.uint64))
        print("[diff] 对象表 %d" % objs.size)
    ol = objs.tolist()

    per_obj = {}          # obj -> {off: (va, vb)}
    for base, off, size in ma.index:
        ba = ma.read(base, size)
        if not ba:
            continue
        # B 帧里同一地址段可能跨块，这里只处理完整包含的情况
        bb = mb.read(base, size)
        if not bb or len(bb) != len(ba):
            continue
        n4 = len(ba) // 4 * 4
        fa = np.frombuffer(ba[:n4], dtype=np.float32)
        fb = np.frombuffer(bb[:n4], dtype=np.float32)
        fin = np.isfinite(fa) & np.isfinite(fb)
        small = fin & (np.abs(fa) < args.lim) & (np.abs(fb) < args.lim)
        d = np.abs(fb - fa)
        idx = np.nonzero(small & (d > args.th))[0]
        if idx.size == 0:
            continue
        for i in idx:
            va = base + int(i) * 4
            j = bisect.bisect_right(ol, va) - 1
            if j < 0:
                continue
            o = ol[j]
            if va - o > 0x4000:      # 离对象太远，不算它的字段
                continue
            per_obj.setdefault(o, {})[va - o] = (float(fa[i]), float(fb[i]))

    print("\n[diff] 有变化的对象 %d 个" % len(per_obj))
    ranked = sorted(per_obj.items(), key=lambda kv: -len(kv[1]))
    for o, mp in ranked[:args.top]:
        offs = sorted(mp)
        # 挑连续三个（位置三元组）
        triple = ""
        for k in offs:
            if k + 8 in mp and k + 4 in mp:
                a0, b0 = mp[k]
                a1, b1 = mp[k + 4]
                a2, b2 = mp[k + 8]
                triple = ("  三元组@+0x%X: (%.1f,%.1f,%.1f)→(%.1f,%.1f,%.1f)"
                          % (k, a0, a1, a2, b0, b1, b2))
                break
        print("    obj=0x%-12X 变化槽 %-3d %s" % (o, len(mp), triple))
        if not triple:
            print("        " + ", ".join("+0x%X %.1f→%.1f" % (k, *mp[k]) for k in offs[:5]))
    json.dump({hex(o): {hex(k): v for k, v in mp.items()} for o, mp in ranked[:200]},
              open(args.out, "w"), indent=1)
    print("\n[diff] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
