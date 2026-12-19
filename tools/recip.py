# -*- coding: utf-8 -*-
r"""
互指对发现器：不假设任何偏移，用"A→B 且 B→A"把真实字段关系挖出来

用法一（Pawn ↔ Controller）：
    在一批结构合格的角色对象里，收集它们指向其它真对象的指针，
    再回读目标对象，看目标是否有指针指回自己 ⇒ (pawn_off, ctrl_off) 就是真实偏移对。
用法二（Controller ↔ CameraManager）：
    --from <controller地址,...>  对指定对象做同样的事。

为什么可靠：互相指向是**双向约束**，比单点"值像不像"强得多；
docs\22 的教训正是单点判据会自证。

用法：
    python tools\recip.py --mode chars
    python tools\recip.py --mode addr --addrs 0x1234,0x5678
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

WIN = 0x1000
PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def load():
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        objs = [o for o, _ in keep]
        clss = [c for _, c in keep]
    return objs, dict(zip(objs, clss))


def char_set(drv, objs):
    res = batch_read(drv, [(o + 0x650, 0x18) for o in objs], tmo=3.0)
    outset = set(objs)
    out = []
    for o, b in zip(objs, res):
        if not b or len(b) < 0x18:
            continue
        m, mv, cap = struct.unpack("<3Q", b)
        if m in outset and mv in outset and cap in outset:
            out.append(o)
    return out


def reciprocals(drv, sources, outset, win=WIN, top=15, label=""):
    """返回 [(src_off, tgt_off, count, 样例)]"""
    res = batch_read(drv, [(s, win) for s in sources], tmo=4.0)
    links = []            # (src, src_off, tgt)
    for s, b in zip(sources, res):
        if not b or len(b) < win:
            continue
        n8 = len(b) // 8 * 8
        q = np.frombuffer(b[:n8], dtype=np.uint64)
        tgt_set = set()
        for i in np.nonzero(q != 0)[0]:
            v = int(q[i])
            if v in outset and v != s and v not in tgt_set:
                tgt_set.add(v)
                links.append((s, int(i) * 8, v))
    tgts = sorted({t for _, _, t in links})
    print("[recip] %s 源 %d，指针链接 %d，目标 %d" % (label, len(sources), len(links), len(tgts)))
    if not tgts:
        return []
    res2 = batch_read(drv, [(t, win) for t in tgts], tmo=4.0)
    back = {}
    for t, b in zip(tgts, res2):
        if not b or len(b) < win:
            continue
        n8 = len(b) // 8 * 8
        q = np.frombuffer(b[:n8], dtype=np.uint64)
        m = {}
        for i in np.nonzero(q != 0)[0]:
            v = int(q[i])
            if v in outset:
                m.setdefault(v, []).append(int(i) * 8)
        back[t] = m
    agg = collections.Counter()
    sample = {}
    for s, so, t in links:
        for to in back.get(t, {}).get(s, []):
            agg[(so, to)] += 1
            sample.setdefault((so, to), (s, t))
    ranked = sorted(agg.items(), key=lambda kv: -kv[1])
    print("[recip] %s 互指偏移对（src_off ↔ tgt_off）：" % label)
    for (so, to), n in ranked[:top]:
        s, t = sample[(so, to)]
        print("    +0x%03X ↔ +0x%03X   命中 %d   例 src=0x%X tgt=0x%X" % (so, to, n, s, t))
    return [(so, to, n) for (so, to), n in ranked]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["chars", "addr"], default="chars")
    ap.add_argument("--addrs", default="")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--win", type=lambda x: int(x, 0), default=WIN)
    args = ap.parse_args()

    drv = get_driver()
    objs, clsmap = load()
    outset = set(objs)
    print("[recip] 对象 %d" % len(objs))

    if args.mode == "chars":
        src = char_set(drv, objs)
        print("[recip] 结构合格角色对象 %d" % len(src))
        reciprocals(drv, src, outset, args.win, args.top, "Pawn↔?")
    else:
        src = [int(x, 0) for x in args.addrs.split(",") if x.strip()]
        print("[recip] 指定源 %d 个" % len(src))
        reciprocals(drv, src, outset, args.win, args.top, "指定对象")
    return 0


if __name__ == "__main__":
    sys.exit(main())
