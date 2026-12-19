# -*- coding: utf-8 -*-
r"""
离线 UObject 枚举：对 memdump.py 的产物做与 uobj_scan 相同的扫描

用法：
    python tools\dump_scan.py --dump logs\dumps\mem_7516_20261215_011500
（自动找同名 .json / .bin / .meta.json）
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

from lib.dumpmem import DumpMem  # noqa: E402

LOGS = os.path.join(HERE, "logs")
PTR_MIN, PTR_MAX = 0x10000, 0x00007FFFFFFF0000


def in_rdata_vec(q, rlo, rhi):
    if q.size == 0:
        return np.zeros(q.shape, dtype=bool)
    idx = np.searchsorted(rlo, q, side="right") - 1
    ok = idx >= 0
    if ok.any():
        ii = np.clip(idx, 0, len(rhi) - 1)
        ok &= q < rhi[ii]
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True, help="索引 json 路径（可省 -json）")
    ap.add_argument("--out", default=os.path.join(LOGS, "uobj_dump"))
    args = ap.parse_args()

    mem = DumpMem(args.dump)
    meta_path = mem.idx_path[:-5] + ".meta.json"
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    rdata = meta.get("rdata", [])
    if not rdata:
        sys.exit("dump 缺少 rdata 元数据，无法做 vtable 判据")
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)
    print("[dscan] dump 区段 %d，rdata 段 %d" % (len(mem.regs), len(rdata)))

    objs, clss, names = [], [], []
    for base, off, size in mem.index:
        b = mem.read(base, size)
        if not b or len(b) < 0x30:
            continue
        n8 = len(b) // 8 * 8
        q = np.frombuffer(b[:n8], dtype=np.uint64)
        hit = np.nonzero(in_rdata_vec(q, rlo, rhi))[0]
        if hit.size == 0:
            continue
        hit = hit[hit * 8 + 0x28 <= n8]
        if hit.size == 0:
            continue
        i32 = np.frombuffer(b[:n8], dtype=np.int32)
        flags = i32[hit * 2 + 2]
        index = i32[hit * 2 + 3]
        name = i32[hit * 2 + 6]
        num = i32[hit * 2 + 7]
        cls = q[hit + 2]
        ok = ((flags >= 0) & (flags < 0x80000000)
              & (index > 0) & (index < 4_000_000)
              & (cls > PTR_MIN) & (cls < PTR_MAX) & ((cls & 7) == 0)
              & (name > 0) & (name < 4_000_000)
              & (num >= 0) & (num < 100_000))
        if not ok.any():
            continue
        sel = hit[ok]
        for i, c, n in zip(sel, cls[ok], name[ok]):
            objs.append(base + int(i) * 8)
            clss.append(int(c))
            names.append(int(n))

    print("[dscan] 候选对象 %d" % len(objs))
    np.savez_compressed(args.out + ".npz",
                        obj=np.array(objs, dtype=np.uint64),
                        cls=np.array(clss, dtype=np.uint64),
                        name=np.array(names, dtype=np.int32))

    # 类对象校验
    uniq = sorted(set(clss))
    good = {}
    for c in uniq:
        h = mem.read(c, 0x28)
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        fl, ix = struct.unpack_from("<II", h, 8)
        ni, nn = struct.unpack_from("<II", h, 0x18)
        if not in_rdata_vec(np.array([vt], dtype=np.uint64), rlo, rhi)[0]:
            continue
        if not (0 <= fl < 0x80000000) or not (0 < ix < 4_000_000):
            continue
        if not (0 < ni < 4_000_000) or not (0 <= nn < 100_000):
            continue
        good[c] = {"vt": int(vt), "nameIdx": int(ni), "count": 0}
    from collections import Counter
    cnt = Counter(clss)
    groups = {}
    for o, c in zip(objs, clss):
        if c in good:
            groups.setdefault(c, []).append(o)
    for c in good:
        good[c]["count"] = len(groups.get(c, []))
    ranked = sorted(good.items(), key=lambda kv: -kv[1]["count"])
    print("[dscan] 类合格 %d / %d；真 UObject %d" % (len(good), len(uniq), sum(len(v) for v in groups.values())))
    for c, g in ranked[:12]:
        print("    class=0x%-12X nameIdx=%-7d 实例=%-6d %s"
              % (c, g["nameIdx"], g["count"],
                 ("例=0x%X" % groups[c][0]) if c in groups else ""))
    json.dump({str(c): {"nameIdx": g["nameIdx"], "count": g["count"],
                        "objs": groups.get(c, [])[:60]} for c, g in good.items()},
              open(args.out + "_classes.json", "w"))
    print("[dscan] 已存 %s.npz / _classes.json" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
