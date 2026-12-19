# -*- coding: utf-8 -*-
r"""快路径：复用已缓存的 Level 实例/类地址，秒级列出当前世界的 Pawn 实例

前提：logs\uobj_classes.json 里已有 Level 类与 Pawn 派生类的条目（同一进程内
第一次需要跑 uobj_scan_regions + classes 建立；之后世界切换可直接复用）
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from lib.drv import Driver  # noqa: E402

LEVEL_CLS = 0x1CA77C00
PAWN_CLS = 0x169D61600
ACTS_OFF = 0xA0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--level-class", default="0x%X" % LEVEL_CLS)
    ap.add_argument("--pawn-class", default="0x%X" % PAWN_CLS)
    ap.add_argument("--clsjson", default=os.path.join(HERE, "logs", "uobj_classes.json"))
    args = ap.parse_args()
    level_cls = int(args.level_class, 16)
    pawn_cls = int(args.pawn_class, 16)

    d = Driver()
    if not d.alive():
        print("driver not alive")
        return 1
    cls = json.load(open(args.clsjson, encoding="utf-8", errors="ignore"))
    levels = []
    for k, rec in cls.items():
        if int(k) == level_cls:
            levels = [int(x) for x in rec.get("objs", [])]

    t0 = time.time()
    actors = set()
    for lv in levels:
        b = d.read(lv + ACTS_OFF, 0x18)
        if not b:
            continue
        ptr, cnt, cap = struct.unpack_from("<QII", b, 0)
        if ptr and 0 < cnt < 10000:
            arr = d.read(ptr, cnt * 8)
            if arr:
                for i in range(cnt):
                    a = struct.unpack_from("<Q", arr, i * 8)[0]
                    if a:
                        actors.add(a)

    hits = []
    al = list(actors)
    for i in range(0, len(al), 128):
        chunk = al[i:i + 128]
        res = d.read_batch([(a + 0x10, 8) for a in chunk])
        for a, b in zip(chunk, res):
            if b and struct.unpack("<Q", b)[0] == pawn_cls:
                hits.append(a)

    print("levels=%d actors=%d pawns=%d  %.2fs"
          % (len(levels), len(actors), len(hits), time.time() - t0))
    for a in hits:
        h = d.read(a + 8, 0x10)
        fl = struct.unpack_from("<I", h, 0)[0] if h else 0
        pos = d.read(a + 0x180, 12)
        hp = d.read(a + 0x1060, 12)
        ps = d.read(a + 0x5F8, 8)
        rc = d.read(a + 0x260, 8)
        x, y, z = struct.unpack("<3f", pos) if pos else (0, 0, 0)
        hh = struct.unpack("<3f", hp) if hp else (0, 0, 0)
        psv = struct.unpack("<Q", ps)[0] if ps else 0
        rcv = struct.unpack("<Q", rc)[0] if rc else 0
        team = None
        if 0x10000 < psv < 0x7FFFFFFFFFFF0000:
            t = d.read(psv + 0x7DC, 4)
            team = struct.unpack("<i", t)[0] if t else None
        print("  %s flags=%X pos=(%.1f,%.1f,%.1f) hp=%.1f/%.1f ps=%s team=%s root=%s"
              % (hex(a), fl, x, y, z, hh[0], hh[2], hex(psv), team, hex(rcv)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
