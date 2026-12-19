# -*- coding: utf-8 -*-
r"""Level Actors -> SuperStruct 继承链 找 Character/Pawn 候选（不依赖名字表）

链路:
    Level 类 (0x1CED1C00) 的实例 -> +0xA0 TArray<AActor*>
    Actor +0x10 -> UClass -> +0x30 SuperStruct 一路向上
    命中 目标基类 (默认 Character 0x1C747400 / STExtraPlayerCharacter 0x1C788A00)

用法:
    python tools\actor_chain.py
    python tools\actor_chain.py --classes 0x1C747400,0x1C788A00
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver  # noqa: E402

LEVEL_CLS = 0x1CED1C00
ACTS_OFF = 0xA0
ROOT_OFF = 0x260
SUPER_OFF = 0x30
PS_OFF = 0x5F8
HP_OFF = 0x1060
POS_OFF = 0x180


def q(d, addr, n=8):
    b = d.read(addr, n)
    if not b or len(b) < n:
        return 0
    return struct.unpack_from("<Q", b)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", default="0x1C747400,0x1C788A00",
                    help="目标基类 UClass 地址，逗号分隔")
    ap.add_argument("--level-class", default="0x1CED1C00", help="Level 的 UClass 地址")
    ap.add_argument("--max-depth", type=int, default=32)
    ap.add_argument("--clsjson", default=os.path.join(HERE, "logs", "uobj_classes.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "actor_chain.json"))
    args = ap.parse_args()
    targets = {int(x, 16) for x in args.classes.split(",") if x.strip()}
    level_cls = int(args.level_class, 16)

    d = Driver()
    if not d.alive():
        sys.exit("驱动不在线")

    cls = json.load(open(args.clsjson, encoding="utf-8", errors="ignore"))
    levels = []
    for k, rec in cls.items():
        if int(k) == level_cls:
            levels += [int(x) for x in rec.get("objs", [])]
    if not levels:
        sys.exit("没有 Level 实例（先跑 uobj_scan.py scan + classes）")

    actors = set()
    for lv in levels:
        b = d.read(lv + ACTS_OFF, 0x18)
        if not b or len(b) < 0x18:
            continue
        ptr, cnt, cap = struct.unpack_from("<QII", b, 0)
        if not ptr or not (0 < cnt < 100000) or cnt > cap + 8:
            continue
        arr = d.read(ptr, cnt * 8)
        if not arr:
            continue
        for i in range(cnt):
            a = struct.unpack_from("<Q", arr, i * 8)[0]
            if a:
                actors.add(a)

    hits = []
    for a in actors:
        if not (0x10000 <= a < 0x00007FFFFFFF0000):
            continue
        h = d.read(a + 8, 0x18)
        if not h or len(h) < 0x18:
            continue
        fl, ix = struct.unpack_from("<II", h, 0)
        c = struct.unpack_from("<Q", h, 8)[0]
        ni = struct.unpack_from("<I", h, 0x10)[0]
        if fl & 0x10 or not c:
            continue
        cur = c
        hit = 0
        depth = 0
        for _ in range(args.max_depth):
            if not cur or not (0x10000 <= cur < 0x00007FFFFFFF0000):
                break
            if cur in targets:
                hit = cur
                break
            vt = q(d, cur)
            if not (0x140000000 <= vt < 0x160000000):
                break
            cur = q(d, cur + SUPER_OFF)
            depth += 1
        if not hit:
            continue
        pos = d.read(a + POS_OFF, 12)
        hp = d.read(a + HP_OFF, 12)
        ps = q(d, a + PS_OFF)
        rc = q(d, a + ROOT_OFF)
        x, y, z = struct.unpack("<3f", pos) if pos and len(pos) == 12 else (0, 0, 0)
        h0, h1, h2 = struct.unpack("<3f", hp) if hp and len(hp) == 12 else (0, 0, 0)
        hits.append({
            "actor": hex(a), "cls": hex(c), "ni": ni, "flags": hex(fl),
            "hit": hex(hit), "depth": depth,
            "pos": [round(x, 2), round(y, 2), round(z, 2)],
            "hp": [round(h0, 2), round(h1, 2), round(h2, 2)],
            "ps": hex(ps), "root": hex(rc),
        })

    json.dump(hits, open(args.out, "w"), indent=1)
    print("levels=%d actors=%d hits=%d -> %s" % (len(levels), len(actors), len(hits), args.out))
    for h in hits:
        print(h)
    return 0


if __name__ == "__main__":
    sys.exit(main())
