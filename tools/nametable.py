# -*- coding: utf-8 -*-
r"""
解析游戏里的"名字表"（FName 池的变体），建立 index → 名字映射

实测布局（logs 里的 dump）：
    [8 字节值][int32 index][ASCII 名字][补 0 到 8 字节边界]
    例：... 60 20 51 13 00 00 00 00 | 7E 0B 00 00 | "LogSTPlayerCameraManager\0" | 00 00

用途：把 UObject 头里的 NamePrivate（+0x18，FName ComparisonIndex）翻译成类名，
      从而能在 574k 对象里按名字找 PlayerCameraManager / 角色 等。

用法：
    python tools\nametable.py --lo 0x0E000000 --hi 0x0F000000     # 一段
    python tools\nametable.py --lo 0x0E000000 --hi 0x0F000000 --find 107,207
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import read_group, LOGS, get_driver  # noqa: E402

CHUNK = 0x100000
PRINT = re.compile(rb"[\x20-\x7e]{3,200}\x00")


def parse_window(buf: bytes, base: int):
    """在缓冲里找 [qword][int32 idx][string] 记录"""
    out = []
    for m in PRINT.finditer(buf):
        s = m.start()
        if s < 12:
            continue
        idx, = struct.unpack_from("<i", buf, s - 4)
        ptr, = struct.unpack_from("<Q", buf, s - 12)
        if not (0 <= idx < 4_000_000):
            continue
        if not (0x10000 < ptr < 0x00007FFFFFFF0000):
            continue
        name = m.group(0)[:-1].decode("ascii", "replace")
        # 记录起点应 8 字节对齐（s-12）
        if (base + s - 12) % 8 != 0:
            continue
        out.append((idx, name, ptr, base + s - 12))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--hi", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--find", default="")
    ap.add_argument("--out", default=os.path.join(LOGS, "nametable.json"))
    ap.add_argument("--show", type=int, default=30)
    args = ap.parse_args()

    drv = get_driver()
    recs = {}
    a = args.lo
    t = 0
    while a < args.hi:
        segs = []
        p = a
        while p < args.hi and len(segs) < 16:
            segs.append((p, CHUNK))
            p += CHUNK
        res = read_group(drv, segs, tmo=6.0)
        for (b0, sz), b in zip(segs, res):
            if not b:
                continue
            for idx, name, ptr, at in parse_window(b, b0):
                recs.setdefault(idx, (name, ptr, at))
        a = p
        t += 1
        if t % 8 == 0:
            print("    0x%X  记录 %d" % (a, len(recs)), flush=True)

    print("[name] 记录 %d 条，index 范围 %d..%d"
          % (len(recs), min(recs) if recs else -1, max(recs) if recs else -1))
    ks = sorted(recs)
    print("[name] 前 %d 条：" % args.show)
    for k in ks[:args.show]:
        print("    idx=%-8d %-46s ptr=0x%X" % (k, recs[k][0][:46], recs[k][1]))

    if args.find:
        print("\n[name] 指定 index 查询：")
        for s in args.find.split(","):
            k = int(s, 0)
            if k in recs:
                print("    idx=%-8d %-46s ptr=0x%X" % (k, recs[k][0], recs[k][1]))
            else:
                print("    idx=%-8d （本窗口没有）" % k)

    if recs:
        json.dump({str(k): {"name": v[0], "ptr": v[1], "at": v[2]} for k, v in recs.items()},
                  open(args.out, "w"), indent=0)
        print("\n[name] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
