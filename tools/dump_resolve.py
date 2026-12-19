# -*- coding: utf-8 -*-
r"""
离线把对象解析成"类名"：定向查 nameIdx，不依赖名字表的连续性

步骤：
  1) 读对象头 → class 指针
  2) 读 class 头 +0x18 得 nameIdx（UE FName 索引）
  3) 名字表记录里 tableIdx = 2 × UE 索引；在 dump 里扫描 tableIdx 匹配的记录取名字

用法：
    python tools\dump_resolve.py --dump logs\dumps\mem_7808_...A --cands logs\dump_move_cands.json
    python tools\dump_resolve.py --dump ... --objs 0x1234,0x5678
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.dumpmem import DumpMem  # noqa: E402

PRINT = re.compile(rb"[\x20-\x7e]{2,400}\x00")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--cands", default="")
    ap.add_argument("--objs", default="")
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_resolved.json"))
    args = ap.parse_args()

    objs = []
    if args.cands:
        d = json.load(open(args.cands))
        objs = [int(k, 16) for k in d]
    if args.objs:
        objs += [int(x, 16) for x in args.objs.split(",") if x.strip()]
    objs = sorted(set(objs))
    print("[res] 对象 %d" % len(objs))

    m = DumpMem(args.dump)
    info = {}
    targets = {}      # tableIdx -> [obj...]
    for o in objs:
        h = m.read(o, 0x28)
        if not h:
            continue
        cls, = struct.unpack_from("<Q", h, 0x10)
        ni, = struct.unpack_from("<I", h, 0x18)
        ch = m.read(cls, 0x28) if cls else None
        cidx = struct.unpack_from("<I", ch, 0x18)[0] if ch and len(ch) >= 0x28 else -1
        info[o] = {"cls": cls, "objNameIdx": ni, "clsNameIdx": cidx}
        if cidx >= 0:
            targets.setdefault(cidx * 2, []).append(o)
    print("[res] 需要解析的类索引 %d 个" % len(targets))

    found = {}
    for base, off, size in m.index:
        b = m.read(base, size)
        if not b:
            continue
        for mt in PRINT.finditer(b):
            s = mt.start()
            if s < 12:
                continue
            at = base + s - 12
            if at % 8:
                continue
            ptr = int.from_bytes(b[s - 12:s - 4], "little")
            idx = int.from_bytes(b[s - 4:s], "little", signed=True)
            if idx in targets and 0x10000 < ptr < 0x7FFFFFFFFFFF:
                name = mt.group(0)[:-1].decode("ascii", "replace")
                found.setdefault(idx, name)
    print("[res] 解析到 %d / %d 个类名" % (len(found), len(targets)))

    for tidx, name in sorted(found.items()):
        lst = targets[tidx]
        print("    tableIdx=%-7d ueIdx=%-7d %-40s 对象 %d 例=0x%X"
              % (tidx, tidx // 2, name[:40], len(lst), lst[0]))
        for o in lst:
            info[o]["clsName"] = name

    json.dump({hex(o): v for o, v in info.items()}, open(args.out, "w"), indent=1)
    print("[res] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
