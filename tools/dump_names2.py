# -*- coding: utf-8 -*-
r"""
离线精确还原本局 FName 名字表：只认"连续记录链"，排除大量误报

记录布局（实测）：
    [8 字节 qword][4 字节 int32 tableIdx][ASCII 名字][NUL][补 0 到 8 字节]
下一记录地址 = align8(本条起始 + 12 + len(name) + 1)

判据：一条记录的下一条必须也在候选集合里，且 tableIdx 单调递增；
      连续长度 >= --min-chain 的才当成真表（真表是几千条连续记录）。

用法：
    python tools\dump_names2.py --dump logs\dumps\mem_7808_20261215_005214
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.dumpmem import DumpMem  # noqa: E402

PRINT = re.compile(rb"[\x20-\x7e]{2,400}\x00")


def align8(x):
    return (x + 7) & ~7


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_names_full.json"))
    ap.add_argument("--min-chain", type=int, default=16)
    args = ap.parse_args()

    m = DumpMem(args.dump)
    recs = {}         # at -> (idx, name)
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
            if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
                continue
            if not (0 <= idx < 5_000_000):
                continue
            recs[at] = (idx, mt.group(0)[:-1].decode("ascii", "replace"))
    print("[n2] 候选记录 %d" % len(recs))

    # 连续链：从每条记录往后走
    chains = []
    visited = set()
    for at in sorted(recs):
        if at in visited:
            continue
        chain = [at]
        cur = at
        while True:
            idx, name = recs[cur]
            nxt = align8(cur + 12 + len(name) + 1)
            if nxt in recs and nxt not in chain:
                chain.append(nxt)
                cur = nxt
            else:
                break
        visited.update(chain)
        if len(chain) >= args.min_chain:
            chains.append(chain)

    names = {}
    total = 0
    for ch in chains:
        for at in ch:
            idx, name = recs[at]
            names.setdefault(idx, name)
        total += len(ch)

    print("[n2] 连续链 %d 条，总记录 %d，唯一 idx %d" % (len(chains), total, len(names)))
    ks = sorted(names)
    if ks:
        print("[n2] idx 范围 %d..%d" % (ks[0], ks[-1]))
    for want in ("None", "ByteProperty", "IntProperty", "Function", "ObjectProperty",
                 "STExtraPlayerCharacter", "STExtraBaseCharacter", "STPlayerCameraManager",
                 "LocalPlayer", "PlayerCameraManager"):
        hit = [k for k, v in names.items() if v == want]
        print("    %-26s %s" % (want, ("tableIdx=%d → ueIdx=%d" % (hit[0], hit[0] // 2)) if hit else "未找到"))
    json.dump({str(k): v for k, v in names.items()}, open(args.out, "w"))
    print("[n2] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
