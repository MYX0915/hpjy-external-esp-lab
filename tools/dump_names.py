# -*- coding: utf-8 -*-
r"""
离线还原 FName 名字表：从 dump 里找 [qword][int32 tableIdx][ASCII name] 记录

记录布局（前面实测）：
    [8 字节 qword][4 字节 int32 tableIdx][ASCII 名字][补 0 到 8 字节边界]
    tableIdx = 2 × UE FName 索引（UObject 头 +0x18 存的就是 UE FName 索引）

用法：
    python tools\dump_names.py --dump logs\dumps\mem_7808_...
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

PRINT = re.compile(rb"[\x20-\x7e]{2,300}\x00")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_names.json"))
    args = ap.parse_args()

    m = DumpMem(args.dump)
    names = {}
    nblk = 0
    for base, off, size in m.index:
        b = m.read(base, size)
        if not b:
            continue
        for mt in PRINT.finditer(b):
            s = mt.start()
            if s < 12:
                continue
            at = base + s - 12
            if at % 8 != 0:
                continue
            ptr = int.from_bytes(b[s - 12:s - 4], "little")
            idx = int.from_bytes(b[s - 4:s], "little", signed=True)
            if not (0x10000 < ptr < 0x7FFFFFFFFFFF):
                continue
            if not (0 <= idx < 5_000_000):
                continue
            name = mt.group(0)[:-1].decode("ascii", "replace")
            names.setdefault(idx, name)
        nblk += 1
        if nblk % 2000 == 0:
            print("    %d 块，收集 %d 条" % (nblk, len(names)), flush=True)

    print("[names] 记录 %d 条" % len(names))
    ks = sorted(names)
    print("[names] idx 范围 %d..%d" % (ks[0] if ks else -1, ks[-1] if ks else -1))
    for want in ("None", "ByteProperty", "Function", "STExtraPlayerCharacter", "STExtraBaseCharacter",
                 "STPlayerCameraManager", "PlayerCameraManager", "LocalPlayer"):
        hit = [k for k, v in names.items() if v == want]
        print("    %-26s %s" % (want, ("tableIdx=%d → ueIdx=%d" % (hit[0], hit[0] // 2)) if hit else "未找到"))
    json.dump({str(k): v for k, v in names.items()}, open(args.out, "w"))
    print("[names] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
