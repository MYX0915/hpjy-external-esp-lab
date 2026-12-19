# -*- coding: utf-8 -*-
r"""
在指定内存区间里，找"指向目标窗口"的指针（用来反推谁持有这块数据）

用法：
    python tools\scan_ptr_into.py --target 0x10B098C0C --win 0x20000 --lo 0x100000000 --hi 0x180000000
    python tools\scan_ptr_into.py --target 0x10B098C0C --win 0x20000 --lo 0x02000000 --hi 0x20000000
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

MB = 1048576
CHUNK = 0x200000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--win", type=lambda s: int(s, 0), default=0x20000)
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x100000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x180000000)
    args = ap.parse_args()

    T = int(args.target, 0)
    lo_t, hi_t = T - args.win, T + args.win

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    mods = [(base, base + info.size_of_image, "exe")]
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b, s in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b and s:
                mods.append((b, b + s, nm))

    rdata = list(info.rdata_ranges(0x1000))
    for b, e, nm in mods[1:]:
        try:
            rdata += pemod.from_memory(drv, b).rdata_ranges(0x1000)
        except Exception:
            pass

    def mod_of(x):
        for b, e, nm in mods:
            if b <= x < e:
                return nm
        return None

    hits = []
    rd = bad = 0
    p = args.lo
    while p < args.hi:
        b = drv.read_batch([(p, CHUNK)], timeout=1.0)[0]
        if not b:
            bad += 1
            p += CHUNK
            continue
        rd += 1
        q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
        msk = (q >= lo_t) & (q < hi_t)
        for i in np.nonzero(msk)[0]:
            hits.append((p + int(i) * 8, int(q[i])))
        p += CHUNK
        if (rd + bad) % 32 == 0:
            print("    扫到 0x%X  读 %d 失败 %d  命中 %d" % (p, rd, bad, len(hits)), flush=True)

    print("[ptr] 区间扫描完成：读 %d 块 / 失败 %d，命中 %d 个指针" % (rd, bad, len(hits)))
    if not hits:
        sys.exit("没有指针指向该窗口：数据可能不在这个区间，或指针经过编码")

    # 对每个命中：看它所在位置附近有没有 vtable（=对象起点）
    for slot, val in hits[:40]:
        print("    slot=0x%X -> 0x%X  (距目标 %+d)" % (slot, val, val - T))

    print("\n[ptr] 回扫找对象起点（每个 slot 往前 0x4000）：")
    seen = set()
    for slot, val in hits[:40]:
        buf = drv.read(max(0x10000, slot - 0x4000), 0x4000)
        if not buf:
            continue
        q = np.frombuffer(buf[: len(buf) // 8 * 8], dtype=np.uint64)
        mask = np.zeros(q.shape, dtype=bool)
        for s, e in rdata:
            mask |= (q >= s) & (q < e)
        idx = np.nonzero(mask)[0]
        if idx.size == 0:
            continue
        i = idx[-1]
        obj = max(0x10000, slot - 0x4000) + int(i) * 8
        if obj in seen:
            continue
        seen.add(obj)
        vt = int(q[i])
        print("    slot 0x%X ← 候选对象 0x%X  vtable=0x%X (%s)  字段可能偏移 +0x%X"
              % (slot, obj, vt, mod_of(vt), slot - obj))
        head = drv.read(obj, 0x30)
        if head and len(head) >= 0x28:
            cls, = struct.unpack_from("<Q", head, 0x10)
            nidx, = struct.unpack_from("<I", head, 0x18)
            print("        Class=0x%X(%s) NameIdx=0x%X" % (cls, mod_of(cls) or "heap", nidx))
    return 0


if __name__ == "__main__":
    sys.exit(main())
