# -*- coding: utf-8 -*-
r"""
统计某个 vtable 在堆里的实例数（= 这个类的对象有多少个）

用途：确定"哪个 vtable 是 Actor 类"——场景里 Actor 数量级是几十到几百，
而 UClass/UFunction 这类元对象是几千。同时给出实例地址样本。

用法：
    python tools\count_vtable.py --vtable 0x14FEA5608,0x14FD30050 --lo 0x100000000 --hi 0x140000000
    python tools\count_vtable.py --vtable 0x14FEA5608 --lo 0x02000000 --hi 0x20000000
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

CHUNK = 0x200000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vtable", required=True, help="逗号分隔")
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x100000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x140000000)
    args = ap.parse_args()

    vts = [int(x, 0) for x in args.vtable.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    counts = {v: 0 for v in vts}
    samples = {v: [] for v in vts}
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
        for v in vts:
            idx = np.nonzero(q == np.uint64(v))[0]
            if idx.size:
                counts[v] += int(idx.size)
                for i in idx[:5]:
                    if len(samples[v]) < 5:
                        samples[v].append(p + int(i) * 8)
        p += CHUNK
        if (rd + bad) % 32 == 0:
            print("    0x%X 读 %d 失败 %d  计数 %s" % (p, rd, bad, {hex(k): v2 for k, v2 in counts.items()}), flush=True)

    print("\n[vt] 扫描完成：读 %d 块 / 失败 %d" % (rd, bad))
    for v in vts:
        print("  vtable=0x%-12X 实例 %-6d 样本: %s"
              % (v, counts[v], ", ".join("0x%X" % a for a in samples[v])))
    print("\n[vt] 判读：实例数几十~几百 → 像 Actor 类；几千 → 像元对象(UClass/UFunction)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
