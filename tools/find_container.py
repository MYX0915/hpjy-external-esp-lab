# -*- coding: utf-8 -*-
r"""
从一个字段地址反推"它属于哪个对象"（改进版：向量化回扫 1MB）

做法：
    把 [A-1MB, A] 一次读进来，numpy 找所有"值落在模块只读段"的 qword
    （那就是某个对象的 vtable），取离 A 最近的那个当作对象起点候选；
    再验证附近是否有对象特征（Class 指针、名字索引、float 三元组）。

用法：
    python tools\find_container.py --addr 0x10B098C0C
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--back", type=lambda s: int(s, 0), default=0x100000)
    args = ap.parse_args()
    A = int(args.addr, 0)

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

    lo = max(0x10000, A - args.back)
    buf = drv.read(lo, A - lo)
    if not buf:
        sys.exit("读不到 [A-%X, A)" % args.back)
    q = np.frombuffer(buf[: len(buf) // 8 * 8], dtype=np.uint64)
    mask = np.zeros(q.shape, dtype=bool)
    for s, e in rdata:
        mask |= (q >= s) & (q < e)
    idx = np.nonzero(mask)[0]
    print("[cont] [0x%X, 0x%X) 里像 vtable 的 qword %d 个" % (lo, A, idx.size))
    if idx.size == 0:
        sys.exit("这一段里没有 vtable 指针：对象可能在别的分配里（字段被复制到临时结构）")

    for i in idx[-12:][::-1]:
        addr = lo + int(i) * 8
        vt = int(q[i])
        dist = A - addr
        print("    候选对象起点=0x%X  vtable=0x%X (%s)  距字段 %d 字节"
              % (addr, vt, mod_of(vt), dist))
        # 对象头特征
        head = drv.read(addr, 0x40)
        if not head or len(head) < 0x28:
            continue
        cls, = struct.unpack_from("<Q", head, 0x10)
        nm_idx, = struct.unpack_from("<I", head, 0x18)
        outer, = struct.unpack_from("<Q", head, 0x20)
        print("        +0x10 Class=0x%X (%s)   +0x18 NameIdx=0x%X   +0x20 Outer=0x%X (%s)"
              % (cls, mod_of(cls) or "heap", nm_idx, outer, mod_of(outer) or "heap"))
        # 世界坐标量级 float 三元组
        win = drv.read(addr, 0x600) or b""
        hits = []
        for off in range(0, len(win) - 12, 4):
            x, y, z = struct.unpack_from("<3f", win, off)
            if any(v != v for v in (x, y, z)):
                continue
            if 100 < abs(x) < 400000 and 100 < abs(y) < 400000 and abs(z) < 50000:
                hits.append((off, x, y, z))
                if len(hits) >= 4:
                    break
        for off, x, y, z in hits:
            print("        coord? +0x%-4X (%10.1f, %10.1f, %10.1f)" % (off, x, y, z))

    print("\n[cont] 提示：若多个候选的 Class/Outer 都指向堆，说明它们是同一类的对象；"
          "取距字段最近且 Class 在堆的那个，把 A 减它得到字段偏移。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
