# -*- coding: utf-8 -*-
r"""
看某个类的实例长什么样：读窗口，找坐标/组件指针/我们已知的弹药值

用法：
    python tools\inspect_class.py --vtable 0x14FD30050 --addr 0x10AF75200
    python tools\inspect_class.py --addr 0x10AF75200 --window 0x2000
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x2000)
    ap.add_argument("--ammo", default="0x10B098C0C")
    args = ap.parse_args()

    O = int(args.addr, 0)
    AMMO = int(args.ammo, 0)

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

    def mod_of(x):
        for b, e, nm in mods:
            if b <= x < e:
                return nm
        return None

    win = drv.read(O, args.window)
    if not win:
        sys.exit("读不到对象窗口")
    vt, = struct.unpack_from("<Q", win, 0)
    cls, = struct.unpack_from("<Q", win, 0x10)
    nidx, = struct.unpack_from("<I", win, 0x18)
    outer, = struct.unpack_from("<Q", win, 0x20)
    print("[insp] O=0x%X  vtable=0x%X (%s)" % (O, vt, mod_of(vt)))
    print("[insp] Class=0x%X (%s)  NameIdx=0x%X  Outer=0x%X (%s)"
          % (cls, mod_of(cls) or "heap", nidx, outer, mod_of(outer) or "heap"))

    # 指针字段：列出所有"指向堆"的字段（可能 = 组件/子对象）
    print("\n[insp] 指向堆的字段（前 20 个）：")
    n = 0
    for off in range(0, len(win) - 8, 8):
        v, = struct.unpack_from("<Q", win, off)
        if 0x10000 <= v < 0x7FFF_FFFF_FFFF and not mod_of(v):
            sub = drv.read(v, 8)
            svt = struct.unpack("<Q", sub)[0] if sub and len(sub) >= 8 else 0
            tag = ""
            if svt and mod_of(svt):
                tag = " → 对象(vt=0x%X, %s)" % (svt, mod_of(svt))
            if off in (0x10, 0x18, 0x20):
                tag += "  [UObject 字段]"
            print("    +0x%-4X → 0x%-12X%s" % (off, v, tag))
            n += 1
            if n >= 20:
                break

    # 坐标候选
    print("\n[insp] float 三元组候选（|x|,|y| 100~400000，|z|<50000）：")
    hits = 0
    for off in range(0, len(win) - 12, 4):
        x, y, z = struct.unpack_from("<3f", win, off)
        if any(v != v for v in (x, y, z)):
            continue
        if 100 < abs(x) < 400000 and 100 < abs(y) < 400000 and abs(z) < 50000:
            print("    +0x%-4X (%10.1f, %10.1f, %10.1f)" % (off, x, y, z))
            hits += 1
            if hits >= 10:
                break
    if not hits:
        print("    （无）")

    # 弹药地址是否被这个对象引用
    print("\n[insp] 对象里是否有指向弹药(0x%X)附近的指针：" % AMMO)
    found = False
    for off in range(0, len(win) - 8, 8):
        v, = struct.unpack_from("<Q", win, off)
        if abs(v - AMMO) < 0x400:
            print("    +0x%-4X → 0x%X（距弹药 %+d）" % (off, v, v - AMMO))
            found = True
    if not found:
        print("    （无）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
