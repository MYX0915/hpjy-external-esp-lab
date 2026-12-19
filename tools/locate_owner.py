# -*- coding: utf-8 -*-
r"""
从一个"已知字段地址"反推它所属的对象（比如：弹匣数 → 武器/角色对象）

思路：
    对象里每个字段都在对象内部，对象首 8 字节是 vtable（指向模块只读段）。
    所以从字段地址往回按 8 字节步进找"第一个像 vtable 的位置"，那就是对象起点。
    再验证：对象窗口里的指针/浮点是否像这个游戏的对象（vtable 在 wgprojectmBase.dll、
    附近有世界坐标量级的 float 三元组）。

用法：
    python tools\locate_owner.py --addr 0x10B098C0C
    python tools\locate_owner.py --addr 0x10B098C0C --back 0x4000 --window 0x800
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

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PD = os.environ.get("ProgramData", r"C:\ProgramData")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--back", type=lambda s: int(s, 0), default=0x4000)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x800)
    args = ap.parse_args()

    A = int(args.addr, 0)
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    mods = []
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        mods = pemod.enumerate_modules(drv, int(m[-1], 16))

    def owner_of(x):
        for nm, b, s in mods:
            if b <= x < b + s:
                return nm
        if base <= x < base + info.size_of_image:
            return "wgprojectm.exe"
        return None

    print("[owner] 字段地址 A = 0x%X  当前值 = %s" % (A, drv.i32(A)))
    print("[owner] 往回扫 %.0f KB 找对象起点（vtable 在模块内）…" % (args.back / 1024))

    # 一次读回来，本地找
    chunk = 0x8000
    found = None
    lo = max(0x10000, A - args.back)
    cur = A - 8
    while cur >= lo:
        start = max(lo, cur - chunk + 8)
        n = cur - start + 8
        buf = drv.read(start, n)
        if not buf:
            cur = start - 8
            continue
        # 本地从高到低找
        for off in range(len(buf) - 8, -8, -8):
            v, = struct.unpack_from("<Q", buf, off)
            nm = owner_of(v)
            if nm:
                found = (start + off, v, nm)
                break
        if found:
            break
        cur = start - 8

    if not found:
        sys.exit("没找到对象起点（可能字段在堆上的独立小对象里，或对象头被覆盖）")

    O, vt, vtmod = found
    print("[owner] ★ 对象起点 O = 0x%X  vtable = 0x%X (%s)  字段偏移 = +0x%X"
          % (O, vt, vtmod, A - O))

    win = drv.read(O, args.window) or b""
    print("\n[owner] 对象头 0x60：")
    for i in range(0, min(len(win), 0x60), 8):
        v, = struct.unpack_from("<Q", win, i)
        who = owner_of(v)
        print("    +0x%02X  0x%-14X %s" % (i, v, ("<" + who) if who else ""))

    # 名字索引 / Class
    cls, = struct.unpack_from("<Q", win, 0x10) if len(win) >= 0x18 else (0,)
    name_idx, = struct.unpack_from("<I", win, 0x18) if len(win) >= 0x1C else (0,)
    print("\n[owner] Class(+0x10)=0x%X   NameIndex(+0x18)=0x%X" % (cls, name_idx))

    # 世界坐标量级的 float 三元组
    print("\n[owner] 对象里像世界坐标的 float 三元组（|x|,|y| 100~400000，|z|<50000）：")
    hits = 0
    for off in range(0, len(win) - 12, 4):
        x, y, z = struct.unpack_from("<3f", win, off)
        if any(v != v for v in (x, y, z)):
            continue
        if 100 < abs(x) < 400000 and 100 < abs(y) < 400000 and abs(z) < 50000:
            print("    +0x%-4X (%10.1f, %10.1f, %10.1f)" % (off, x, y, z))
            hits += 1
            if hits >= 12:
                break
    if not hits:
        print("    （无：坐标可能在组件里，需要顺着指针走一层）")

    # 谁指向这个对象
    drv.cmd("findptrs 0x%X" % O, wait=r"findptrs\] done", timeout=25.0)
    try:
        txt = open(os.path.join(PD, "sc_findptrs.txt"), "rb").read().decode("utf-8", "replace")
        slots = [int(x, 16) for x in re.findall(r"addr=0x([0-9A-Fa-f]+)", txt)]
    except OSError:
        slots = []
    inimg = [s for s in slots if base <= s < base + info.size_of_image]
    print("\n[owner] 指向 O 的槽：%d 个（其中映像内 %d 个）%s"
          % (len(slots), len(inimg), ", ".join("0x%X" % s for s in inimg[:5])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
