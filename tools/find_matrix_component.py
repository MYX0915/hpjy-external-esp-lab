# -*- coding: utf-8 -*-
r"""
从一个 Actor 对象出发，找它带的"带 4x4 变换矩阵的组件"（RootComponent 之类）

用途：我们已经从弹匣 → 武器组件 → Outer 链拿到了武器 Actor，
现在要在它内部找到 RootComponent（ComponentToWorld 矩阵的平移 = 世界坐标）。

全程批量 + 短超时（散落读 8s 超时会拖成几分钟，这是之前踩过的坑）。

用法：
    python tools\find_matrix_component.py --obj 0x1271E6700
"""

from __future__ import annotations

import argparse
import math
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

TMO = 0.35


def batch(drv, ops, tmo=TMO):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def matrix_at(win):
    for o in range(0, len(win) - 64, 4):
        m = struct.unpack_from("<16f", win, o)
        if any(v != v or abs(v) > 1e7 for v in m):
            continue
        tx, ty, tz = m[12], m[13], m[14]
        if not (80 < abs(tx) < 600000 and 80 < abs(ty) < 600000 and abs(tz) < 60000):
            continue
        ok = True
        for r in (m[0:3], m[4:7], m[8:11]):
            n = math.sqrt(sum(v * v for v in r))
            if not (0.5 < n < 1.5):
                ok = False
                break
        if ok:
            return (o, tx, ty, tz)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--obj", required=True)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x600)
    ap.add_argument("--sub", type=lambda s: int(s, 0), default=0x800)
    args = ap.parse_args()

    O = int(args.obj, 0)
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

    win = drv.read_batch([(O, args.window)], timeout=1.0)[0]
    if not win:
        sys.exit("读不到对象窗口")
    ptrs = []
    for o in range(0, len(win) - 8, 8):
        v, = struct.unpack_from("<Q", win, o)
        if 0x10000 < v < 0x7FFF_FFFF_FFFF and not mod_of(v):
            ptrs.append((o, v))
    uniq = {}
    for o, v in ptrs:
        uniq.setdefault(v, o)
    print("[comp] 对象 0x%X：%d 个堆指针字段（去重 %d）" % (O, len(ptrs), len(uniq)))

    vals = list(uniq.keys())
    heads = batch(drv, [(v, 0x20) for v in vals])
    subs = batch(drv, [(v, args.sub) for v in vals])

    rows = []
    for v, h, sb in zip(vals, heads, subs):
        if not h or len(h) < 0x20:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        cls, = struct.unpack_from("<Q", h, 0x10)
        nidx, = struct.unpack_from("<I", h, 0x18)
        if not vt or not mod_of(vt):
            continue
        mm = matrix_at(sb) if sb else None
        rows.append((uniq[v], v, vt, cls, nidx, mm))

    rows.sort(key=lambda r: 0 if r[5] else 1)
    print("\n[comp] 组件候选（带矩阵的排在前面）：")
    for off, v, vt, cls, nidx, mm in rows[:24]:
        tag = ""
        if mm:
            tag = "  ★ 矩阵@+0x%X 平移=(%.1f, %.1f, %.1f)" % mm
        print("    +0x%-4X → 0x%-12X vt=0x%-11X Class=0x%-11X NameIdx=0x%-8X%s"
              % (off, v, vt, cls or 0, nidx or 0, tag))

    best = [r for r in rows if r[5]]
    if best:
        off, v, vt, cls, nidx, mm = best[0]
        print("\n[comp] ★ 取 +0x%X → 组件 0x%X，ComponentToWorld@+0x%X，世界坐标=(%.1f, %.1f, %.1f)"
              % (off, v, mm[0], mm[1], mm[2], mm[3]))
        print("        下一步：把这个矩阵偏移写进 offsets.json，再用 discover.py matrix 自校验")
    else:
        print("\n[comp] 这个对象里没有带矩阵的组件（可能要在它的子对象里再找一层）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
