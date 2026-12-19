# -*- coding: utf-8 -*-
r"""
Outer 链回溯 + FTransform 定位（路线 B：从动态数值种子爬对象树）

关键点（社区踩坑 + 我们今天实测）：
  · Actor 内部**不缓存世界坐标**，坐标只在 RootComponent 的 ComponentToWorld 里
  · ComponentToWorld 是 FTransform(0x30)，不是 4x4：
        +0x00 FVector Translation   ← 世界坐标
        +0x0C FQuat   Rotation      （|q| ≈ 1）
        +0x1C FVector Scale3D       （≈ 1.0）
  · 所以判据是"三合一"：平移在世界量级 + 四元数模长≈1 + 缩放≈1

用法：
    python tools\walk_outer.py --field 0x117B15C3C        # 从"弹匣字段地址"起
    python tools\walk_outer.py --obj 0x651DCCD0          # 从已知对象起
    python tools\walk_outer.py --field 0x... --levels 8 --window 0x2000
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


def ftransform_at(win):
    """在窗口里找 FTransform(0x30)：平移合理 + 四元数模长≈1 + 缩放≈1"""
    hits = []
    for o in range(0, len(win) - 0x30, 4):
        tx, ty, tz = struct.unpack_from("<3f", win, o)
        qx, qy, qz, qw = struct.unpack_from("<4f", win, o + 0x0C)
        sx, sy, sz = struct.unpack_from("<3f", win, o + 0x1C)
        vals = (tx, ty, tz, qx, qy, qz, qw, sx, sy, sz)
        if any(v != v or abs(v) > 1e7 for v in vals):
            continue
        if not (80 < abs(tx) < 900000 and 80 < abs(ty) < 900000 and abs(tz) < 90000):
            continue
        qn = math.sqrt(qx * qx + qy * qy + qz * qz + qw * qw)
        if not (0.9 < qn < 1.1):
            continue
        if not (0.01 < abs(sx) < 100 and 0.01 < abs(sy) < 100 and 0.01 < abs(sz) < 100):
            continue
        hits.append((o, tx, ty, tz, qn, sx, sy, sz))
        if len(hits) >= 4:
            break
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--field", default=None, help="字段地址（如弹匣）")
    ap.add_argument("--obj", default=None, help="对象地址")
    ap.add_argument("--levels", type=int, default=8)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x2000)
    ap.add_argument("--back", type=lambda s: int(s, 0), default=0x4000)
    args = ap.parse_args()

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

    cur = None
    if args.obj:
        cur = int(args.obj, 0)
    elif args.field:
        A = int(args.field, 0)
        # 分块往回读（一次读 2MB 会因跨出已提交区域整块失败）
        step = 0x8000
        pos = A
        limit = max(0x10000, A - args.back)
        found = None
        while pos > limit and found is None:
            lo = max(limit, pos - step)
            buf = drv.read_batch([(lo, pos - lo)], timeout=0.6)[0]
            if buf:
                for i in range(len(buf) - 0x28, -8, -8):
                    v, = struct.unpack_from("<Q", buf, i)
                    if not mod_of(v):
                        continue
                    if v % 8:
                        continue
                    cls, = struct.unpack_from("<Q", buf, i + 0x10)
                    nidx, = struct.unpack_from("<I", buf, i + 0x18)
                    outer, = struct.unpack_from("<Q", buf, i + 0x20)
                    okc = (0x10000 < cls < 0x7FFF_FFFF_FFFF) and (mod_of(cls) or not mod_of(cls))
                    if not okc or nidx > 0x2000000:
                        continue
                    if outer and outer < 0x10000:
                        continue
                    found = (lo + i, v)
                    break
            pos = lo
        if found is None:
            sys.exit("没找到对象起点（回溯 %.0fKB 内没有 vtable 指针）" % (args.back / 1024))
        cur, v = found
        print("[walk] 字段 0x%X 所属对象 = 0x%X（vtable=0x%X, %s, 字段偏移 +0x%X）"
              % (A, cur, v, mod_of(v), A - cur))
    else:
        sys.exit("需要 --field 或 --obj")

    for lvl in range(args.levels):
        head = drv.read_batch([(cur, 0x28)], timeout=0.6)[0]
        if not head or len(head) < 0x28:
            print("[walk] L%d 0x%X 读不到，停止" % (lvl, cur))
            break
        vt, = struct.unpack_from("<Q", head, 0)
        cls, = struct.unpack_from("<Q", head, 0x10)
        nidx, = struct.unpack_from("<I", head, 0x18)
        outer, = struct.unpack_from("<Q", head, 0x20)
        print("\n[walk] L%d obj=0x%-12X vt=0x%-11X Class=0x%-11X NameIdx=0x%-8X Outer=0x%X"
              % (lvl, cur, vt, cls, nidx, outer))

        win = drv.read_batch([(cur, args.window)], timeout=1.0)[0] or b""
        ft = ftransform_at(win)
        for o, tx, ty, tz, qn, sx, sy, sz in ft:
            print("       ★ FTransform@+0x%-4X 世界坐标=(%.1f, %.1f, %.1f)  |q|=%.3f scale=(%.2f,%.2f,%.2f)"
                  % (o, tx, ty, tz, qn, sx, sy, sz))
        if not ft:
            print("       （本层窗口内没有 FTransform）")

        # 指针字段里找"带 FTransform 的子组件"（多半是 RootComponent）
        ptrs = []
        for o in range(0, len(win) - 8, 8):
            v, = struct.unpack_from("<Q", win, o)
            if 0x10000 < v < 0x7FFF_FFFF_FFFF and not mod_of(v):
                ptrs.append((o, v))
        uniq = {}
        for o, v in ptrs:
            uniq.setdefault(v, o)
        if uniq:
            vals = list(uniq.keys())
            subs = batch(drv, [(v, 0x120) for v in vals])
            for v, sb in zip(vals, subs):
                if not sb:
                    continue
                f2 = ftransform_at(sb)
                if f2:
                    o2, tx, ty, tz, qn, sx, sy, sz = f2[0]
                    sbh = batch(drv, [(v, 0x20)])[0]
                    svt = struct.unpack_from("<Q", sbh, 0)[0] if sbh and len(sbh) >= 8 else 0
                    print("       → 子对象 +0x%-4X 0x%-12X vt=0x%-11X  FTransform@+0x%X 坐标=(%.1f,%.1f,%.1f)"
                          % (uniq[v], v, svt, o2, tx, ty, tz))

        if not outer or outer == cur or not mod_of(drv.read_batch([(outer, 8)], timeout=0.6)[0] and struct.unpack("<Q", drv.read_batch([(outer, 8)], timeout=0.6)[0])[0]):
            print("[walk] Outer 链结束（Outer=0x%X）" % outer)
            break
        cur = outer
    return 0


if __name__ == "__main__":
    sys.exit(main())
