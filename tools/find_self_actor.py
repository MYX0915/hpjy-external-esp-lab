# -*- coding: utf-8 -*-
r"""
定位"我方 Actor"：从 ptrin 的引用槽反推对象，用"窗口里有没有我方精确坐标"确认

为什么这样找：
  · 直接按 FTransform 找位置只能拿到"普通结构"，里面没有 vtable
  · 但持有该结构的**对象**（UObject）是稳定的，且它的某个字段偏移一定指向那块结构
  · 所以：先用 ptrin 找出"指向我方坐标区域的指针"，再沿槽往回找到对象头，
    最后用"对象窗口里存在与我方坐标精确相等（±tol）的三连"来确认这个对象

用法：
    python tools\find_self_actor.py --pos 430460.1,692488.1,365.1
    python tools\find_self_actor.py --pos ... --slots logs\slots.txt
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

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
SLOT_FILE = os.path.join(PD, "sc_scanptrin.txt")
WIN = 0x400
BACK = 0x2000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--slots", default=SLOT_FILE)
    ap.add_argument("--tol", type=float, default=2.0)
    ap.add_argument("--back", type=lambda s: int(s, 0), default=BACK)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=WIN)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    img = (base, base + info.size_of_image)

    def in_img(x):
        return img[0] <= x < img[1]

    try:
        txt = open(args.slots, "rb").read().decode("utf-8", "replace")
    except OSError:
        sys.exit("缺槽位文件（先跑 ptrin）")
    slots = [int(m, 16) for m in re.findall(r"slot=0x([0-9A-Fa-f]+)", txt)]
    print("[self] 槽位 %d 个" % len(slots))
    if not slots:
        sys.exit("槽位为空")

    # ① 每个槽往回找对象头
    objects = {}
    for s in slots:
        lo = max(0x10000, s - args.back)
        b = drv.read_batch([(lo, s - lo)], timeout=0.6)[0]
        if not b:
            continue
        for i in range(len(b) - 0x28, -8, -8):
            v, = struct.unpack_from("<Q", b, i)
            if not in_img(v) or v % 8:
                continue
            cls, = struct.unpack_from("<Q", b, i + 0x10)
            nidx, = struct.unpack_from("<I", b, i + 0x18)
            if not (0x10000 < cls < 0x7FFF_FFFF_FFFF) or nidx > 0x2000000:
                continue
            objects.setdefault(lo + i, []).append(s)
            break
    print("[self] 反推到对象头 %d 个" % len(objects))

    # ② 对象窗口里找我方坐标
    hits = []
    for o in list(objects.keys()):
        w = drv.read_batch([(o, args.window)], timeout=0.6)[0]
        if not w or len(w) < 12:
            continue
        for off in range(0, len(w) - 12, 4):
            x, y, z = struct.unpack_from("<3f", w, off)
            if any(v != v for v in (x, y, z)):
                continue
            if abs(x - px) <= args.tol and abs(y - py) <= args.tol and abs(z - pz) <= args.tol:
                head = drv.read_batch([(o, 0x28)], timeout=0.6)[0]
                vt, = struct.unpack_from("<Q", head, 0)
                cls, = struct.unpack_from("<Q", head, 0x10)
                nidx, = struct.unpack_from("<I", head, 0x18)
                outer, = struct.unpack_from("<Q", head, 0x20)
                hits.append({"obj": o, "off": off, "vt": vt, "cls": cls, "nidx": nidx,
                             "outer": outer, "slots": objects[o][:4]})
                break

    print("[self] 含我方坐标的对象：%d 个" % len(hits))
    for h in hits[:12]:
        print("    obj=0x%-12X +0x%-4X vt=0x%-11X Class=0x%-11X NameIdx=0x%-8X Outer=0x%X"
              % (h["obj"], h["off"], h["vt"], h["cls"], h["nidx"], h["outer"]))
    if hits:
        json.dump(hits, open(os.path.join(HERE, "logs", "self_actor.json"), "w"), indent=2)
        print("\n[self] 已存 logs\\self_actor.json")
        vts = sorted({h["vt"] for h in hits})
        print("[self] 涉及的 vtable：%s" % ", ".join("0x%X" % v for v in vts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
