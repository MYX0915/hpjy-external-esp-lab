# -*- coding: utf-8 -*-
r"""
诊断：Actor 的 Outer 到底在哪个偏移（用候选 L 反推，不猜）

做法：从 hunt_final 的缓存里取候选槽/槽值，重复它的筛选直到"带 TArray 的 L"，
然后对每个 L：
    · 读 Data 前 4 个 Actor
    · 打印每个 Actor 头 0x60 字节里出现的所有 qword
    · 标出哪些 qword 等于 L（== Outer 或 == Level 的反向引用）
如果 Outer 不在 0x20，这里会直接看出来。

用法： python tools\diag_outer.py
"""

from __future__ import annotations

import os
import pickle
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402
from lib import ue4                          # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(HERE, "logs", "hunt_cache.pkl")
CAND_LEVEL = (0x30, 0x38, 0x40, 0x28, 0x48)
CAND_ACTORS = (0xA0, 0x1F0, 0xB0, 0x1B8, 0x1D0, 0x120, 0x130)


def batch(drv, ops, tmo=4.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def local_q(DATA, addr):
    for s, b in DATA:
        if s <= addr < s + len(b):
            o = addr - s
            return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
    return None


def main():
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    rdata = info.rdata_ranges(0x1000)
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    mods = pemod.enumerate_modules(drv, int(m.group(1), 16)) if m else []
    for nm, mb, _ in mods:
        if not mb or mb == base:
            continue
        try:
            rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
        except Exception:
            pass

    cache = pickle.load(open(CACHE, "rb"))
    slots, DATA = cache["slots"], cache["data"]

    cands = []
    for s in slots:
        v = local_q(DATA, s)
        if v and ue4.plausible_heap_ptr(v) and not info.in_image(v):
            cands.append((s, v))
    vt = batch(drv, [(v, 8) for _, v in cands])
    keep = []
    for (s, v), b in zip(cands, vt):
        if not b or len(b) < 8:
            continue
        val, = struct.unpack("<Q", b)
        if any(rs <= val < re_ for rs, re_ in rdata):
            keep.append((s, v, val))
    print("[diag] vtable 合格槽 %d" % len(keep))

    w80 = batch(drv, [(v, 0x80) for _, v, _ in keep])
    pairs = []
    for (s, v, val), b in zip(keep, w80):
        if not b or len(b) < 0x50:
            continue
        for off in CAND_LEVEL:
            l, = struct.unpack_from("<Q", b, off)
            if ue4.plausible_heap_ptr(l) and not info.in_image(l):
                pairs.append((s, v, off, l))
    uniq = {}
    for s, v, off, l in pairs:
        uniq.setdefault(l, []).append((s, v, off))
    ls = list(uniq)
    lread = batch(drv, [(l, 0x280) for l in ls], tmo=2.0)

    rows = []
    for l, b in zip(ls, lread):
        if not b or len(b) < 0x120:
            continue
        best = None
        for ao in range(0, len(b) - 16, 8):
            d2, n2, m2 = struct.unpack_from("<Qii", b, ao)
            if not ue4.plausible_heap_ptr(d2) or not (5 <= n2 <= 4000) or not (n2 <= m2 <= 4000):
                continue
            rank = (CAND_ACTORS.index(ao) if ao in CAND_ACTORS else 50, -n2)
            if best is None or rank < best[0]:
                best = (rank, ao, n2, d2)
        if best:
            rows.append((l, best[1], best[2], best[3]))

    rows.sort(key=lambda r: -r[2])
    print("[diag] 带 TArray 的 L %d 个；按 num 倒序取前 8 个看 Actor 头" % len(rows))

    for l, ao, n2, d2 in rows[:8]:
        arr = drv.read(d2, 32) or b""
        actors = [struct.unpack_from("<Q", arr, i * 8)[0] for i in range(len(arr) // 8)]
        actors = [a for a in actors if ue4.plausible_heap_ptr(a)]
        print("\n  L=0x%X actors_off=0x%X num=%d Data=0x%X  前 %d 个 Actor"
              % (l, ao, n2, d2, len(actors)))
        heads = batch(drv, [(a, 0x60) for a in actors])
        for a, h in zip(actors, heads):
            if not h:
                print("      actor=0x%X 读失败" % a)
                continue
            qs = [struct.unpack_from("<Q", h, o)[0] for o in range(0, min(len(h), 0x60) - 7, 8)]
            marks = ["L" if q == l else "" for q in qs]
            print("      actor=0x%X  %s" % (a, " ".join("%02X:%X%s" % (i * 8, q, ("(L)" if m else ""))
                                                        for i, (q, m) in enumerate(zip(qs, marks)))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
