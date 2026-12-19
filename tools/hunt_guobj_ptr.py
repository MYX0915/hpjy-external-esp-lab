# -*- coding: utf-8 -*-
r"""
最后一条外部路线：把 MOV 槽的值当成"指向 GUObjectArray 的指针"

背景：前几轮都假设"GUObjectArray 结构体在 .data"，实测全否。
这条假设的是：`.data` 里存的是**指针**，结构体在堆上（腾讯改成单例/封装）。

判据（容错版，不锁死布局）：
    对槽值 V（堆指针）读 0x40 字节，在 0x00~0x38 内滑 4 字节，
    找"三个连续 int32 满足  Max >= Num >= 10000  且  NumChunks ∈ [1,4096]"
    命中后取 Objects 指针（V+0x10，或命中位置前面 8 字节）→ 验证 chunk0[0] 是 UObject 且 vtable 合法

用法：
    python tools\hunt_guobj_ptr.py
"""

from __future__ import annotations

import json
import os
import pickle
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CACHE = os.path.join(HERE, "logs", "hunt_cache_v2.pkl")


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    rdata = list(info.rdata_ranges(0x1000))
    imgs = [(base, base + info.size_of_image)]
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if mb and msz:
                imgs.append((mb, mb + msz))
                try:
                    rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
                except Exception:
                    pass

    def is_heap(x):
        return bool(x) and 0x10000 <= x < 0x7FFF_FFFF_FFFF and not any(s <= x < e for s, e in imgs)

    def in_rdata(x):
        return any(s <= x < e for s, e in rdata)

    cache = pickle.load(open(CACHE, "rb"))
    slots, DATA = cache["slots"], cache["data"]

    def lq(a):
        for s, b in DATA:
            if s <= a < s + len(b):
                o = a - s
                return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
        return None

    vals = []
    for s in slots:
        v = lq(s)
        if v and is_heap(v):
            vals.append((s, v))
    print("[ptr] 槽值(堆指针) %d 个" % len(vals), flush=True)

    blobs = batch(drv, [(v, 0x40) for _, v in vals], tmo=3.0)
    cand = []
    for (s, v), b in zip(vals, blobs):
        if not b or len(b) < 0x20:
            continue
        for off in range(0, len(b) - 12, 4):
            mx, num, ch = struct.unpack_from("<3i", b, off)
            if not (10000 <= num <= 2_000_000):
                continue
            if not (num <= mx <= 4_000_000):
                continue
            if not (1 <= ch <= 4096):
                continue
            # Objects 指针：优先 V+0x10，其次命中位置前 8 字节
            for oo in (0x10, off - 8, off - 12):
                if oo < 0 or oo + 8 > len(b):
                    continue
                ob, = struct.unpack_from("<Q", b, oo)
                if is_heap(ob):
                    cand.append((s, v, oo, ob, num, mx, ch, off))
                    break
            break
    print("[ptr] 容错判定命中 %d 个" % len(cand), flush=True)
    for c in cand[:10]:
        print("        slot=0x%X V=0x%X Objects@+0x%X=0x%X Num=%d Max=%d Chunks=%d (field@+0x%X)" % c)

    if not cand:
        sys.exit("没有命中：说明 MOV 槽值也不是指向 GUObjectArray 的指针")

    c0 = batch(drv, [(c[3], 8) for c in cand])
    good = []
    for c, b in zip(cand, c0):
        if not b or len(b) < 8:
            continue
        ch0, = struct.unpack("<Q", b)
        if not is_heap(ch0):
            continue
        ob = drv.read(ch0, 8)
        if not ob or len(ob) < 8:
            continue
        u, = struct.unpack("<Q", ob)
        if not is_heap(u):
            continue
        vt = drv.ptr(u)
        if vt and in_rdata(vt):
            good.append((c, ch0, u, vt))
    print("[ptr] ★ chunk0[0] 验证通过 %d 个" % len(good), flush=True)
    for (s, v, oo, ob, num, mx, ch, off), ch0, u, vt in good[:6]:
        print("        ★ GObjects=0x%X (slot=0x%X) Objects=0x%X Num=%d Chunks=%d obj0=0x%X vt=0x%X"
              % (v, s, ob, num, ch, u, vt))

    if not good:
        sys.exit("字段像但 chunk 验证不过（可能字段位置巧合）")

    (s, v, oo, ob, num, mx, ch, off), ch0, u, vt = good[0]
    try:
        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        off_j = {}
    off_j["guobject"] = {"Addr": v, "Slot": s, "Objects": ob, "ObjectsOff": oo,
                         "NumElements": num, "MaxElements": mx, "NumChunks": ch,
                         "Chunk0": ch0, "ItemSize": 0x10}
    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("\n[ptr] 已写入 offsets.json: guobject.Addr=0x%X ObjectsOff=0x%X Num=%d" % (v, oo, num))
    return 0


if __name__ == "__main__":
    sys.exit(main())
