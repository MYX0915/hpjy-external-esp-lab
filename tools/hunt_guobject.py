# -*- coding: utf-8 -*-
r"""
路线 A：找 GUObjectArray（全对象表）→ 枚举全部 UObject → 找 UWorld / Level / Actor

为什么这条能成：.data 里被代码引用的是"类对象"，Actor 只在堆里的 ULevel::Actors。
要枚举 Actor，必须先有"全部对象表"，这正是 GUObjectArray 干的事。

GUObjectArray 布局（UE4.18，全局结构体，不是指针）：
    +0x00 int32 ObjFirstGCIndex
    +0x04 int32 ObjLastNonGCIndex
    +0x08 int32 MaxObjectsNotConsideredByGC
    +0x0C bool  OpenForDisregardForGC
    +0x10 FUObjectItem** Objects      ← chunk 数组（堆）
    +0x18 int32 MaxElements
    +0x1C int32 NumElements
    +0x20 int32 MaxChunks
    +0x24 int32 NumChunks

关键：`Objects` 是 .data 里的一个 qword，而 MaxElements/NumElements/NumChunks 就在它后面
偏移 +8/+0x0C/+0x14。这些整数我们**在本地 .data 缓存里就能检查**，不用打驱动。

判定（前两步免费，只有第③步要读几次）：
    ① .data 里偏移 o 处的 qword 是堆指针（候选 Objects）
    ② 本地读 o+0x0C 处的 int32（NumElements）在 1 万~200 万，Max >= Num，NumChunks 在 1~4096
    ③ 读 Objects[0]（chunk0，堆）→ 读 chunk0[0]（UObject，堆）→ 读 [0] 必须是模块 rdata 里的 vtable

找到后：
    · 打印 NumElements / NumChunks / 第一个对象
    · 按 Class(+0x10) 给前 N 个对象分组，找出"实例多、窗口里有 Actor 级 TArray"的类
    · 对每个对象测"是不是 ULevel"（窗口里有 TArray<AActor*> 且 Actor->Outer==自己）

用法：
    python tools\hunt_guobject.py
    python tools\hunt_guobject.py --max-obj 200000
"""

from __future__ import annotations

import argparse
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

# (numEl_off, maxEl_off, numChunks_off) 相对候选 Objects 指针的 .data 偏移
LAYOUTS = ((0x0C, 0x08, 0x14), (0x04, 0x00, 0x0C), (0x14, 0x10, 0x1C))


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-obj", type=int, default=120000, help="最多检查多少个对象")
    args = ap.parse_args()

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

    if not os.path.exists(CACHE):
        sys.exit("缺缓存：先跑 tools\\hunt_v2.py")
    cache = pickle.load(open(CACHE, "rb"))
    DATA = cache["data"]
    print("[guobj] .data 段 %d" % len(DATA))

    # ---------- ① + ② 本地筛（不打驱动）
    cands = []
    for seg_start, seg in DATA:
        n = len(seg)
        for o in range(0, n - 0x28, 8):
            ptr, = struct.unpack_from("<Q", seg, o)
            if not is_heap(ptr):
                continue
            for (num_off, max_off, ch_off) in LAYOUTS:
                if o + max(num_off, max_off, ch_off) + 4 > n:
                    continue
                num, = struct.unpack_from("<i", seg, o + num_off)
                mx, = struct.unpack_from("<i", seg, o + max_off)
                ch, = struct.unpack_from("<i", seg, o + ch_off)
                if not (10000 <= num <= 2_000_000):
                    continue
                if not (num <= mx <= 4_000_000):
                    continue
                if not (1 <= ch <= 4096):
                    continue
                cands.append((seg_start + o, ptr, num, mx, ch, (num_off, max_off, ch_off)))
                break
    print("[guobj] 本地筛出的候选 Objects 槽 %d 个" % len(cands), flush=True)
    for c in cands[:10]:
        print("        slot=0x%X Objects=0x%X num=%d max=%d chunks=%d layout=%s"
              % (c[0], c[1], c[2], c[3], c[4], c[5]))

    if not cands:
        sys.exit("没候选：可能 NumElements 不在 1 万以上，或布局不同（可在 LAYOUTS 里加组合）")

    # ---------- ③ 验证 chunk0 → UObject → vtable
    c0 = batch(drv, [(c[1], 8) for c in cands], tmo=3.0)
    step2 = []
    for c, b in zip(cands, c0):
        if not b or len(b) < 8:
            continue
        chunk0, = struct.unpack("<Q", b)
        if is_heap(chunk0):
            step2.append((c, chunk0))
    print("[guobj] chunk0 是堆的候选 %d" % len(step2), flush=True)

    o0 = batch(drv, [(ch0, 8) for _, ch0 in step2], tmo=3.0)
    step3 = []
    for (c, ch0), b in zip(step2, o0):
        if not b or len(b) < 8:
            continue
        u, = struct.unpack("<Q", b)
        if is_heap(u):
            vel = drv.ptr(u)
            if vel and in_rdata(vel):
                step3.append((c, ch0, u, vel))
    print("[guobj] chunk0[0] 是 UObject 且 vtable 合法的候选 %d" % len(step3), flush=True)
    for c, ch0, u, vel in step3[:8]:
        print("        ★ slot=0x%X Objects=0x%X NumElements=%d NumChunks=%d chunk0=0x%X obj0=0x%X vt=0x%X"
              % (c[0], c[1], c[2], c[4], ch0, u, vel))

    if not step3:
        sys.exit("没有通过验证的候选（GUObjectArray 可能不在 .data，或需要别的布局组合）")

    c, ch0, u0, vel0 = step3[0]
    slot, Objects, num, mx, nchunks, layout = c
    print("\n[guobj] 采用 slot=0x%X  Objects=0x%X  NumElements=%d  NumChunks=%d  layout=%s"
          % (slot, Objects, num, nchunks, layout))

    # ---------- ④ 枚举对象：chunk 数组里每个元素是 chunk 指针，chunk 内是 FUObjectItem[65536/…]
    #   FUObjectItem 大小：UE4.18 = 0x10（UObject* + int32*3）
    ITEM = 0x10
    CHUNK_ITEMS = 0x10000 // ITEM
    nch = min(nchunks, 64)
    chblobs = batch(drv, [(Objects, 8 * nch)], tmo=3.0)
    chunks = []
    if chblobs and chblobs[0]:
        chunks = [struct.unpack_from("<Q", chblobs[0], i * 8)[0] for i in range(len(chblobs[0]) // 8)]
    chunks = [x for x in chunks if is_heap(x)]
    print("[guobj] 可用 chunk %d 个" % len(chunks), flush=True)

    objs = []
    want = args.max_obj
    for ci, chbase in enumerate(chunks):
        if len(objs) >= want:
            break
        take = min(CHUNK_ITEMS, (num - ci * CHUNK_ITEMS) if num else CHUNK_ITEMS)
        if take <= 0:
            break
        blob = drv.read(chbase, take * ITEM)
        if not blob:
            continue
        for i in range(len(blob) // ITEM):
            u, = struct.unpack_from("<Q", blob, i * ITEM)
            if is_heap(u):
                objs.append(u)
        print("        chunk %d: 累计对象 %d" % (ci, len(objs)), flush=True)
    print("[guobj] 枚举到对象 %d 个" % len(objs), flush=True)
    if not objs:
        sys.exit("没枚举到对象")

    # ---------- ⑤ 读每个对象的窗口，找"像 ULevel 的对象"（TArray<AActor*> 且 Actor->Outer==自己）
    sample = objs[:min(len(objs), 4000)]
    wins = batch(drv, [(u, 0x280) for u in sample], tmo=3.0)
    triples = []
    for u, b in zip(sample, wins):
        if not b or len(b) < 0x120:
            continue
        for o in range(0, len(b) - 16, 8):
            d2, n2, m2 = struct.unpack_from("<Qii", b, o)
            if is_heap(d2) and 5 <= n2 <= 4000 and n2 <= m2 <= 4000:
                triples.append((u, o, d2, n2))
                break
    print("[guobj] 窗口里有 TArray 的对象 %d" % len(triples), flush=True)

    arr = batch(drv, [(d2, 8 * min(n2, 4)) for _, _, d2, n2 in triples], tmo=3.0)
    refs = []
    for ti, ((u, o, d2, n2), b) in enumerate(zip(triples, arr)):
        if not b:
            continue
        for i in range(len(b) // 8):
            a, = struct.unpack_from("<Q", b, i * 8)
            if is_heap(a):
                refs.append((ti, a))
    heads = batch(drv, [(a, 0x60) for _, a in refs], tmo=3.0)
    votes = {}
    for (ti, a), h in zip(refs, heads):
        if not h or len(h) < 0x58:
            continue
        avt, = struct.unpack_from("<Q", h, 0)
        if not in_rdata(avt):
            continue
        u = triples[ti][0]
        for off in range(0, len(h) - 8, 8):
            q, = struct.unpack_from("<Q", h, off)
            if q == u:
                votes[ti] = votes.get(ti, 0) + 1
                break
    good = [(triples[ti], ok) for ti, ok in sorted(votes.items(), key=lambda kv: -kv[1]) if ok >= 2]
    print("[guobj] 像 ULevel 的对象 %d 个" % len(good), flush=True)
    for (u, o, d2, n2), ok in good[:10]:
        print("        Level? obj=0x%X actors_off=0x%X Data=0x%X num=%d ok=%d" % (u, o, d2, n2, ok))

    if good:
        (u, o, d2, n2), ok = good[0]
        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        off_j["guobject"] = {"Slot": slot, "Objects": Objects, "NumElements": num,
                             "NumChunks": nchunks, "ItemSize": ITEM}
        off_j.setdefault("ulevel", {})["Actors"] = o
        off_j["_level_va"] = u
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("\n[guobj] 已写入 offsets.json：GUObjectArray + Level(0x%X) actors_off=0x%X" % (u, o))

    # 反查 World：谁指向这个 Level
    if good:
        (u, o, d2, n2), _ = good[0]
        drv.cmd("findptrs 0x%X" % u, wait=r"findptrs\] done", timeout=25.0)
        txt = open(os.path.join(os.environ["ProgramData"], "sc_findptrs.txt"), "rb").read().decode("utf-8", "replace")
        slots = [int(x, 16) for x in re.findall(r"addr=0x([0-9A-Fa-f]+)", txt)]
        print("[guobj] 指向 Level 的槽 %d 个（其中 .data 内的）" % len(slots))
        for s in slots[:6]:
            if base <= s < base + info.size_of_image:
                w = drv.ptr(s)
                print("        slot=0x%X → W=0x%X" % (s, w or 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
