# -*- coding: utf-8 -*-
r"""
最后一块拼图：扫 LEA（48/4C 8D）找全局变量的**地址**，而不是它指向的对象

为什么之前的 sigscan 全废：
    我们扫的是 `mov reg, [rip+disp]`（8B）——拿到的是**变量里的值**；
    而 GUObjectArray / GNames 这类全局结构体，代码里几乎都用
    `lea reg, [rip+disp]`（8D）来取它的**地址**。8D 一次都没扫过。

拿到"全局变量的地址"后，判定全都能在**本地 .data 缓存**里完成（零驱动读）：

  GUObjectArray（UE4.18）
      +0x10 FUObjectItem** Objects   （堆）
      +0x18 int32 MaxElements
      +0x1C int32 NumElements        （1 万 ~ 200 万）
      +0x20 int32 MaxChunks
      +0x24 int32 NumChunks          （1 ~ 4096）
    最后一步才需要读驱动：Objects[0]（chunk0）→ chunk0[0] 是 UObject 且 vtable 合法

  GNames（TNameEntryArray, 4.18）
      +0x00 FNameEntry** Chunks 或 指向指针数组的指针
      A[0] → 内容以 "None" 开头

用法：
    python tools\hunt_globals.py            # 扫 LEA 并测试两类全局
    python tools\hunt_globals.py --mov-too   # 顺便把 mov(8B) 的槽也一起测
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CACHE_MOV = os.path.join(HERE, "logs", "hunt_cache_v2.pkl")
CACHE_LEA = os.path.join(HERE, "logs", "lea_cache.pkl")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG_OUT = os.path.join(PD, "sc_sig.txt")

MODRM = (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D)
LEA = [(0x48, 0x8D, m) for m in MODRM] + [(0x4C, 0x8D, m) for m in MODRM]


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def parse_sig():
    try:
        txt = open(SIG_OUT, "rb").read().decode("utf-8", "replace")
    except OSError:
        return []
    return [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]{6,16})", txt)]


def local_q(DATA, addr):
    for s, b in DATA:
        if s <= addr < s + len(b):
            o = addr - s
            return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
    return None


def local_i32(DATA, addr):
    for s, b in DATA:
        if s <= addr < s + len(b):
            o = addr - s
            return struct.unpack_from("<i", b, o)[0] if o + 4 <= len(b) else None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=0x40000)
    ap.add_argument("--mov-too", action="store_true")
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    print("[globals] exe base=0x%X" % base)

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

    # ---------- .data 缓存
    if os.path.exists(CACHE_MOV):
        DATA = pickle.load(open(CACHE_MOV, "rb"))["data"]
    else:
        data_ranges = info.data_ranges(0x1000)
        DATA = []
        for s, e in data_ranges:
            buf = bytearray()
            off = s
            while off < e:
                n = min(0x200000, e - off)
                bb = drv.read(off, n)
                buf += bb if bb else bytes(n)
                off += n
            DATA.append((s, bytes(buf)))
    data_ranges = [(s, s + len(b)) for s, b in DATA]
    print("[globals] .data 段 %d（%.1f MB）" % (len(DATA), sum(len(b) for _, b in DATA) / 1048576))

    # ---------- LEA 扫描
    if os.path.exists(CACHE_LEA):
        lea_slots = pickle.load(open(CACHE_LEA, "rb"))["slots"]
        print("[globals] LEA 槽用缓存：%d" % len(lea_slots))
    else:
        t0 = time.time()
        hits = set()
        for (b1, b2, b3) in LEA:
            pat = "%02X %02X %02X ?? ?? ?? ??" % (b1, b2, b3)
            for s, e in info.code_ranges(0x1000):
                a = s
                while a < e:
                    n = min(args.chunk, e - a)
                    drv.cmd("sigscan 0x%X 0x%X %s" % (a, n, pat), wait=r"sigscan done", timeout=8.0)
                    hits.update(parse_sig())
                    a += n
            print("        %02X %02X %02X → %d (%.0fs)" % (b1, b2, b3, len(hits), time.time() - t0), flush=True)
        addrs = sorted(hits)
        disp = batch(drv, [(a + 3, 4) for a in addrs])
        slots = set()
        for a, b in zip(addrs, disp):
            if not b or len(b) < 4:
                continue
            d, = struct.unpack("<i", b)
            t = a + 7 + d
            for s, e in data_ranges:
                if s <= t < e:
                    slots.add(t)
                    break
        lea_slots = sorted(slots)
        pickle.dump({"slots": lea_slots}, open(CACHE_LEA, "wb"))
        print("[globals] LEA 指令 %d → .data 目标 %d (%.0fs)"
              % (len(addrs), len(lea_slots), time.time() - t0), flush=True)

    # ---------- 测试 1：GUObjectArray（字段全在本地判断）
    print("\n[globals] === 测试 GUObjectArray 结构 ===")
    gu = []
    for s in lea_slots:
        obj = local_q(DATA, s + 0x10)
        if not obj or not is_heap(obj):
            continue
        mx = local_i32(DATA, s + 0x18)
        num = local_i32(DATA, s + 0x1C)
        mch = local_i32(DATA, s + 0x20)
        nch = local_i32(DATA, s + 0x24)
        if mx is None or num is None or nch is None:
            continue
        if not (10000 <= num <= 2_000_000):
            continue
        if not (num <= mx <= 4_000_000):
            continue
        if not (1 <= nch <= 4096):
            continue
        gu.append((s, obj, num, mx, nch))
    print("        本地通过字段判定的地址 %d 个" % len(gu))
    for s, obj, num, mx, nch in gu[:10]:
        print("        0x%X Objects=0x%X num=%d max=%d chunks=%d" % (s, obj, num, mx, nch))

    if gu:
        c0 = batch(drv, [(g[1], 8) for g in gu])
        good = []
        for g, b in zip(gu, c0):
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
            vel = drv.ptr(u)
            if vel and any(rs <= vel < re_ for rs, re_ in rdata):
                good.append((g, ch0, u, vel))
        print("        ★ chunk0[0] 验证通过：%d 个" % len(good))
        for (s, obj, num, mx, nch), ch0, u, vel in good[:6]:
            print("        ★ GUObjectArray @0x%X  Objects=0x%X Num=%d Chunks=%d  obj0=0x%X vt=0x%X"
                  % (s, obj, num, nch, u, vel))
        if good:
            (s, obj, num, mx, nch), ch0, u, vel = good[0]
            try:
                off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
            except Exception:
                off_j = {}
            off_j["guobject"] = {"Addr": s, "Objects": obj, "NumElements": num,
                                 "MaxElements": mx, "NumChunks": nch,
                                 "Chunk0": ch0, "ItemSize": 0x10}
            json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            print("        已写入 offsets.json: guobject.Addr=0x%X" % s)

    # ---------- 测试 2：GNames（A[0] 以 "None" 开头）
    print("\n[globals] === 测试 GNames（FName 表）===")
    gn = []
    for s in lea_slots:
        a = local_q(DATA, s)
        if a and is_heap(a):
            gn.append((s, a))
    print("        lea 目标里 qword 是堆指针的 %d 个" % len(gn))
    p0s = batch(drv, [(a, 0x40) for _, a in gn], tmo=3.0)
    cand = []
    for (s, a), b in zip(gn, p0s):
        if not b or len(b) < 0x10:
            continue
        p0, = struct.unpack_from("<Q", b, 0)
        p1, = struct.unpack_from("<Q", b, 8)
        if is_heap(p0) and is_heap(p1) and p0 != p1:
            cand.append((s, a, p0))
    print("        两级指针候选 %d 个" % len(cand))
    blobs = batch(drv, [(p0, 0x40) for _, _, p0 in cand], tmo=3.0)
    names = []
    for (s, a, p0), b in zip(cand, blobs):
        if b and b"None" in b[:0x40]:
            names.append((s, a, p0, b[:24]))
    print("        ★ A[0] 含 'None' 的 %d 个" % len(names))
    for s, a, p0, head in names[:6]:
        print("        ★ GNames @0x%X  A=0x%X  head=%r" % (s, a, head))
    if names:
        s, a, p0, head = names[0]
        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        off_j["gnames"] = {"Addr": s, "Array": a}
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("        已写入 offsets.json: gnames.Addr=0x%X" % s)

    if not gu and not names:
        print("\n[globals] 两类都没命中：LEA 目标里没有 GUObjectArray/GNames 的标准形态")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
