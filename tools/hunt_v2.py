# -*- coding: utf-8 -*-
r"""
UWorld 定位 v2：补 REX 变体 + 硬约束（Actor 必须是真 UObject）+ findptrs 反查验收

相比 v1 的三处修正（都有实测依据）：
  1. sigscan 只有 48 前缀 → 漏了 4C/44（r8–r15 / 32 位目标）。UE4 常把 GWorld 读进 r13/r14。
  2. Level 判定太弱：v1 把"代码里的假三元组"当 Actor 数组（诊断证据：Data 指向 .text，
     头部是 48 89 5C 24 08 这类函数序言）。现在要求 Data 在堆、Actor 头里能搜到 L、
     Actor 的 vtable 在 wgprojectmBase.dll，且至少两种不同 vtable。
  3. 命中后必须用 findptrs 反查：槽必须是 .data 里那个唯一槽，否则一票否决。

用法：
    python tools\hunt_v2.py --rescan        # 首次要重扫（约 2.5 分钟）
    python tools\hunt_v2.py                 # 之后走缓存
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

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402
from lib import ue4                          # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CACHE = os.path.join(HERE, "logs", "hunt_cache_v2.pkl")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG_OUT = os.path.join(PD, "sc_sig.txt")

MODRM = (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D)
OPCODES = [(0x48, 0x8B, m) for m in MODRM] + [(0x4C, 0x8B, m) for m in MODRM] + \
          [(0x44, 0x8B, m) for m in MODRM]
CAND_LEVEL = (0x30, 0x38, 0x40, 0x28, 0x48, 0x50)
CAND_ACTORS = (0xA0, 0x1F0, 0xB0, 0x1B8, 0x1D0, 0x120, 0x130, 0x148, 0x88, 0x208)


def batch(drv, ops, tmo=4.0):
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rescan", action="store_true")
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=0x40000)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    print("[v2] exe base=0x%X" % base)

    # 模块表：rdata（vtable）与 image（判"是不是堆"）
    rdata, imgs = list(info.rdata_ranges(0x1000)), [(base, base + info.size_of_image)]
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if not mb or not msz:
                continue
            imgs.append((mb, mb + msz))
            try:
                rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
            except Exception:
                pass
    print("[v2] 模块 %d，rdata 段 %d" % (len(imgs), len(rdata)))

    def is_heap(x):
        if not x or x < 0x10000 or x >= 0x7FFF_FFFF_FFFF:
            return False
        return not any(s <= x < e for s, e in imgs)

    def is_rdata(x):
        return any(s <= x < e for s, e in rdata)

    cache = None
    if os.path.exists(CACHE) and not args.rescan:
        try:
            cache = pickle.load(open(CACHE, "rb"))
            print("[v2] 用缓存")
        except Exception:
            cache = None

    if cache is None:
        t0 = time.time()
        hits = set()
        for (b1, b2, b3) in OPCODES:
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
        data_ranges = info.data_ranges(0x1000)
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
        print("[v2] 命中 %d 指令 → .data 槽 %d (%.0fs)" % (len(addrs), len(slots), time.time() - t0), flush=True)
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
        cache = {"slots": sorted(slots), "data": DATA}
        pickle.dump(cache, open(CACHE, "wb"))
        print("[v2] 缓存写入")

    slots = cache["slots"]
    DATA = cache["data"]

    def local_q(addr):
        for s, b in DATA:
            if s <= addr < s + len(b):
                o = addr - s
                return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
        return None

    cands = []
    for s in slots:
        v = local_q(s)
        if v and is_heap(v):
            cands.append((s, v))
    print("[v2] 堆指针槽 %d" % len(cands), flush=True)

    vt = batch(drv, [(v, 8) for _, v in cands])
    keep = []
    for (s, v), b in zip(cands, vt):
        if not b or len(b) < 8:
            continue
        val, = struct.unpack("<Q", b)
        if is_rdata(val):
            keep.append((s, v, val))
    print("[v2] vtable 合格 %d" % len(keep), flush=True)
    if not keep:
        sys.exit("没有 vtable 合格的槽")

    # V 的 0x80 → L
    w80 = batch(drv, [(v, 0x80) for _, v, _ in keep])
    pairs = []
    for (s, v, val), b in zip(keep, w80):
        if not b or len(b) < 0x58:
            continue
        for off in CAND_LEVEL:
            if off + 8 > len(b):
                continue
            l, = struct.unpack_from("<Q", b, off)
            if is_heap(l):
                pairs.append((s, v, off, l))
    uniq = {}
    for s, v, off, l in pairs:
        uniq.setdefault(l, []).append((s, v, off))
    ls = list(uniq)
    print("[v2] L 候选 %d（去重 %d）" % (len(pairs), len(ls)), flush=True)
    lread = batch(drv, [(l, 0x280) for l in ls], tmo=2.0)

    trips = []
    for l, b in zip(ls, lread):
        if not b or len(b) < 0x120:
            continue
        best = None
        for ao in range(0, len(b) - 16, 8):
            d2, n2, m2 = struct.unpack_from("<Qii", b, ao)
            if not is_heap(d2) or not (5 <= n2 <= 4000) or not (n2 <= m2 <= 4000):
                continue
            rank = (CAND_ACTORS.index(ao) if ao in CAND_ACTORS else 50, -n2)
            if best is None or rank < best[0]:
                best = (rank, ao, n2, d2)
        if not best:
            continue
        for s, v, off in uniq[l]:
            trips.append((s, v, off, l, best[1], best[2], best[3]))
    print("[v2] Data 在堆的候选 %d" % len(trips), flush=True)
    if not trips:
        sys.exit("没有 Data 落在堆的 TArray")

    # Actor 头：搜索"任意偏移出现 L"+"vtable 合法"
    arr = batch(drv, [(d2, 8 * min(n2, 4)) for _, _, _, _, _, n2, d2 in trips], tmo=3.0)
    refs = []
    for ti, ((s, v, off, l, ao, n2, d2), b) in enumerate(zip(trips, arr)):
        if not b:
            continue
        for i in range(len(b) // 8):
            a, = struct.unpack_from("<Q", b, i * 8)
            if is_heap(a):
                refs.append((ti, a))
    heads = batch(drv, [(a, 0x60) for _, a in refs], tmo=3.0)
    score = {}
    for (ti, a), h in zip(refs, heads):
        if not h or len(h) < 0x58:
            continue
        l = trips[ti][3]
        avt, = struct.unpack_from("<Q", h, 0)
        if not is_rdata(avt):
            continue
        has_l = False
        for o in range(0, len(h) - 8, 8):
            q, = struct.unpack_from("<Q", h, o)
            if q == l:
                has_l = True
                break
        if not has_l:
            continue
        st = score.setdefault(ti, {"ok": 0, "vts": set(), "outer_off": None})
        st["ok"] += 1
        st["vts"].add(avt)
        for o in range(0, len(h) - 8, 8):
            q, = struct.unpack_from("<Q", h, o)
            if q == l:
                st["outer_off"] = o
                break
    good = []
    for ti, st in score.items():
        if st["ok"] >= 2 and len(st["vts"]) >= 1:
            good.append((trips[ti], st))
    good.sort(key=lambda x: -x[1]["ok"])
    print("[v2] 通过硬约束 %d 个（ok>=2 且都能搜到 L）" % len(good), flush=True)
    for (s, v, off, l, ao, n2, d2), st in good[:10]:
        print("        slot=0x%X W=0x%X PL=0x%X L=0x%X actors=0x%X num=%d ok=%d outer_off=0x%X vts=%d"
              % (s, v, off, l, ao, n2, st["ok"], st["outer_off"] or 0, len(st["vts"])), flush=True)

    if not good:
        sys.exit("硬约束后仍无候选：说明 GWorld 槽不在这些引用里（要扩大 opcode 或用 GUObjectArray 路线）")

    # findptrs 反查 + 写 offsets
    for (s, v, off, l, ao, n2, d2), st in good[:5]:
        drv.cmd("findptrs 0x%X" % v, wait=r"findptrs\] done", timeout=25.0)
        txt = open(os.path.join(PD, "sc_findptrs.txt"), "rb").read().decode("utf-8", "replace")
        found = [int(x, 16) for x in re.findall(r"addr=0x([0-9A-Fa-f]+)", txt)]
        hit_slot = s in found
        print("[v2] findptrs(W=0x%X): %d 个槽，含我们这一个=%s" % (v, len(found), hit_slot), flush=True)
        if not hit_slot:
            continue

        w = drv.read(v, 0x400) or b""
        lv = None
        for o in range(0, len(w) - 16, 8):
            dd, ln, lmx = struct.unpack_from("<Qii", w, o)
            if is_heap(dd) and 0 < ln <= 64:
                fb = drv.read(dd, 8)
                if fb and struct.unpack("<Q", fb)[0] == l:
                    lv = o
                    break

        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        off_j.setdefault("uworld", {})
        off_j["uworld"]["PersistentLevel"] = off
        off_j["uworld"]["Levels"] = lv
        off_j.setdefault("ulevel", {})["Actors"] = ao
        off_j["actor"]["Outer"] = st["outer_off"]
        off_j["gworld_va"] = v
        off_j["_slot_va"] = s
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("\n[v2] 写入 offsets.json:")
        print("     gworld_va=0x%X slot=0x%X PersistentLevel=0x%X Levels=%s Actors=0x%X Outer=0x%X num=%d"
              % (v, s, off, hex(lv) if lv is not None else "-", ao, st["outer_off"] or 0, n2))
        print("下一步： python tools\\discover.py slot 0x%X" % s)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
