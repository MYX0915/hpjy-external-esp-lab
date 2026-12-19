# -*- coding: utf-8 -*-
r"""
UWorld 定位（最终版：全流程批量化 + 磁盘缓存）

前面几版慢的根因都记录在这里，避免重复踩：
  1. 逐个候选读 [V]（散落访问 11ms/段）→ 30 万候选 = 一小时
  2. 按"堆段"整段 dump → 大量窗口地址未映射，探活一次 1.2s
  3. 用 >=4GB 过滤堆指针 → 这游戏堆在低地址（实测 V≈0x0E_xxxxxx），全被滤掉

本版流程（每步都是"批量 128 段/次"，或本地 numpy 计算）：
  ① sigscan exe .text 的 6 种 `mov reg,[rip+disp32]` → 落在 .data 的目标槽   [缓存]
  ② .data 整段 dump 到本地 → 槽值在本地查                                  [缓存]
  ③ 槽值 → vtable 检查（一次批量读 [V]）
  ④ 读 V 的 0x80 → 取 PersistentLevel 候选 L
  ⑤ 批量读 L 的 0x280 → 本地找 TArray{Data,Num,Max}
  ⑥ 批量读 Data 前 4 个 Actor → 批量读 Actor 头 → Outer==L 计数
  ⑦ 活体确认 PL/Levels，写 offsets.json

用法：
    python tools\\hunt_final.py                 # 首次约 3~4 分钟（含扫描），之后走缓存秒出
    python tools\\hunt_final.py --rescan        # 强制重扫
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
CACHE = os.path.join(HERE, "logs", "hunt_cache.pkl")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG_OUT = os.path.join(PD, "sc_sig.txt")
MB = 1048576

OPCODES = [(0x48, 0x8B, 0x05), (0x48, 0x8B, 0x0D), (0x48, 0x8B, 0x15),
           (0x48, 0x8B, 0x1D), (0x48, 0x8B, 0x35), (0x48, 0x8B, 0x3D)]
CAND_LEVEL = (0x30, 0x38, 0x40, 0x28, 0x48)
CAND_ACTORS = (0xA0, 0x1F0, 0xB0, 0x1B8, 0x1D0, 0x120, 0x130)


def batch(drv, ops, tmo=8.0):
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


def dump_data(drv, ranges):
    DATA = []
    for s, e in ranges:
        buf = bytearray()
        off = s
        while off < e:
            n = min(0x200000, e - off)
            b = drv.read(off, n)
            buf += b if b else bytes(n)
            off += n
        DATA.append((s, bytes(buf)))
    return DATA


def local_q(DATA, addr):
    for s, b in DATA:
        if s <= addr < s + len(b):
            o = addr - s
            return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
    return None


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
    print("[final] exe base=0x%X size=0x%X" % (base, info.size_of_image))

    # 模块 rdata（Actor 的 vtable 在 wgprojectmBase.dll）
    rdata = info.rdata_ranges(0x1000)
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if not mb or mb == base:
                continue
            try:
                rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
            except Exception:
                pass
    print("[final] 合法 vtable 段 %d" % len(rdata))

    cache = None
    if os.path.exists(CACHE) and not args.rescan:
        try:
            cache = pickle.load(open(CACHE, "rb"))
            print("[final] 用缓存（%s）" % time.strftime("%H:%M:%S", time.localtime(os.path.getmtime(CACHE))))
        except Exception:
            cache = None

    if cache is None:
        t0 = time.time()
        # ① sigscan
        hits = set()
        codes = info.code_ranges(0x1000)
        for (b1, b2, b3) in OPCODES:
            pat = "%02X %02X %02X ?? ?? ?? ??" % (b1, b2, b3)
            for s, e in codes:
                a = s
                while a < e:
                    n = min(args.chunk, e - a)
                    drv.cmd("sigscan 0x%X 0x%X %s" % (a, n, pat), wait=r"sigscan done", timeout=8.0)
                    hits.update(parse_sig())
                    a += n
            print("        %02X %02X %02X → 累计 %d (%.0fs)"
                  % (b1, b2, b3, len(hits), time.time() - t0), flush=True)
        addrs = sorted(hits)

        # ② 目标槽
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
        print("[final] 命中指令 %d → .data 目标槽 %d (%.0fs)"
              % (len(addrs), len(slots), time.time() - t0), flush=True)

        # ③ .data dump
        DATA = dump_data(drv, data_ranges)
        cache = {"slots": sorted(slots), "data": DATA}
        pickle.dump(cache, open(CACHE, "wb"))
        print("[final] 缓存已写 %s" % CACHE)

    slots = cache["slots"]
    DATA = cache["data"]

    # ④ 槽值 + vtable
    cands = []
    for s in slots:
        v = local_q(DATA, s)
        if not v or not ue4.plausible_heap_ptr(v) or info.in_image(v):
            continue
        cands.append((s, v))
    print("[final] 堆指针槽 %d" % len(cands), flush=True)

    vt = batch(drv, [(v, 8) for _, v in cands])
    keep = []
    for (s, v), b in zip(cands, vt):
        if not b or len(b) < 8:
            continue
        val, = struct.unpack("<Q", b)
        if any(rs <= val < re_ for rs, re_ in rdata):
            keep.append((s, v, val))
    print("[final] vtable 合格 %d" % len(keep), flush=True)
    if not keep:
        sys.exit("没有 vtable 合格的槽")

    # ⑤ V 的 0x80 → L 候选
    w80 = batch(drv, [(v, 0x80) for _, v, _ in keep])
    pairs = []          # (slot, V, l_off, L)
    for (s, v, val), b in zip(keep, w80):
        if not b or len(b) < 0x50:
            continue
        for off in CAND_LEVEL:
            if off + 8 > len(b):
                continue
            l, = struct.unpack_from("<Q", b, off)
            if ue4.plausible_heap_ptr(l) and not info.in_image(l):
                pairs.append((s, v, off, l))
    print("[final] L 候选 %d 个（来自 %d 个槽）" % (len(pairs), len({p[0] for p in pairs})), flush=True)
    if not pairs:
        sys.exit("槽的 0x30/0x38/0x40 处没有堆指针")

    # ⑥ 批量读 L 的 0x280（按 L 去重，短超时容忍未映射）
    uniq = {}
    for s, v, off, l in pairs:
        uniq.setdefault(l, []).append((s, v, off))
    ls = list(uniq.keys())
    print("[final] 去重后 L %d 个" % len(ls), flush=True)
    lread = batch(drv, [(l, 0x280) for l in ls], tmo=2.0)
    triples = []        # (slot,V,l_off,L,actors_off,num,Data)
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
        if not best:
            continue
        for s, v, off in uniq[l]:
            triples.append((s, v, off, l, best[1], best[2], best[3]))
    print("[final] 带 TArray 的 L %d 个" % len(triples), flush=True)
    if not triples:
        sys.exit("L 里没有 TArray")

    # ⑦ 批量读 Data 前 4 个 Actor，再读 Actor 头
    arr = batch(drv, [(d2, 8 * min(n2, 4)) for _, _, _, _, _, n2, d2 in triples])
    actor_refs = []
    for ti, ((s, v, off, l, ao, n2, d2), b) in enumerate(zip(triples, arr)):
        if not b:
            continue
        for i in range(len(b) // 8):
            a, = struct.unpack_from("<Q", b, i * 8)
            if ue4.plausible_heap_ptr(a):
                actor_refs.append((ti, a))
    heads = batch(drv, [(a, 0x28) for _, a in actor_refs])
    votes = {}
    for (ti, a), h in zip(actor_refs, heads):
        if not h or len(h) < 0x28:
            continue
        avt, = struct.unpack_from("<Q", h, 0)
        outer, = struct.unpack_from("<Q", h, 0x20)
        if any(rs <= avt < re_ for rs, re_ in rdata) and outer == triples[ti][3]:
            votes[ti] = votes.get(ti, 0) + 1
    good = [(triples[ti], ok) for ti, ok in sorted(votes.items(), key=lambda kv: -kv[1]) if ok >= 2]
    print("[final] 结构校验通过 %d 个" % len(good), flush=True)
    for (s, v, off, l, ao, n2, d2), ok in good[:10]:
        print("        slot=0x%X W=0x%X PL_off=0x%X L=0x%X actors_off=0x%X num=%d ok=%d"
              % (s, v, off, l, ao, n2, ok), flush=True)
    if not good:
        sys.exit("没有通过结构校验的候选")

    # ⑧ 活体确认 Levels 旁证 + 写 offsets.json
    for (s, v, off, l, ao, n2, d2), ok in good[:6]:
        w = drv.read(v, 0x400) or b""
        lv, lnum = None, 0
        for o in range(0, len(w) - 16, 8):
            dd, ln, lmx = struct.unpack_from("<Qii", w, o)
            if ue4.plausible_heap_ptr(dd) and 0 < ln <= 64:
                fb = drv.read(dd, 8)
                if fb and struct.unpack("<Q", fb)[0] == l:
                    lv, lnum = o, ln
                    break
        print("[final] 确认 slot=0x%X W=0x%X L=0x%X PL=0x%X Levels=%s(n=%d) Actors=0x%X num=%d"
              % (s, v, l, off, hex(lv) if lv is not None else "-", lnum, ao, n2))

        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        off_j.setdefault("uworld", {})
        off_j["uworld"]["PersistentLevel"] = off
        off_j["uworld"]["Levels"] = lv
        off_j.setdefault("ulevel", {})["Actors"] = ao
        off_j["gworld_va"] = v
        off_j["_slot_va"] = s
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("\n[final] 写入 offsets.json:")
        print("        gworld_va=0x%X  slot=0x%X  PersistentLevel=0x%X  Actors=0x%X  num=%d"
              % (v, s, off, ao, n2))
        print("下一步： python tools\\discover.py slot 0x%X" % s)
        print("        python tools\\discover.py origin")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
