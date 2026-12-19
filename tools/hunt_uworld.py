# -*- coding: utf-8 -*-
r"""
UWorld 定位（numpy 向量化 + 分窗口 dump）

成本：rdm 读 128 个**散落**地址 ≈ 1.4s（11ms/段）；读 2MB **连续** ≈ 20~40ms。
所以先把 .data 和候选堆窗口整段读进来，筛选在本地做（numpy 向量化），
只对少量幸存者做活体确认。

筛选链：
    ① .data 里 16 字节对齐、落在堆段、不在映像内的 qword → 候选槽 (slot, V)
    ② 取 [V]（对象首 8 字节）必须落在 exe 只读段 → vtable 合格
    ③ 对象窗口里出现 TArray{Data,Num,Max}（Num 3~4000）→ 批量读 Data 前 4 个 Actor
    ④ Actor 头 [0]==vtable 且 [0x20]==V（Outer==Level）≥2 → 认定是 ULevel
    ⑤ 活体读 slot → W；在 W 窗口里找 L 的偏移（PersistentLevel）与 Levels[0] 旁证
    ⑥ 写 offsets.json（gworld_va / _slot_va / PersistentLevel / Levels / Actors）

用法：
    python tools\hunt_uworld.py                  # 默认 4 × 64MB 窗口
    python tools\hunt_uworld.py --windows 8      # 更多窗口
    python tools\hunt_uworld.py --band 0x1       # 只在某个高32位段内找
    python tools\hunt_uworld.py --list           # 只看候选分布
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402
from lib import ue4                          # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CHUNK = 0x40000      # 256KB：小步长，遇到无效页能快速跳过
MB = 1048576


def read_range(drv, lo, size, label=""):
    """自适应读：先 4KB 探活，通了再按 2MB 大块读；不通就跳过这页。
    目的：避开"向未映射页发起大块读"导致的长时间等待。"""
    import time as _t
    buf = bytearray(size)
    got = 0
    off = 0
    t0 = _t.time()
    big = 0x200000
    while off < size:
        if not drv.read_batch([(lo + off, 0x1000)], timeout=1.2)[0]:
            off += 0x1000
            continue
        n = min(big, size - off)
        b = drv.read_batch([(lo + off, n)], timeout=4.0)[0]
        if b:
            buf[off:off + len(b)] = b
            got += len(b)
            off += max(len(b), 0x1000)
        else:
            off += 0x1000
        if label and (off % (0x400000) == 0) and off:
            print("       %s %.0f%% (%.1fs, got %.1f MB)"
                  % (label, 100.0 * off / size, _t.time() - t0, got / MB), flush=True)
    return buf, got

def read_batch_all(drv, ops):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128]))
    return out


def in_ranges(vals, ranges):
    m = np.zeros(vals.shape, dtype=bool)
    for s, e in ranges:
        m |= (vals >= s) & (vals < e)
    return m


def load_offsets():
    try:
        return json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", type=int, default=4, help="读几个窗口")
    ap.add_argument("--at", default=None, help="只读这一个窗口，如 0x14000000")
    ap.add_argument("--win-mb", type=int, default=64)
    ap.add_argument("--band", default=None, help="只在这个高32位段里找，如 0x1")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--max-cand", type=int, default=1500, help="单窗口最多验证多少个 vtable 候选")
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（先确认游戏在跑 + run\\52-gen-check.cmd）")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    rdata = info.rdata_ranges(0x1000)
    # 关键：Actor 的 vtable 落在游戏模块 wgprojectmBase.dll，不在 exe 的 .rdata
    # 所以把所有已加载模块的只读段都合进"合法 vtable 段"
    try:
        drv.cmd("peb", wait=r"\[inject\] peb=", timeout=5.0)
        import re as _re
        m = _re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
        if m:
            peb = int(m.group(1), 16)
            for name, mb, msz in pemod.enumerate_modules(drv, peb):
                if not mb or mb == base:
                    continue
                try:
                    mi = pemod.from_memory(drv, mb)
                except Exception:
                    continue
                rs = mi.rdata_ranges(0x1000)
                if rs:
                    rdata += rs
                    print("       + 模块 %-24s base=0x%X rdata 段 %d" % (name, mb, len(rs)))
    except Exception as e:
        print("[hunt] 模块枚举失败: %s" % e)
    print("[hunt] exe base=0x%X  合法 vtable 段合计 %d" % (base, len(rdata)))

    # ---------- ① .data
    s_list, v_list = [], []
    for s, e in info.data_ranges(0x10000):
        blob, got = read_range(drv, s, e - s)
        arr = np.frombuffer(bytes(blob), dtype=np.uint64)
        addr = s + np.arange(arr.size, dtype=np.uint64) * 8
        ok = (arr >= 0x10000) & (arr < 0x7FFF_FFFF_FFFF) & ((arr & 0xF) == 0)
        ok &= ~((arr >= base) & (arr < base + info.size_of_image))
        s_list.append(addr[ok])
        v_list.append(arr[ok])
        print("       .data 0x%X  %.1f MB 候选 %d" % (s, got / MB, int(ok.sum())), flush=True)
    slots = np.concatenate(s_list)
    vals = np.concatenate(v_list)
    print("[hunt] .data 候选槽 %d" % slots.size, flush=True)

    bands, counts = np.unique(vals >> np.uint64(32), return_counts=True)
    order = np.argsort(-counts)
    print("[hunt] 段分布（前 10）：")
    for i in order[:10]:
        print("        band 0x%08X : %d" % (int(bands[i]), int(counts[i])))
    if args.list:
        return 0

    if args.band:
        m = (vals >> np.uint64(32)) == np.uint64(int(args.band, 0))
        vs_all, ss_all = vals[m], slots[m]
    else:
        vs_all, ss_all = vals, slots

    # ---------- ② 选窗口（按候选密度；跳过低地址：0~256MB 基本是空页/PEB）
    win = args.win_mb * MB
    hm = (vs_all >= 0x10000000) & (vs_all < 0x10_00000000)
    vs_all, ss_all = vs_all[hm], ss_all[hm]
    print("[hunt] 落在 [256MB,64GB) 的候选 %d" % vs_all.size, flush=True)
    b = (vs_all // np.uint64(win)).astype(np.int64)
    cnt = np.bincount(b)
    ranked = np.argsort(-cnt)
    wins = []
    for bi in ranked:
        if cnt[bi] < 512 or len(wins) >= args.windows:
            break
        wins.append(int(bi) * win)
    print("[hunt] 选窗口：%s" % ", ".join("0x%X" % w for w in sorted(wins)), flush=True)

    for lo in sorted(wins):
        m = (vs_all >= lo) & (vs_all < lo + win)
        vs, ss = vs_all[m], ss_all[m]
        print("\n[hunt] == 窗口 0x%X : %d 候选 ==" % (lo, vs.size), flush=True)
        heap, got = read_range(drv, lo, win)
        arr = np.frombuffer(bytes(heap), dtype=np.uint64)
        idx = ((vs - np.uint64(lo)) // np.uint64(8)).astype(np.int64)
        okidx = idx < arr.size
        vt = np.zeros(vs.shape, dtype=np.uint64)
        vt[okidx] = arr[idx[okidx]]
        keep = in_ranges(vt, rdata)
        print("       vtable 命中 %d / %d" % (int(keep.sum()), vs.size), flush=True)
        if not keep.any():
            continue
        cand = [(int(ss[i]), int(vs[i])) for i in np.nonzero(keep)[0]][:args.max_cand]

        def lread(addr, n):
            o = addr - lo
            if o < 0 or o + n > len(heap):
                return None
            return bytes(heap[o:o + n])

        # ---------- ③ 本地找 TArray 三元组
        triples = []
        for slot, v in cand:
            w = lread(v, 0x800)
            if not w:
                continue
            for off in range(0, len(w) - 16, 8):
                data, num, mx = struct.unpack_from("<Qii", w, off)
                if not ue4.plausible_heap_ptr(data) or (data & 7):
                    continue
                if num < 3 or num > 4000 or mx < num or mx > 4000:
                    continue
                triples.append((slot, v, off, data, num))
                break
        print("       TArray 三元组 %d 个" % len(triples), flush=True)
        if not triples:
            continue

        # ---------- ④ 批量读 Actor 数组 + Actor 头
        res = read_batch_all(drv, [(d, 8 * min(n, 4)) for _, _, _, d, n in triples])
        per, actors = [], []
        for (slot, v, off, data, num), r in zip(triples, res):
            ti = len(per)
            per.append((slot, v, off, num))
            if not r:
                continue
            for i in range(len(r) // 8):
                a, = struct.unpack_from("<Q", r, i * 8)
                if ue4.plausible_heap_ptr(a):
                    actors.append((ti, a))
        heads = read_batch_all(drv, [(a, 0x28) for _, a in actors])
        votes = {}
        for (ti, a), h in zip(actors, heads):
            if not h or len(h) < 0x28:
                continue
            avt, = struct.unpack_from("<Q", h, 0)
            outer, = struct.unpack_from("<Q", h, 0x20)
            if in_ranges(np.array([avt], dtype=np.uint64), rdata)[0] and outer == per[ti][1]:
                votes[ti] = votes.get(ti, 0) + 1
        levels = [(per[ti][0], per[ti][1], per[ti][2], per[ti][3], ok)
                  for ti, ok in sorted(votes.items(), key=lambda kv: -kv[1]) if ok >= 2]
        print("       Level 命中 %d 个" % len(levels), flush=True)
        for slot, L, off, num, ok in levels[:6]:
            print("        slot=0x%X L=0x%X actors_off=0x%X num=%d ok=%d"
                  % (slot, L, off, num, ok), flush=True)
        if not levels:
            continue

        # ---------- ⑤ 活体确认
        for slot, L, off, num, ok in levels[:6]:
            W = drv.ptr(slot)
            if not W:
                print("        slot=0x%X 活体读失败（可能已失效）" % slot)
                continue
            w = drv.read(W, 0x600) or b""
            pl = None
            for o in range(0, len(w) - 8, 8):
                l, = struct.unpack_from("<Q", w, o)
                if l == L:
                    pl = o
                    break
            lv, lnum = None, 0
            w2 = drv.read(W, 0x400) or b""
            for o in range(0, len(w2) - 16, 8):
                dd, ln, lmx = struct.unpack_from("<Qii", w2, o)
                if 0x10000 <= dd < 0x7FFF_FFFF_FFFF and 0 < ln <= 64:
                    fb = drv.read(dd, 8)
                    if fb and struct.unpack("<Q", fb)[0] == L:
                        lv, lnum = o, ln
                        break
            print("       确认 slot=0x%X → W=0x%X L=0x%X PL=%s Levels=%s(n=%d)"
                  % (slot, W, L, hex(pl) if pl is not None else "-",
                     hex(lv) if lv is not None else "-", lnum), flush=True)
            if pl is None:
                continue

            off_j = load_offsets()
            off_j.setdefault("uworld", {})
            off_j["uworld"]["PersistentLevel"] = pl
            off_j["uworld"]["Levels"] = lv
            off_j.setdefault("ulevel", {})["Actors"] = off
            off_j["gworld_va"] = W
            off_j["_slot_va"] = slot
            json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            print("\n[hunt] 写入 offsets.json:")
            print("       gworld_va=0x%X  slot=0x%X  PersistentLevel=0x%X  Actors=0x%X  num=%d"
                  % (W, slot, pl, off, num))
            print("下一步： python tools\\discover.py slot 0x%X" % slot)
            return 0

    print("\n[hunt] 没找到。加大 --windows 或用 --band 指定段再试")
    return 1


if __name__ == "__main__":
    sys.exit(main())
