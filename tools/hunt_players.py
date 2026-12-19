# -*- coding: utf-8 -*-
r"""
玩家实体表定位（不依赖 UWorld）

为什么换路线：v1/v2 在 20 万个 `mov reg,[rip+disp]` 引用里都没能得到通过硬约束的 UWorld
（见 logs/v2_1.txt）。与其继续猜 GWorld 槽，不如直接找"玩家实体表"——
ESP 真正需要的就是它，UWorld 只是 UE4 的常规入口。

判据（都很便宜，基于已有的 .data 本地缓存）：
  ① .data 里存在 TArray{Data,Num,Max}：Data 在堆、3 <= Num <= 400、Num <= Max <= 400
  ② Data 前几个元素是堆指针
  ③ 这些元素的 [0]（vtable）落在某个模块的只读段，且**多个元素 vtable 相同**
     （玩家表里全是同一个类：STExtraPlayerCharacter 之类）
  ④ 打分 = 相同 vtable 的元素数（越大越像实体表）

用法：
    python tools\hunt_players.py
    python tools\hunt_players.py --min 5 --max 400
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


def batch(drv, ops, tmo=4.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", type=int, default=3)
    ap.add_argument("--max", type=int, default=400)
    ap.add_argument("--top", type=int, default=12)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    rdata, imgs = list(info.rdata_ranges(0x1000)), [(base, base + info.size_of_image)]
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    mods = {}
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if not mb or not msz:
                continue
            imgs.append((mb, mb + msz))
            mods[(mb, mb + msz)] = nm
            try:
                rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
            except Exception:
                pass
    print("[players] 模块 %d  rdata 段 %d" % (len(imgs), len(rdata)))

    def is_heap(x):
        return bool(x) and 0x10000 <= x < 0x7FFF_FFFF_FFFF and not any(s <= x < e for s, e in imgs)

    def rdata_owner(x):
        for s, e in rdata:
            if s <= x < e:
                for ms, me in mods:
                    if ms <= x < me:
                        return mods[(ms, me)]
                return "exe"
        return None

    if not os.path.exists(CACHE):
        sys.exit("缺缓存：先跑 python tools\\hunt_v2.py（生成 logs\\hunt_cache_v2.pkl）")
    cache = pickle.load(open(CACHE, "rb"))
    DATA = cache["data"]

    # ① 本地扫 TArray
    triples = []
    for s, b in DATA:
        for o in range(0, len(b) - 16, 8):
            d2, n2, m2 = struct.unpack_from("<Qii", b, o)
            if not is_heap(d2):
                continue
            if not (args.min <= n2 <= args.max) or not (n2 <= m2 <= args.max):
                continue
            triples.append((s + o, d2, n2))
    print("[players] .data 里像 TArray 的位置 %d" % len(triples), flush=True)

    # 按 Data 去重
    uniq = {}
    for slot, d2, n2 in triples:
        uniq.setdefault((d2, n2), []).append(slot)
    pairs = list(uniq.keys())
    print("[players] 去重后 (Data,Num) %d" % len(pairs), flush=True)

    # ② 读前 4 个元素
    arrs = batch(drv, [(d2, 8 * min(n2, 4)) for d2, n2 in pairs], tmo=3.0)
    elems = {}          # (d2,n2) -> [addr...]
    all_e = []
    for (d2, n2), b in zip(pairs, arrs):
        if not b:
            continue
        lst = []
        for i in range(len(b) // 8):
            a, = struct.unpack_from("<Q", b, i * 8)
            if is_heap(a):
                lst.append(a)
        if len(lst) >= 2:
            elems[(d2, n2)] = lst
            all_e.extend(lst)
    print("[players] 元素可读的数组 %d（元素 %d 个）" % (len(elems), len(all_e)), flush=True)

    # ③ 批量读元素 vtable
    vtmap = {}
    vts = batch(drv, [(a, 8) for a in all_e], tmo=3.0)
    for a, b in zip(all_e, vts):
        if b and len(b) >= 8:
            vtmap[a] = struct.unpack("<Q", b)[0]

    # ④ 按 (数组, vtable) 聚合打分
    results = []
    for key, lst in elems.items():
        groups = {}
        for a in lst:
            vt = vtmap.get(a)
            if vt and rdata_owner(vt):
                groups.setdefault(vt, []).append(a)
        if not groups:
            continue
        vt, members = max(groups.items(), key=lambda kv: len(kv[1]))
        results.append((len(members), key, vt, members))
    results.sort(key=lambda r: -r[0])
    print("\n[players] 候选实体表（同 vtable 元素数 / Data / Num / vtable / 模块）：")
    for cnt, (d2, n2), vt, members in results[:args.top]:
        print("    %2d 个同 vt | slot=0x%-10X Data=0x%-10X Num=%-4d vt=0x%-12X %s"
              % (cnt, uniq[(d2, n2)][0], d2, n2, vt, rdata_owner(vt)), flush=True)

    if not results:
        sys.exit("没有候选：可能需要放宽 --max")

    best_cnt, (bd, bn), bvt, bmembers = results[0]
    print("\n[players] 最佳：Data=0x%X Num=%d vt=0x%X 同 vt 元素 %d 个  第一个元素=0x%X"
          % (bd, bn, bvt, best_cnt, bmembers[0]))

    # 顺手把候选元素列表 dump 出来，供下一步找坐标偏移
    dump = os.path.join(HERE, "logs", "players_cand.json")
    out = {
        "data": bd, "num": bn, "vtable": bvt, "vtable_owner": rdata_owner(bvt),
        "elements": [hex(a) for a in bmembers],
    }
    json.dump(out, open(dump, "w", encoding="utf-8"), indent=2)
    print("[players] 候选元素写入 %s" % dump)

    try:
        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        off_j = {}
    off_j["entities"] = {"Data": bd, "Num": bn, "Vtable": bvt, "VtableOwner": rdata_owner(bvt)}
    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("下一步： python tools\\discover.py origin --entities")
    return 0


if __name__ == "__main__":
    sys.exit(main())
