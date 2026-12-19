# -*- coding: utf-8 -*-
r"""
从**堆里找"对象指针数组"**（实体表的典型形态）

思路（绕开 UWorld / GObjects / GNames 三条都失败的路）：
  实体表本质是"一段连续内存，里面全是同类型对象的指针"。
  所以在堆里找**连续 ≥4 个堆指针**的 run，然后看这些指针指向的对象是否共享同一个 vtable
  （同一个类 → 玩家表/道具表/Actor 表都是这样）。

判据：
  ① run 里每个 qword 都是堆指针（0x10000..0x7FFF_FFFF_FFFF，8 字节对齐，不在任何模块映像内）
  ② 取 run 前 6 个指针，读它们对象的 [0]（vtable）
  ③ 至少 3 个共享同一 vtable，且该 vtable 落在某个模块的只读段
     → 这就是一张"同类型对象表"

成本：堆按 2MB 顺序读（未映射页短超时跳过），run 检测在本地 numpy 完成，
只对候选 run 做几十次读。

用法：
    python tools\hunt_heap_arrays.py
    python tools\hunt_heap_arrays.py --lo 0x02000000 --hi 0x30000000
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
MB = 1048576
CHUNK = 0x200000


def batch(drv, ops, tmo=2.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x02000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x30000000)
    ap.add_argument("--min-run", type=int, default=4)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    rdata = list(info.rdata_ranges(0x1000))
    imgs = [(base, base + info.size_of_image)]
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if mb and msz:
                imgs.append((mb, mb + msz))
                try:
                    rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
                except Exception:
                    pass
    print("[arr] 模块 %d  rdata 段 %d" % (len(imgs), len(rdata)))

    def in_rdata(x):
        for s, e in rdata:
            if s <= x < e:
                return True
        return False

    def heap_mask(q):
        return (q >= 0x10000) & (q < 0x7FFF_FFFF_FFFF) & ((q & 7) == 0)

    t0 = time.time()
    runs = []
    lo = args.lo
    rd_ok = 0
    rd_bad = 0
    while lo < args.hi:
        b = drv.read_batch([(lo, CHUNK)], timeout=1.0)[0]
        if not b:
            rd_bad += 1
            lo += CHUNK
            continue
        rd_ok += 1
        q = np.frombuffer(b, dtype=np.uint64)
        msk = heap_mask(q)
        # 排除落在模块映像内的指针
        for s, e in imgs:
            msk &= ~((q >= s) & (q < e))
        d = np.diff(msk.astype(np.int8), prepend=np.int8(0), append=np.int8(0))
        starts = np.nonzero(d == 1)[0]
        ends = np.nonzero(d == -1)[0]
        for s_i, e_i in zip(starts, ends):
            if e_i - s_i >= args.min_run:
                runs.append((lo + int(s_i) * 8, int(e_i - s_i), [int(x) for x in q[s_i:min(e_i, s_i + 6)]]))
        lo += CHUNK
        if (rd_ok + rd_bad) % 32 == 0:
            print("    扫描 0x%X  已读 %d 块/失败 %d  run=%d  (%.0fs)"
                  % (lo, rd_ok, rd_bad, len(runs), time.time() - t0), flush=True)

    print("[arr] 堆扫描完成：读到 %d 块、失败 %d 块、run 候选 %d 个 (%.0fs)"
          % (rd_ok, rd_bad, len(runs), time.time() - t0), flush=True)
    if not runs:
        sys.exit("没有指针 run：扩大 --lo/--hi，或堆不在这个区间")

    # 只看前 400 个 run，检查 vtable 一致性
    runs.sort(key=lambda r: -r[1])
    cand = runs[:400]
    ptrs = []
    for _, _, lst in cand:
        ptrs.extend(lst)
    vt = batch(drv, [(p, 8) for p in ptrs], tmo=2.0)
    vtmap = {}
    for p, b in zip(ptrs, vt):
        if b and len(b) >= 8:
            vtmap[p] = struct.unpack("<Q", b)[0]

    results = []
    for addr, ln, lst in cand:
        groups = {}
        for p in lst:
            v = vtmap.get(p)
            if v and in_rdata(v):
                groups.setdefault(v, []).append(p)
        if not groups:
            continue
        v, members = max(groups.items(), key=lambda kv: len(kv[1]))
        if len(members) >= 3:
            results.append((len(members), addr, ln, v, members))
    results.sort(key=lambda r: -r[0])
    print("\n[arr] 同 vtable 的指针数组候选（前 10）：")
    for cnt, addr, ln, v, members in results[:10]:
        print("    %d 个同 vt | run@0x%-10X len=%-4d vt=0x%-12X 例=0x%X"
              % (cnt, addr, ln, v, members[0]), flush=True)

    if not results:
        sys.exit("没有同 vtable 的 run：可能需要 --min-run 2 或扩大堆范围")

    cnt, addr, ln, v, members = results[0]
    try:
        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        off_j = {}
    off_j["entities"] = {"Data": addr, "Num": ln, "Vtable": v, "SameVt": cnt,
                         "Members": [hex(x) for x in members]}
    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("\n[arr] 已写入 offsets.json: entities.Data=0x%X Num=%d Vtable=0x%X" % (addr, ln, v))
    print("下一步： python tools\\discover.py origin   （用这批成员做差分/静态投票）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
