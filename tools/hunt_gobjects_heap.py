# -*- coding: utf-8 -*-
r"""
在**堆里**找 GUObjectArray（不依赖 .data）

为什么换到堆里找：已验证 .data 里既没有结构体本身，也没有指向它的指针
（MOV 203,308 命中 / LEA 491,970 命中 / 容错布局测试，全部为 0）。
腾讯这版很可能把 GObjects 整个放在堆分配上，`.data` 里只留运行期才建立的引用。

做法（每步都便宜）：
    ① 逐 64MB 窗口顺序读堆（顺序读 ≈ 20ms/2MB，未映射页短超时跳过）
    ② 在本地用 numpy 找"Max/Num/NumChunks 三连 int32"的位置（Num 1万~200万，Chunks 1~4096）
    ③ 对每个候选，按两种常见布局取 Objects 指针（+0x00 或 +0x10）
    ④ 只对通过的候选做驱动读：Objects[0]（chunk0）→ chunk0[0]（UObject）→ vtable 在模块 rdata

用法：
    python tools\hunt_gobjects_heap.py
    python tools\hunt_gobjects_heap.py --lo 0x02000000 --hi 0x40000000 --win 64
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x02000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x40000000)
    ap.add_argument("--win", type=int, default=64, help="每窗口 MB")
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

    def in_rdata(x):
        return any(s <= x < e for s, e in rdata)

    winsz = args.win * MB
    t0 = time.time()
    total_cand = 0
    hits = []

    lo = args.lo
    while lo < args.hi:
        buf = bytearray(winsz)
        got = 0
        off = 0
        while off < winsz:
            n = min(CHUNK, winsz - off)
            b = drv.read_batch([(lo + off, n)], timeout=1.5)[0]
            if b:
                buf[off:off + len(b)] = b
                got += len(b)
            off += n
        if got < 0x1000:
            lo += winsz
            continue

        vi = np.frombuffer(bytes(buf), dtype=np.int32)
        qv = np.frombuffer(bytes(buf), dtype=np.uint64)
        n_int = vi.size
        # Num 候选：1万..200万
        nummask = (vi >= 10000) & (vi <= 2_000_000)
        idxs = np.nonzero(nummask)[0]
        cands = []
        for n in idxs[:20000]:
            for num_at, max_at, ch_at, obj_at in ((2, 1, 5, 0), (7, 6, 9, 4)):
                b0 = n - num_at
                if b0 < 0 or b0 + 12 >= n_int:
                    continue
                num = int(vi[n])
                mx = int(vi[b0 + max_at])
                ch = int(vi[b0 + ch_at])
                if not (num <= mx <= 4_000_000):
                    continue
                if not (1 <= ch <= 4096):
                    continue
                oi = b0 + obj_at
                if oi < 0 or oi >= qv.size:
                    continue
                obj = int(qv[oi])
                if not (0x10000 <= obj < 0x7FFF_FFFF_FFFF):
                    continue
                if any(s <= obj < e for s, e in imgs):
                    continue
                cands.append((lo + b0 * 4, obj, num, mx, ch))
                break
        total_cand += len(cands)
        if cands:
            print("    窗口 0x%X: 候选 %d 个（累计 %d，%.0fs）"
                  % (lo, len(cands), total_cand, time.time() - t0), flush=True)
            # 立即验证，命中就停
            for (addr, obj, num, mx, ch) in cands[:64]:
                ch0 = drv.ptr(obj)
                if not ch0:
                    continue
                u = drv.ptr(ch0)
                if not u:
                    continue
                vt = drv.ptr(u)
                if vt and in_rdata(vt):
                    hits.append((addr, obj, num, mx, ch, ch0, u, vt))
                    print("    ★ GObjects@0x%X Objects=0x%X Num=%d Chunks=%d chunk0=0x%X obj0=0x%X vt=0x%X"
                          % (addr, obj, num, ch, ch0, u, vt), flush=True)
                    break
            if hits:
                break
        lo += winsz

    print("\n[heap] 扫描完毕：候选 %d，命中 %d，耗时 %.0fs"
          % (total_cand, len(hits), time.time() - t0))
    if not hits:
        print("        建议：扩大 --hi（例如 0x80000000）或换 --lo 起点")
        return 1

    addr, obj, num, mx, ch, ch0, u, vt = hits[0]
    try:
        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        off_j = {}
    off_j["guobject"] = {"Addr": addr, "Objects": obj, "NumElements": num, "MaxElements": mx,
                         "NumChunks": ch, "Chunk0": ch0, "ItemSize": 0x10}
    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("[heap] 已写入 offsets.json: guobject.Addr=0x%X" % addr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
