# -*- coding: utf-8 -*-
r"""
UObject 严格校验：判定"vtable 命中"里到底有多少是真 UObject

之前 find_pawn / enum_objects 的判据只有一条：首 8 字节指向某模块 rdata。
这会把**任何**指向 rdata 的指针（字符串常量、函数指针、静态表项）都当成对象起点，
所以"8 万对象"里真对象可能极少 → 链路必然 0 命中。

UE4.18 的 UObject 头部（0x28 字节）：
    +0x00  vtable     ∈ 某模块 rdata
    +0x08  ObjectFlags int32，RF_* 全在低 24 位，高字节应为 0
    +0x0C  InternalIndex int32，0 < i < 4000000
    +0x10  ClassPrivate 指向堆上的 UClass（不是模块内）
    +0x18  NamePrivate  FName::ComparisonIndex int32，0 < i < 4000000
    +0x1C  FName::Number int32，0 <= n < 100000
再对 ClassPrivate 自身校验一次 vtable。

用法：
    python tools\uobj_val.py --lo 0x02000000 --hi 0x12000000
    python tools\uobj_val.py --lo 0x02000000 --hi 0x40000000 --max-cand 400000
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

CHUNK = 0x200000
PTR_MIN, PTR_MAX = 0x10000, 0x00007FFFFFFF0000


def build_rdata(drv):
    """返回 (rdata 段列表, 模块区间列表)"""
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    rdata = list(info.rdata_ranges(0x1000))
    mods = [(base, base + info.size_of_image, "exe")]
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b, s in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b and s:
                mods.append((b, b + s, nm))
                try:
                    rdata += pemod.from_memory(drv, b).rdata_ranges(0x1000)
                except Exception:
                    pass
    return sorted(set(rdata)), mods


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x02000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x12000000)
    ap.add_argument("--max-cand", type=int, default=300000)
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "uobj_val.json"))
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    rdata, mods = build_rdata(drv)
    print("[val] rdata 段 %d，模块 %d" % (len(rdata), len(mods)))
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)

    def in_rdata(q):
        q = np.asarray(q, dtype=np.uint64)
        if q.size == 0:
            return np.zeros(q.shape, dtype=bool)
        idx = np.searchsorted(rlo, q, side="right") - 1
        ok = idx >= 0
        if ok.any():
            ii = idx[ok]
            ok[ok] = q[ok] < rhi[ii]
        return ok

    # ---------- ① 堆遍历：收集"首 qword ∈ rdata"的位置 ----------
    cand = []
    rd = bad = 0
    p = args.lo
    while p < args.hi and len(cand) < args.max_cand:
        b = drv.read_batch([(p, CHUNK)], timeout=1.0)[0]
        p += CHUNK
        if not b:
            bad += 1
            continue
        rd += 1
        q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
        hit = in_rdata(q)
        for i in np.nonzero(hit)[0]:
            cand.append(p - CHUNK + int(i) * 8)
        if rd % 32 == 0:
            print("    0x%X 读 %d 失败 %d 候选 %d" % (p, rd, bad, len(cand)), flush=True)

    print("[val] 遍历完：读 %d 块 / 失败 %d / 候选 %d" % (rd, bad, len(cand)))
    if not cand:
        sys.exit("无候选")

    # ---------- ② 读头 0x28 并逐条校验 ----------
    heads = batch(drv, [(o, 0x28) for o in cand])
    v = []
    for o, h in zip(cand, heads):
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        flags, index = struct.unpack_from("<II", h, 8)
        cls, = struct.unpack_from("<Q", h, 0x10)
        nidx, nnum = struct.unpack_from("<II", h, 0x18)
        if not (PTR_MIN < cls < PTR_MAX):
            continue
        if (flags >> 24) != 0:
            continue
        if not (0 < index < 4_000_000):
            continue
        if not (0 < nidx < 4_000_000) or not (0 <= nnum < 100_000):
            continue
        if any(b0 <= cls < e0 for b0, e0, _ in mods):
            continue
        v.append((o, cls, nidx, nnum, index, flags))

    print("[val] 头字段全过 %d / %d（%.1f%%）" % (len(v), len(cand), 100.0 * len(v) / max(1, len(cand))))

    # ---------- ③ 校验 ClassPrivate 自身 ----------
    uniq_cls = sorted({c for _, c, _, _, _, _ in v})
    cheads = batch(drv, [(c, 0x28) for c in uniq_cls])
    good_cls = {}
    for c, h in zip(uniq_cls, cheads):
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        flags, index = struct.unpack_from("<II", h, 8)
        nidx, nnum = struct.unpack_from("<II", h, 0x18)
        if not in_rdata(np.array([vt], dtype=np.uint64))[0]:
            continue
        if (flags >> 24) != 0 or not (0 < index < 4_000_000):
            continue
        if not (0 < nidx < 4_000_000) or not (0 <= nnum < 100_000):
            continue
        good_cls[c] = (vt, nidx, index)
    print("[val] 类对象自身合格的类 %d / %d" % (len(good_cls), len(uniq_cls)))

    real = [(o, c, nidx, nnum) for o, c, nidx, nnum, _, _ in v if c in good_cls]
    print("[val] ★ 真 UObject %d 个" % len(real))

    groups = {}
    for o, c, nidx, nnum in real:
        groups.setdefault(c, []).append((o, nidx))
    print("[val] 类数 %d" % len(groups))
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    print("\n[val] 前 20 个类（按实例数）: class / vtable / nameIdx / 实例数 / 例")
    for c, lst in ranked[:20]:
        vt, cnidx, cidx = good_cls[c]
        print("    class=0x%-12X vt=0x%-11X nameIdx=%-7d 实例=%-5d 例=0x%X"
              % (c, vt, cnidx, len(lst), lst[0][0]))

    print("\n[val] 单例类（实例<=3，最可能是 Controller/CameraManager 这类）:")
    for c, lst in ranked:
        if len(lst) <= 3:
            vt, cnidx, cidx = good_cls[c]
            print("    class=0x%-12X vt=0x%-11X nameIdx=%-7d 实例=%d 地址=%s"
                  % (c, vt, cnidx, len(lst), ",".join("0x%X" % a for a, _ in lst)))

    json.dump({"rdata": rdata,
               "objects": [{"obj": o, "cls": c, "nameIdx": n, "num": m} for o, c, n, m in real],
               "classes": {str(c): {"vt": good_cls[c][0], "nameIdx": good_cls[c][1],
                                    "count": len(groups[c]),
                                    "objs": [a for a, _ in groups[c]]} for c in groups}},
              open(args.out, "w"), indent=1)
    print("\n[val] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
