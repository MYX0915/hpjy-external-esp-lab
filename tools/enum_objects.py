# -*- coding: utf-8 -*-
r"""
枚举堆里的所有 UObject（不依赖 GUObjectArray）

原理：每个 UObject 的首 8 字节是 vtable，vtable 一定落在某个模块的只读段。
所以"值 ∈ 模块只读段"的 qword 就是对象起点。用 numpy 扫堆即可（每 2MB 一次读）。

然后：
    · 读每个对象 +0x10 → Class，按 Class 分组 → 得到"每个类有多少实例"
    · 对实例数在 5~500 的类，抽样读 0x2000 窗口，在对象**指针指向的子对象**里找
      4x4 矩阵（ComponentToWorld，平移是世界坐标）→ 找到就是画框要的坐标来源

用法：
    python tools\enum_objects.py --lo 0x100000000 --hi 0x120000000
"""

from __future__ import annotations

import argparse
import math
import os
import re
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

CHUNK = 0x200000


def batch(drv, ops, tmo=2.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def matrix_ok(m):
    tx, ty, tz = m[12], m[13], m[14]
    if not (100 < abs(tx) < 400000 and 100 < abs(ty) < 400000 and abs(tz) < 50000):
        return False
    r = [m[0:3], m[4:7], m[8:11]]
    for v in r:
        n = math.sqrt(sum(x * x for x in v))
        if not (0.5 < n < 1.5):
            return False
    d = [abs(sum(r[i][k] * r[j][k] for k in range(3))) for i, j in ((0, 1), (0, 2), (1, 2))]
    return min(d) < 0.2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x100000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x120000000)
    ap.add_argument("--max-obj", type=int, default=40000)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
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
    print("[enum] rdata 段 %d" % len(rdata))

    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)

    objs = []
    rd = bad = 0
    p = args.lo
    while p < args.hi and len(objs) < args.max_obj:
        b = drv.read_batch([(p, CHUNK)], timeout=1.0)[0]
        if not b:
            bad += 1
            p += CHUNK
            continue
        rd += 1
        q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
        mask = np.zeros(q.shape, dtype=bool)
        for s, e in zip(rlo, rhi):
            mask |= (q >= s) & (q < e)
        for i in np.nonzero(mask)[0]:
            objs.append(p + int(i) * 8)
            if len(objs) >= args.max_obj:
                break
        p += CHUNK
        if (rd + bad) % 32 == 0:
            print("    0x%X 读 %d 失败 %d 对象 %d" % (p, rd, bad, len(objs)), flush=True)

    print("[enum] 扫描完成：读 %d 块/失败 %d，候选对象 %d 个" % (rd, bad, len(objs)))
    if not objs:
        sys.exit("没找到对象：换区间")

    # 读 Class 字段分组
    heads = batch(drv, [(o, 0x30) for o in objs])
    groups = {}
    for o, h in zip(objs, heads):
        if not h or len(h) < 0x20:
            continue
        cls, = struct.unpack_from("<Q", h, 0x10)
        if 0x10000 < cls < 0x7FFF_FFFF_FFFF:
            groups.setdefault(cls, []).append(o)
    print("[enum] 类分组 %d 个" % len(groups))
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    print("\n[enum] 前 15 个类（按实例数）：")
    for cls, lst in ranked[:15]:
        print("    Class=0x%-12X 实例 %-5d 例=0x%X" % (cls, len(lst), lst[0]))

    # 对 5~500 实例的类，抽样找矩阵（对象自身 + 一层指针目标）
    print("\n[enum] 在 5~500 实例的类里找 ComponentToWorld（对象 + 一层子对象）：")
    cand = [(cls, lst) for cls, lst in ranked if 5 <= len(lst) <= 500]
    for cls, lst in cand[:6]:
        sample = lst[:12]
        wins = batch(drv, [(o, 0x200) for o in sample])
        subs = []
        for o, w in zip(sample, wins):
            if not w:
                continue
            for off in range(0, len(w) - 8, 8):
                v, = struct.unpack_from("<Q", w, off)
                if 0x10000 < v < 0x7FFF_FFFF_FFFF and not any(b <= v < e for b, e, _ in mods):
                    subs.append((o, off, v))
        subwins = batch(drv, [(v, 0x800) for _, _, v in subs[:80]])
        vote = {}
        for (o, off, v), sw in zip(subs[:80], subwins):
            if not sw:
                continue
            for mo in range(0, len(sw) - 64, 4):
                mm = struct.unpack_from("<16f", sw, mo)
                if any(x != x or abs(x) > 1e7 for x in mm):
                    continue
                if matrix_ok(mm):
                    vote[mo] = vote.get(mo, 0) + 1
        top = sorted(vote.items(), key=lambda kv: -kv[1])[:3]
        print("    Class=0x%X (n=%d) 子对象矩阵偏移候选: %s"
              % (cls, len(lst), ", ".join("+0x%X×%d" % t for t in top) or "无"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
