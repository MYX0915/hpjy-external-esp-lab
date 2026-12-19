# -*- coding: utf-8 -*-
r"""
指针扫描：从"已知字段地址"逐级反查，直到找到来自模块的静态指针（CE Pointer Scan 的替代品）

为什么要它：
    弹匣/血量这类地址每次进对局都会变，但它前面几级的指针链（模块 + RVA + 偏移）是稳定的。
    拿到链之后，任何对局都能"从静态基址一路走到角色/武器"，不用每次从头扫。

算法：
    L0 = 目标地址窗口（默认 ±0x40）
    对每一级：
        在所有堆区间里找"值落在上一级窗口内"的 qword
        → 得到一组 slot（指针所在位置）与指向值
    如果某级 slot 落在模块映像内 → 该 slot 就是静态槽，链结束
    否则把 slot 当作下一级的目标窗口继续

用法：
    python tools\ptr_scan.py --target 0x10B098C0C --levels 3
    python tools\ptr_scan.py --target 0x10B098C0C --levels 3 --win 0x40
"""

from __future__ import annotations

import argparse
import os
import re
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

CHUNK = 0x200000
DEFAULT_BANDS = [(0x100000000, 0x140000000), (0x02000000, 0x20000000)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--levels", type=int, default=3)
    ap.add_argument("--win", type=lambda s: int(s, 0), default=0x40)
    ap.add_argument("--max-per-level", type=int, default=200)
    args = ap.parse_args()

    T = int(args.target, 0)
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    img_range = (base, base + info.size_of_image)
    mods = [img_range]
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b, s in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b and s:
                mods.append((b, b + s))

    def in_mod(x):
        for b, e in mods:
            if b <= x < e:
                return True
        return False

    def scan_pairs(lo_t, hi_t):
        """在所有堆区间里找值 ∈ [lo_t,hi_t) 的 qword"""
        out = []
        for blo, bhi in DEFAULT_BANDS:
            p = blo
            while p < bhi and len(out) < args.max_per_level * 20:
                b = drv.read_batch([(p, CHUNK)], timeout=1.0)[0]
                if b:
                    q = np.frombuffer(b[: len(b) // 8 * 8], dtype=np.uint64)
                    msk = (q >= np.uint64(lo_t)) & (q < np.uint64(hi_t))
                    for i in np.nonzero(msk)[0]:
                        out.append((p + int(i) * 8, int(q[i])))
                        if len(out) >= args.max_per_level * 20:
                            break
                p += CHUNK
        return out

    print("[ptr] 目标 0x%X，窗口 ±0x%X，最多 %d 级" % (T, args.win, args.levels))
    level = [(T, None)]
    for lv in range(1, args.levels + 1):
        pairs = scan_pairs(level[0][0] - args.win if lv == 1 else 0, 0) if False else []
        # 多目标：对上一级的每个地址各扫一次窗口太贵，这里用"窗口并集"近似
        lo_t = min(a for a, _ in level) - args.win
        hi_t = max(a for a, _ in level) + args.win
        pairs = scan_pairs(lo_t, hi_t)
        print("\n[ptr] 第 %d 级：命中 %d 个槽（窗口 0x%X~0x%X）"
              % (lv, len(pairs), lo_t, hi_t), flush=True)

        statics = [(s, v) for s, v in pairs if in_mod(s)]
        heap = [(s, v) for s, v in pairs if not in_mod(s)]
        print("        其中来自模块（静态槽）= %d，来自堆 = %d" % (len(statics), len(heap)))

        if statics:
            print("\n[ptr] ★ 静态链候选（模块内槽 → 指向）：")
            for s, v in statics[:20]:
                print("        slot=0x%X  →  0x%X   (槽在 %s+RVA 0x%X)"
                      % (s, v, "exe" if img_range[0] <= s < img_range[1] else "module",
                         s - (base if img_range[0] <= s < img_range[1] else 0)))
            print("\n[ptr] 拿到静态槽后，路径是：静态槽 → 逐级解引用 → 目标字段")
            return 0

        if not heap:
            print("        没有堆内指针指向上一级：链断了（目标可能被复制/不是指针可达的）")
            return 1
        # 取前 N 个作为下一级目标
        heap.sort(key=lambda kv: kv[0])
        level = heap[: args.max_per_level]
        print("        下一级目标样本: %s" % ", ".join("0x%X" % s for s, _ in level[:5]))

    print("\n[ptr] %d 级内没走到模块槽：可能深度不够，或中间经过非指针结构" % args.levels)
    return 1


if __name__ == "__main__":
    sys.exit(main())
