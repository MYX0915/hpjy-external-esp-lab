# -*- coding: utf-8 -*-
r"""
在某个类的实例里找"ComponentToWorld 矩阵"（4x4，平移行是世界坐标）

为什么这招能直接画框：
    USceneComponent 里一定有 ComponentToWorld（4x4）。只要在某类实例里
    找到"平移量在 100~400000 之间、3x3 接近正交"的 16 个 float，
    那个偏移就是 ComponentToWorld，它的平移就是对象的**世界坐标**。
    109 个实例 = 场景里 109 个组件（训练场里的角色/假人身上都有），
    直接就能画框（不需要 UWorld、不需要 GNames）。

判据（三重，防止误判）：
    ① m[12..14]（行主序平移）落在 [100, 400000]，|m[13]| < 50000
    ② 3x3 每行模长 ∈ [0.5, 1.5]（允许缩放）
    ③ 任一两行点积很小（< 0.2，正交）

用法：
    python tools\find_matrix_in_objects.py --addrs-file logs\c109.txt --window 0x2000
    python tools\find_matrix_in_objects.py --addr 0x10AF75200
"""

from __future__ import annotations

import argparse
import math
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

MB = 1048576


def batch(drv, ops, tmo=2.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def check(m):
    tx, ty, tz = m[12], m[13], m[14]
    if not (100 < abs(tx) < 400000 and 100 < abs(ty) < 400000 and abs(tz) < 50000):
        return False
    rows = [m[0:3], m[4:7], m[8:11]]
    for r in rows:
        n = math.sqrt(sum(v * v for v in r))
        if not (0.5 < n < 1.5):
            return False
    dots = [abs(sum(rows[i][k] * rows[j][k] for k in range(3)))
            for i, j in ((0, 1), (0, 2), (1, 2))]
    return min(dots) < 0.2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", default=None)
    ap.add_argument("--addrs-file", default=None, help="每行一个地址（十六进制可带 0x）")
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x2000)
    args = ap.parse_args()

    addrs = []
    if args.addr:
        addrs = [int(args.addr, 0)]
    elif args.addrs_file:
        for ln in open(args.addrs_file, encoding="utf-8"):
            ln = ln.strip()
            if ln:
                addrs.append(int(ln, 0))
    else:
        sys.exit("需要 --addr 或 --addrs-file")
    print("[mtx] 检查 %d 个对象，窗口 0x%X" % (len(addrs), args.window))

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    wins = batch(drv, [(a, args.window) for a in addrs])
    votes = {}
    detail = {}
    for a, b in zip(addrs, wins):
        if not b:
            continue
        for off in range(0, len(b) - 64, 4):
            m = struct.unpack_from("<16f", b, off)
            if any(v != v or abs(v) > 1e7 for v in m):
                continue
            if not check(m):
                continue
            votes[off] = votes.get(off, 0) + 1
            detail.setdefault(off, []).append((a, m))

    print("\n[mtx] 偏移投票（覆盖 >=2 个对象的才列）：")
    ranked = sorted(votes.items(), key=lambda kv: -kv[1])
    shown = 0
    for off, c in ranked:
        if c < 2:
            break
        a, m = detail[off][0]
        print("    +0x%-5X 命中 %d/%d 个对象   例: 对象 0x%X  平移=(%.1f, %.1f, %.1f)"
              % (off, c, len(addrs), a, m[12], m[13], m[14]))
        shown += 1
        if shown >= 10:
            break
    if not shown:
        print("    （无：这个类可能不是 SceneComponent，或窗口太小）")
        return 1

    best_off = ranked[0][0]
    print("\n[mtx] 采用偏移 +0x%X，列出前 12 个对象的世界坐标：" % best_off)
    for a, m in detail[best_off][:12]:
        print("    对象 0x%-12X (%.1f, %.1f, %.1f)" % (a, m[12], m[13], m[14]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
