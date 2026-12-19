# -*- coding: utf-8 -*-
r"""
在组件对象体内**自动发现** FTransform 的真实偏移（不假设任何具体值）

FTransform 的判别特征（与 UE 版本无关）：
    Translation 3 float（任意量级、有限）
    Rotation    4 float，且 |q| ≈ 1
    Scale3D     3 float，且 ≈ (1,1,1)（场景组件绝大多数是这样）

对一批"确定是组件"的对象（由 FCharacter 的 Mesh/Movement/Capsule 三连指针取出），
把 0x000~0x600 里每个 4 字节对齐的位置都试一遍，按"满足特征的对象数"投票。
票数最高的位置就是本版本 ComponentToWorld 的真实偏移。

用法：
    python tools\ft_offset.py
"""

from __future__ import annotations

import json
import os
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import batch_read, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402

WIN = 0x600


def main():
    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = [(o, c) for o, c in zip(objs, clss) if c in good]
        objs = [o for o, _ in keep]
        clss = [c for _, c in keep]
    outset = set(objs)

    res = batch_read(drv, [(o + 0x650, 0x18) for o in objs], tmo=3.0)
    comps = []
    for o, b in zip(objs, res):
        if not b or len(b) < 0x18:
            continue
        m, mv, cap = struct.unpack("<3Q", b)
        if m in outset and mv in outset and cap in outset:
            comps.extend([m, mv, cap])
    comps = sorted(set(comps))
    print("[ft] 组件对象 %d 个（来自 ACharacter 三连指针）" % len(comps))

    res2 = batch_read(drv, [(c, WIN) for c in comps], tmo=3.0)
    bufs = [b for b in res2 if b and len(b) >= WIN]
    print("[ft] 读到 %d 个组件的 0x%X 字节" % (len(bufs), WIN))
    if not bufs:
        return 1
    F = np.stack([np.frombuffer(b, dtype=np.float32) for b in bufs])
    n, nf = F.shape
    print("[ft] 矩阵 %d × %d floats" % (n, nf))

    votes = {}
    for k in range(0, nf - 10):
        tr = F[:, k:k + 3]
        q = F[:, k + 3:k + 7]
        sc = F[:, k + 7:k + 10]
        finite = np.isfinite(tr).all(axis=1) & np.isfinite(q).all(axis=1) & np.isfinite(sc).all(axis=1)
        qn = np.sqrt((q * q).sum(axis=1))
        sn = np.abs(sc - 1.0).max(axis=1)
        ok = finite & (qn > 0.995) & (qn < 1.005) & (sn < 0.01)
        v = int(ok.sum())
        if v:
            votes[k * 4] = v
    print("\n[ft] 前 12 个候选偏移（按命中组件数）：")
    top = sorted(votes.items(), key=lambda kv: -kv[1])[:12]
    for off, v in top:
        print("    +0x%04X  命中 %d / %d  (%.1f%%)" % (off, v, n, 100.0 * v / n))

    # 对最优偏移，给出非零平移样例（确认是地图坐标而不是 0）
    if top:
        best = top[0][0]
        k = best // 4
        tr = F[:, k:k + 3]
        good = np.isfinite(tr).all(axis=1) & (np.abs(tr[:, 0]) + np.abs(tr[:, 1]) > 1000.0)
        idx = np.nonzero(good)[0][:10]
        print("\n[ft] 偏移 +0x%04X 上非零平移样例：%d 个" % (best, int(good.sum())))
        for i in idx:
            print("    comp=0x%-12X (%.1f, %.1f, %.1f)"
                  % (comps[i], tr[i, 0], tr[i, 1], tr[i, 2]))
        # 平移量级分布，帮助判断是不是地图坐标
        vals = tr[good][:, :2].ravel()
        if vals.size:
            print("[ft] 平移 x/y 绝对值分位：10%%=%.0f 50%%=%.0f 90%%=%.0f"
                  % tuple(np.percentile(np.abs(vals), [10, 50, 90])))
    json.dump({str(k): v for k, v in top}, open(os.path.join(LOGS, "ft_offset.json"), "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
