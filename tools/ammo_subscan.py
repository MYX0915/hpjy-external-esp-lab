# -*- coding: utf-8 -*-
r"""
补扫：在"2MB 块整块读失败"的区域里，用 256KB 粒度再扫一遍

为什么需要：驱动一次读是连续的，2MB 块里只要有一页未映射，整块就失败，
真数据（比如弹匣）就漏掉了。这个脚本只针对失败块，用 256KB 逐段补扫。

用法：
    python tools\ammo_subscan.py --value 28
"""

from __future__ import annotations

import argparse
import os
import pickle
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
LOGS = os.path.join(HERE, "logs")
MAP = os.path.join(LOGS, "ammo_map.pkl")
CANDS = os.path.join(LOGS, "ammo_cands.pkl")
BIG = 0x200000
SUB = 0x40000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--value", type=int, required=True)
    args = ap.parse_args()

    from lib.drv import Driver
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    st = pickle.load(open(MAP, "rb"))
    mapped = set(st["mapped"])
    lo, hi = st["lo"], st["hi"]
    print("[sub] 区间 0x%X~0x%X，已映射 2MB 块 %d 个，补扫其余 %d 个"
          % (lo, hi, len(mapped), (hi - lo) // BIG - len(mapped)))

    hits = []
    p = lo
    done = 0
    while p < hi:
        if p in mapped:
            p += BIG
            continue
        for k in range(BIG // SUB):
            q = p + k * SUB
            b = drv.read_batch([(q, SUB)], timeout=0.2)[0]
            if b:
                a = np.frombuffer(b[: len(b) // 4 * 4], dtype=np.int32)
                idx = np.nonzero(a == np.int32(args.value))[0]
                for i in idx:
                    hits.append(q + int(i) * 4)
        p += BIG
        done += 1
        if done % 40 == 0:
            print("    补扫 %d 块，命中 %d" % (done, len(hits)), flush=True)

    print("[sub] 完成：命中 %d 个" % len(hits))
    for a in hits[:10]:
        print("    0x%X" % a)
    if hits:
        pickle.dump({"addrs": hits, "vals": {a: args.value for a in hits}}, open(CANDS, "wb"))
        print("[sub] 已写入候选。打一枪后： python tools\\ammo_find.py refine --value <新值>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
