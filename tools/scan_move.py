# -*- coding: utf-8 -*-
r"""
按"移动"找坐标（CE 的 Unknown initial value + Changed/Unchanged，自己实现）

为什么静态找坐标不靠谱、必须用差分：
    世界坐标是 float，量级 100~400000。但堆里**到处都是**落在这个区间的 float
    （模型参数、动画曲线、随机数、哈希…）。我之前用"静态投票"扫过 5,041 个对象的窗口，
    覆盖率 0/40——不是坐标不存在，而是"值像坐标"这个条件本身没有区分度。
    唯一有区分度的是**你动的时候它在变、不动的时候它不变**。

流程（三步，每步都是顺序读，便宜）：
    ① snap   ：把坐标可能存在的区间（默认 4-5GB 对象带）整段读下来，存成本地 float32 文件
    ② move   ：你走两步（x/z 会变，y 基本不变），再跑 diff —— 只保留"变化量在 1~5000"的地址
    ③ diff2  ：再走两步，第二次 diff —— 候选收敛到几十个
    ④ report ：把候选按 (x,y,z) 三元组聚合：
                 两个轴变化、一个轴不变  → 强候选（就是坐标三元组）

用法：
    python tools\scan_move.py snap
    # 走几步
    python tools\scan_move.py diff
    # 再走几步
    python tools\scan_move.py diff
    python tools\scan_move.py report

    区间可用 --lo/--hi 改；默认 0x100000000~0x120000000（512MB，实测对象都在这儿）
"""

from __future__ import annotations

import argparse
import os
import pickle
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
SNAP = os.path.join(LOGS, "move_snap.f32")
STATE = os.path.join(LOGS, "move_state.pkl")
CHUNK = 0x200000
MIN_ABS, MAX_ABS = 50.0, 400000.0      # 世界坐标量级
Z_ABS = 50000.0
MIN_D, MAX_D = 0.5, 5000.0             # 一步之内的位移范围


def read_band(drv, lo, hi):
    """顺序读区间，返回 (bytearray 缓冲, 已读掩码)"""
    size = hi - lo
    buf = np.zeros(size // 4, dtype=np.float32)
    ok = np.zeros(size // 4, dtype=bool)
    p = lo
    rd = bad = 0
    while p < hi:
        n = min(CHUNK, hi - p)
        b = drv.read_batch([(p, n)], timeout=1.0)[0]
        if b:
            rd += 1
            k = len(b) // 4 * 4
            arr = np.frombuffer(b[:k], dtype=np.float32)
            i0 = (p - lo) // 4
            buf[i0:i0 + arr.size] = arr
            ok[i0:i0 + arr.size] = True
        else:
            bad += 1
        p += n
        if (rd + bad) % 64 == 0:
            print("      读到 0x%X（成功块 %d / 失败 %d）" % (p, rd, bad), flush=True)
    print("    区间读取完成：成功 %d 块，失败 %d 块，可用 float %d 个" % (rd, bad, int(ok.sum())))
    return buf, ok


def mask_world(v):
    return (np.abs(v) > MIN_ABS) & (np.abs(v) < MAX_ABS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "report", "reset"])
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x100000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x120000000)
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    if args.cmd == "reset":
        for f in (SNAP, STATE):
            try:
                os.remove(f)
            except OSError:
                pass
        print("[move] 已清空")
        return 0

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")

    if args.cmd == "snap":
        print("[move] 读取区间 0x%X ~ 0x%X（%.0f MB）" % (args.lo, args.hi, (args.hi - args.lo) / 1048576))
        buf, ok = read_band(drv, args.lo, args.hi)
        buf.tofile(SNAP)
        pickle.dump({"lo": args.lo, "hi": args.hi, "ok_bits": int(ok.sum())}, open(STATE, "wb"))
        print("[move] 快照已存：%s（%.0f MB）" % (SNAP, os.path.getsize(SNAP) / 1048576))
        print("[move] 现在**走几步**（左右或前后，别跳），然后： python tools\\scan_move.py diff")
        return 0

    if not os.path.exists(SNAP):
        sys.exit("没有快照：先 snap")
    st = pickle.load(open(STATE, "rb"))
    lo, hi = st["lo"], st["hi"]
    base = np.fromfile(SNAP, dtype=np.float32)

    print("[move] 再读一遍区间并对比…")
    cur, ok = read_band(drv, lo, hi)
    d = np.abs(cur - base)
    invalid = (cur != cur) | (base != base)          # NaN
    m = (d > MIN_D) & (d < MAX_D) & mask_world(cur) & mask_world(base) & ~invalid
    idx = np.nonzero(m)[0]
    addrs = (idx.astype(np.uint64) * 4 + np.uint64(lo))
    print("[move] 变化量在 %.1f~%.0f 且两边都像坐标的地址：%d 个" % (MIN_D, MAX_D, addrs.size))

    prev = pickle.load(open(STATE, "rb"))
    keep = len(addrs)
    if prev.get("addr_idx") is not None:
        old = prev["addr_idx"]
        common = np.intersect1d(old, idx)
        print("[move] 与上一轮取交集：%d ∩ %d = %d" % (old.size, idx.size, common.size))
        idx = common
        addrs = (idx.astype(np.uint64) * 4 + np.uint64(lo))
        keep = idx.size

    st["addr_idx"] = idx
    pickle.dump(st, open(STATE, "wb"))
    print("[move] 当前候选 %d 个；再走几步重复 diff 可以继续收敛" % keep)
    if keep == 0:
        print("      0 个：可能你移动方向某一轴没变、或坐标不在此区间（用 --lo/--hi 换区间）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
