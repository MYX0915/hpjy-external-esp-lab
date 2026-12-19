# -*- coding: utf-8 -*-
r"""
验证候选：记录一次值 → 你走一步 → 再比一次，看谁的位移"像走路"

判据：一次短距离行走（1~2 秒）的位移量应在 100~2500 uu 之间，
且三个紧邻 float 里**两个方向同时变、高度基本不变**。

用法：
    python tools\verify_candidates.py save     # 记录（站定时）
    # 走 1~2 秒
    python tools\verify_candidates.py check    # 比对
"""

from __future__ import annotations

import argparse
import os
import pickle
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
STATE = os.path.join(LOGS, "move_state.pkl")
VALS = os.path.join(LOGS, "cand_vals.pkl")


def batch(drv, ops, tmo=2.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def read_all(drv, addrs):
    res = batch(drv, [(a, 4) for a in addrs])
    out = {}
    for a, b in zip(addrs, res):
        if b and len(b) == 4:
            f, = struct.unpack("<f", b)
            if f == f:
                out[int(a)] = f
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["save", "check", "frozen"])
    ap.add_argument("--min-d", type=float, default=100.0)
    ap.add_argument("--max-d", type=float, default=2500.0)
    ap.add_argument("--gap", type=int, default=10)
    args = ap.parse_args()

    st = pickle.load(open(STATE, "rb"))
    idx = st.get("frozen_idx") if args.cmd in ("save", "check") else st.get("addr_idx")
    if idx is None or len(idx) == 0:
        sys.exit("没有候选：先 scan_move.py snap → 走几步 → diff")
    lo = st["lo"]
    addrs = [lo + int(i) * 4 for i in idx]
    print("[ver] 输入候选 %d 个" % len(addrs))

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    if args.cmd == "frozen":
        # 只重读候选地址：静止时完全不变 = 坐标候选
        import time
        print("[ver] 保持静止，读第一遍…")
        v1 = read_all(drv, addrs)
        time.sleep(args.gap)
        print("[ver] 等 %d 秒后读第二遍…" % args.gap)
        v2 = read_all(drv, addrs)
        same = [a for a in v1 if a in v2 and v1[a] == v2[a]]
        print("[ver] %d → 静止时完全不变 %d 个" % (len(v1), len(same)))
        st["frozen_idx"] = [((a - lo) // 4) for a in same]
        pickle.dump(st, open(STATE, "wb"))
        vals = sorted(((a, v1[a]) for a in same), key=lambda kv: -abs(kv[1]))
        print("\n[ver] 按 |值| 降序（世界坐标一般较大）：")
        for a, v in vals[:24]:
            print("    0x%-12X %18.2f" % (a, v))
        return 0

    if args.cmd == "save":
        v = read_all(drv, addrs)
        pickle.dump({"addrs": addrs, "vals": v}, open(VALS, "wb"))
        print("[ver] 已记录 %d 个值。现在走 1~2 秒（直走），然后 check" % len(v))
        return 0

    if not os.path.exists(VALS):
        sys.exit("先 save")
    old = pickle.load(open(VALS, "rb"))
    now = read_all(drv, addrs)

    moved = []
    for a, v1 in old["vals"].items():
        v2 = now.get(a)
        if v2 is None:
            continue
        d = v2 - v1
        if args.min_d <= abs(d) <= args.max_d:
            moved.append((a, v1, v2, d))
    print("[ver] 位移在 %.0f~%.0f 之间的候选：%d 个" % (args.min_d, args.max_d, len(moved)))

    # 按紧邻三元组聚合
    byaddr = {a: (v1, v2, d) for a, v1, v2, d in moved}
    trip = []
    seen = set()
    for a in sorted(byaddr):
        start = a - 4
        if start in seen:
            continue
        got = [byaddr.get(start + k * 4) for k in range(3)]
        if all(g is not None for g in got):
            seen.add(start)
            trip.append((start, got))
    print("\n[ver] 成组的三元组（两轴位移接近、一轴接近 0）：")
    shown = 0
    for start, got in trip:
        d = [g[2] for g in got]
        strong = sorted(abs(x) for x in d)
        if strong[2] > 0 and strong[0] < max(50.0, strong[2] * 0.2):
            print("    0x%-12X  位移=(%9.1f, %9.1f, %9.1f)  值=(%.1f, %.1f, %.1f)"
                  % (start, d[0], d[1], d[2], got[0][1], got[1][1], got[2][1]))
            shown += 1
            if shown >= 15:
                break
    if shown == 0:
        print("    (没有明显『两动一静』的三元组) 逐个列出前 20 个位移候选：")
        for a, v1, v2, d in moved[:20]:
            print("    0x%-12X  %.2f → %.2f  (Δ%+.2f)" % (a, v1, v2, d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
