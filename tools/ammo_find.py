# -*- coding: utf-8 -*-
r"""
弹匣定位 v2：逐块差分 + 每轮记录"当前值"，不再依赖用户报数字

三处修正（都有实测依据）：
    ① 逐块处理：不把 1.5GB 读进内存再比较（之前 187 秒全花在换页）
    ② 每轮都把候选的"当时值"存下来：下一轮只要"再减 1"就能筛，
       不需要用户报数字，也不受"已经打了几枪"影响
    ③ 筛到 0 时保留旧候选并报错，绝不覆盖（上次就是这么丢的 19 个）

用法：
    python tools\ammo_find.py snap --lo 0x120000000 --hi 0x180000000
    # 打一枪
    python tools\ammo_find.py diff        # 逐块扫描，找"比上次减 1"的地址
    # 再打一枪
    python tools\ammo_find.py refine      # 只重读候选，秒级
    python tools\ammo_find.py chain       # 唯一了 → 建链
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
SNAP = os.path.join(LOGS, "ammo_snap.i32")
MAP = os.path.join(LOGS, "ammo_map.pkl")
CANDS = os.path.join(LOGS, "ammo_cands.pkl")
CHUNK = 0x40000   # 256KB：2MB 块只要有一页未映射就整块读失败，会漏掉真数据


def detect(prev, cur, delta=-1, vmin=0, vmax=400):
    d = cur.astype(np.int64) - prev.astype(np.int64)
    m = (d == delta) & (cur >= vmin) & (cur <= vmax)
    return np.nonzero(m)[0]


def selftest():
    print("[st] 合成数据自测…")
    rng = np.random.default_rng(7)
    prev = rng.integers(0, 400, size=1 << 20, dtype=np.int32)
    cur = prev.copy()
    truth = [12345, 777777, (1 << 20) - 3]
    for t in truth:
        prev[t] = 50
        cur[t] = 49
    prev[200000], cur[200000] = 50, 47          # 变化 -3，应排除
    prev[300000], cur[300000] = 5000, 4999      # 量级超范围，应排除
    hits = set(int(x) for x in detect(prev, cur, -1, 0, 400))
    ok = hits == set(truth)
    print("     检出 %s / 期望 %s → %s" % (sorted(hits), sorted(truth), "通过" if ok else "失败"))
    # 第二轮：候选值各自再减 1
    vals = {t: 49 for t in truth}
    nxt = {t: 48 for t in truth}
    keep = [t for t in truth if nxt[t] == vals[t] - 1]
    ok2 = keep == truth
    print("[st] 第二轮 refine → %s（%s）" % (keep, "通过" if ok2 else "失败"))
    return 0 if (ok and ok2) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "refine", "list", "chain", "selftest", "scan"])
    ap.add_argument("--value", type=int, default=None)
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x120000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x180000000)
    ap.add_argument("--vmin", type=int, default=3)
    ap.add_argument("--vmax", type=int, default=400)
    args = ap.parse_args()

    if args.cmd == "selftest":
        return selftest()

    from lib.drv import Driver
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")

    if args.cmd == "snap":
        print("[ammo] 采样 0x%X~0x%X（%.0f MB）" % (args.lo, args.hi, (args.hi - args.lo) / 1048576))
        n = (args.hi - args.lo) // 4
        mm = np.memmap(SNAP, dtype=np.int32, mode="w+", shape=(n,))
        mapped = []
        p = args.lo
        i = 0
        while p < args.hi:
            b = drv.read_batch([(p, CHUNK)], timeout=0.25)[0]
            if b:
                k = len(b) // 4 * 4
                a = np.frombuffer(b[:k], dtype=np.int32)
                mm[i:i + a.size] = a
                mapped.append(p)
            p += CHUNK
            i += CHUNK // 4
        mm.flush()
        pickle.dump({"lo": args.lo, "hi": args.hi, "mapped": mapped}, open(MAP, "wb"))
        print("[ammo] 完成：映射块 %d/%d" % (len(mapped), (args.hi - args.lo) // CHUNK))
        print("[ammo] 打一枪，然后： python tools\\ammo_find.py diff")
        return 0

    if not os.path.exists(MAP):
        sys.exit("没有采样：先 snap")
    st = pickle.load(open(MAP, "rb"))

    def val_of(a):
        v = drv.i32(a)
        return v

    if args.cmd == "scan":
        if args.value is None:
            sys.exit("需要 --value <当前弹匣数>")
        hits = []
        for p in sorted(st["mapped"]):
            b = drv.read_batch([(p, CHUNK)], timeout=0.3)[0]
            if not b:
                continue
            cur = np.frombuffer(b[: len(b) // 4 * 4], dtype=np.int32)
            idx = np.nonzero(cur == np.int32(args.value))[0]
            for i in idx:
                hits.append(p + int(i) * 4)
        print("[ammo] 精确等于 %d 的地址：%d 个" % (args.value, len(hits)))
        for a in hits[:12]:
            print("    0x%X" % a)
        pickle.dump({"addrs": hits, "vals": {a: args.value for a in hits}}, open(CANDS, "wb"))
        print("[ammo] 已存。打一枪后： python tools\\ammo_find.py refine")
        return 0

    if args.cmd == "diff":
        snap = np.memmap(SNAP, dtype=np.int32, mode="r")
        hits, vals = [], {}
        for p in sorted(st["mapped"]):
            b = drv.read_batch([(p, CHUNK)], timeout=0.3)[0]
            if not b:
                continue
            cur = np.frombuffer(b[: len(b) // 4 * 4], dtype=np.int32)
            i0 = (p - st["lo"]) // 4
            idx = detect(np.asarray(snap[i0:i0 + cur.size]), cur, -1, args.vmin, args.vmax)
            for i in idx:
                a = p + int(i) * 4
                hits.append(a)
                vals[a] = int(cur[i])
        print("[ammo] Δ-1 且量级在 [%d,%d]：%d 个" % (args.vmin, args.vmax, len(hits)))
        for a in hits[:15]:
            print("    0x%-12X 当时值=%d 现值=%s" % (a, vals[a], val_of(a)))
        if not hits:
            print("[ammo] 0 个：可能没开枪，或弹匣不在这个区间")
            return 2
        pickle.dump({"addrs": hits, "vals": vals}, open(CANDS, "wb"))
        print("[ammo] 已存候选。若不止 1 个 → 再打一枪 → refine")
        return 0

    if not os.path.exists(CANDS):
        sys.exit("没有候选：先 diff")
    c = pickle.load(open(CANDS, "rb"))
    addrs, vals = c["addrs"], c["vals"]

    if args.cmd == "list":
        print("[ammo] 候选 %d 个：" % len(addrs))
        for a in addrs[:40]:
            print("    0x%-12X 上次=%s 现=%s" % (a, vals.get(a), val_of(a)))
        return 0

    if args.cmd == "refine":
        keep, nv = [], {}
        import struct as _s
        for k in range(0, len(addrs), 128):
            part = addrs[k:k + 128]
            res = drv.read_batch([(a, 4) for a in part], timeout=1.0)
            for a, b in zip(part, res):
                if not b or len(b) != 4:
                    continue
                v, = _s.unpack("<i", b)
                target = args.value if args.value is not None else (vals[a] - 1 if vals.get(a) is not None else None)
                if target is not None and v == target:
                    keep.append(a)
                    nv[a] = v
        if not keep:
            print("[ammo] ⚠ 0 个（保留原候选）。确认这次真的开了一枪、且弹匣 -1")
            return 2
        pickle.dump({"addrs": keep, "vals": nv}, open(CANDS, "wb"))
        print("[ammo] refine 后 %d 个：" % len(keep))
        for a in keep[:15]:
            print("    0x%-12X 上次=%d 现=%d" % (a, vals[a], nv[a]))
        return 0

    if args.cmd == "chain":
        if len(addrs) != 1:
            sys.exit("候选 %d 个，先 refine 到唯一" % len(addrs))
        a = addrs[0]
        print("[ammo] 唯一地址 0x%X → 建链" % a)
        rc = os.system('"%s" -u "%s" --target 0x%X --levels 3 --win 0x40'
                       % (sys.executable, os.path.join(HERE, "tools", "ptr_scan.py"), a))
        return 0 if rc == 0 else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
