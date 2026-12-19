# -*- coding: utf-8 -*-
r"""
GObjects（FUObjectItem 数组）探测：绕开 EncryptedLocalPlayers / GWorld 链路

原理
----
UE 把所有 UObject 登记在 FUObjectArray 里：
    FUObjectArray { int32 ...; FUObjectItem** Objects; int32 MaxElements/NumElements/MaxChunks/NumChunks; }
    FUObjectItem { UObject* Object; int32 Flags; int32 ClusterRootIndex; int32 SerialNumber; }  = 0x10 字节
Objects 是一个指针数组，每块 64KB（= 0x10000 字节 = 4096 个 item）——这就是"分段"。

判据（极强，几乎不可能误命中）
------------
在整块内存里找 **0x10 步长**的连续区段，要求每个 item 的前 8 字节都落在
「已知合法 UObject 地址池」内；连续长度 >= --min-run。

我们已经有 64 万个确定性对象地址（uobj_scan），正好当 membership oracle。

子命令
------
    scan     扫描全地址空间，输出候选区段（含长度）
    verify   对候选段做 UObject/class/rdata 三重抽样校验
    enum     把候选段当作 GObjects 遍历，找出"不在已知池里的对象"（= 被漏掉的活体）
    list     列出某个段的 item 明细

用法：
    python tools\gobscan.py scan --min-run 64
    python tools\gobscan.py verify --base 0x12340000 --count 4096
    python tools\gobscan.py enum --base 0x12340000 --count 4096
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import read_group, batch_read, OBJ_NPZ, get_driver, build_rdata  # noqa: E402

LOGS = os.path.join(HERE, "logs")
ITEM = 0x10


def load_pool():
    z = np.load(OBJ_NPZ)
    pool = np.unique(z["obj"].astype(np.uint64))
    return pool, set(int(v) for v in pool)


def runs_of(mask: np.ndarray):
    """返回 [(start, length)]，mask 为 bool 数组"""
    if mask.size == 0 or not mask.any():
        return []
    d = np.diff(np.concatenate(([0], mask.view(np.int8), [0])))
    starts = np.nonzero(d == 1)[0]
    ends = np.nonzero(d == -1)[0]
    return list(zip(starts.tolist(), (ends - starts).tolist()))


def cmd_scan(args):
    drv = get_driver()
    pool, _ = load_pool()
    print("[gob] 已知对象池 %d 个" % pool.size)

    hits = []
    addr = args.lo
    t0 = time.time()
    nseg = 0
    nchunk = 0
    while addr < args.hi:
        ops = []
        a = addr
        while a < args.hi and len(ops) < 14:
            ops.append((a, args.seg))
            a += args.seg
        addr = a
        res = read_group(drv, ops, tmo=4.0)
        for (base, size), b in zip(ops, res):
            nseg += 1
            if not b:
                continue
            nchunk += 1
            n8 = len(b) // 8 * 8
            q = np.frombuffer(b[:n8], dtype=np.uint64)
            items = q[0::2]                      # 0x10 步长 → 偶数 qword 下标
            if items.size == 0:
                continue
            # membership：searchsorted 进有序池
            idx = np.searchsorted(pool, items, side="left")
            idx_c = np.clip(idx, 0, pool.size - 1)
            m = (idx < pool.size) & (pool[idx_c] == items)
            for s, ln in runs_of(m):
                if ln >= args.min_run:
                    hits.append((base + s * ITEM, ln))
        if nseg % 2000 == 0:
            print("    0x%X  段 %d 可读块 %d 候选 %d  %.0f MB/s"
                  % (addr, nseg, nchunk, len(hits),
                     (addr - args.lo) / 1e6 / max(time.time() - t0, 1e-9)), flush=True)

    hits.sort(key=lambda t: -t[1])
    print("\n[gob] 扫描 %.0fs，候选区段 %d 个（按长度降序）" % (time.time() - t0, len(hits)))
    for a, ln in hits[:25]:
        print("    base=0x%-12X items=%-6d bytes=0x%-7X %s"
              % (a, ln, ln * ITEM, "★ 可能是 4096 的 chunk" if 1000 <= ln <= 4100 else ""))
    json.dump([{"base": a, "items": ln} for a, ln in hits],
              open(os.path.join(LOGS, "gob_candidates.json"), "w"), indent=1)
    print("[gob] 已存 logs\\gob_candidates.json")
    return 0


def cmd_verify(args):
    drv = get_driver()
    pool, poolset = load_pool()
    rdata, _ = build_rdata(drv)
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)

    def in_rdata(v):
        i = int(np.searchsorted(rlo, np.uint64(v), side="right")) - 1
        return 0 <= i < rhi.size and rlo[i] <= v < rhi[i]

    n = min(args.sample, args.count)
    res = batch_read(drv, [(args.base + i * ITEM, ITEM) for i in range(n)], tmo=3.0)
    ok_ptr = ok_cls = ok_vt = 0
    for i, b in enumerate(res):
        if not b or len(b) < ITEM:
            continue
        obj, = struct.unpack_from("<Q", b, 0)
        fl, ser = struct.unpack_from("<II", b, 8)
        good_p = obj in poolset
        ok_ptr += good_p
        h = drv.read(obj, 0x28) if good_p else None
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        cls, = struct.unpack_from("<Q", h, 0x10)
        ni, = struct.unpack_from("<I", h, 0x18)
        if cls in poolset:
            ok_cls += 1
        if in_rdata(vt):
            ok_vt += 1
        if i < 8:
            print("    item[%d] obj=0x%-12X flags=0x%-6X ser=%-6d vt=0x%-11X clsInPool=%s rdata=%s nameIdx=%d"
                  % (i, obj, fl, ser, vt, cls in poolset, in_rdata(vt), ni))
    print("\n[verify] 抽样 %d：obj∈池 %d，class∈池 %d，vtable∈rdata %d" % (n, ok_ptr, ok_cls, ok_vt))
    verdict = ok_ptr >= n * 0.9 and ok_cls >= n * 0.8 and ok_vt >= n * 0.8
    print("[verify] %s" % ("★ 通过：这就是 GObjects chunk" if verdict else "✗ 不像 GObjects chunk"))
    return 0


def cmd_enum(args):
    drv = get_driver()
    pool, poolset = load_pool()
    n = args.count
    res = batch_read(drv, [(args.base + i * ITEM, ITEM) for i in range(n)], tmo=3.0)
    objs = []
    for i, b in enumerate(res):
        if not b or len(b) < ITEM:
            continue
        obj, = struct.unpack_from("<Q", b, 0)
        if obj:
            objs.append((i, obj))
    inpool = sum(1 for _, o in objs if o in poolset)
    print("[enum] 段 0x%X 共 %d 项：非空对象 %d，其中在已知池内 %d，**池外 %d**"
          % (args.base, n, len(objs), inpool, len(objs) - inpool))

    outs = [o for _, o in objs if o not in poolset]
    print("\n[enum] 池外对象（= vtable 扫描漏掉的，最可能是活体）：")
    res2 = batch_read(drv, [(o, 0x28) for o in outs], tmo=3.0)
    named = []
    for o, h in zip(outs, res2):
        if not h or len(h) < 0x28:
            print("    0x%-12X 读失败" % o)
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        fl, ix = struct.unpack_from("<II", h, 8)
        cls, = struct.unpack_from("<Q", h, 0x10)
        ni, nn = struct.unpack_from("<II", h, 0x18)
        named.append({"obj": o, "vt": vt, "flags": fl, "idx": ix, "cls": cls, "name": ni, "num": nn})
        print("    0x%-12X vt=0x%-11X flags=0x%-8X cls=0x%-11X nameIdx=%-7d num=%d" % (o, vt, fl, cls, ni, nn))
    if named:
        json.dump(named, open(os.path.join(LOGS, "gob_extra_objs.json"), "w"), indent=1)
        print("\n[enum] 已存 logs\\gob_extra_objs.json")
    return 0


def cmd_list(args):
    drv = get_driver()
    _, poolset = load_pool()
    n = min(args.count, 64)
    res = batch_read(drv, [(args.base + i * ITEM, ITEM) for i in range(n)], tmo=3.0)
    for i, b in enumerate(res):
        if not b:
            print("    [%3d] 读失败" % i)
            continue
        obj, fl, ser = struct.unpack("<QII", b)
        print("    [%3d] 0x%X  obj=0x%-12X flags=0x%-6X ser=%-6d %s"
              % (i, args.base + i * ITEM, obj, fl, ser, "" if obj in poolset else "← 池外"))
    return 0


def cmd_enumall(args):
    """把所有候选段当作 GObjects 遍历，统计池外对象（= vtable 扫描漏掉的活体候选）"""
    drv = get_driver()
    pool, poolset = load_pool()
    cands = json.load(open(os.path.join(LOGS, "gob_candidates.json")))
    if args.min_items:
        cands = [c for c in cands if c["items"] >= args.min_items]
    print("[all] 候选段 %d 个，对象池 %d" % (len(cands), pool.size))

    total = 0
    objs = []
    for c in cands:
        base, cnt = c["base"], c["items"]
        res = batch_read(drv, [(base + i * ITEM, ITEM) for i in range(cnt)], tmo=3.0)
        for b in res:
            if not b:
                continue
            v, = struct.unpack_from("<Q", b, 0)
            if v:
                objs.append(v)
        total += cnt

    uniq = set(objs)
    out = [o for o in uniq if o not in poolset]
    print("[all] 项 %d，非空 %d，唯一 %d，在池内 %d，**池外 %d**"
          % (total, len(objs), len(uniq), len(uniq) - len(out), len(out)))
    if not out:
        print("[all] 结论：GObjects 里没有池外对象 —— 说明 vtable 扫描已覆盖 GObjects 的全部内容")
        return 0

    # 池外对象：读头 + 类名索引，并按类聚合
    res2 = batch_read(drv, [(o, 0x28) for o in out], tmo=3.0)
    rows = []
    for o, h in zip(out, res2):
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        fl, ix = struct.unpack_from("<II", h, 8)
        cls, = struct.unpack_from("<Q", h, 0x10)
        ni, nn = struct.unpack_from("<II", h, 0x18)
        rows.append({"obj": o, "vt": vt, "flags": fl, "cls": cls, "name": ni, "num": nn})
    print("[all] 池外对象可读头 %d 个；按类聚合（前 12）：" % len(rows))
    agg = {}
    for r in rows:
        agg.setdefault(r["cls"], []).append(r)
    for cls, lst in sorted(agg.items(), key=lambda kv: -len(kv[1]))[:12]:
        print("    cls=0x%-12X %-5d 个   例 obj=0x%-12X nameIdx=%-7d num=%d"
              % (cls, len(lst), lst[0]["obj"], lst[0]["name"], lst[0]["num"]))
    json.dump(rows, open(os.path.join(LOGS, "gob_outside.json"), "w"), indent=1)
    print("[all] 已存 logs\\gob_outside.json")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan")
    s.add_argument("--lo", type=lambda x: int(x, 0), default=0x01000000)
    s.add_argument("--hi", type=lambda x: int(x, 0), default=0x400000000)
    s.add_argument("--seg", type=lambda x: int(x, 0), default=0x40000)
    s.add_argument("--min-run", type=int, default=64)
    s.set_defaults(fn=cmd_scan)

    v = sub.add_parser("verify")
    v.add_argument("--base", type=lambda x: int(x, 0), required=True)
    v.add_argument("--count", type=int, default=4096)
    v.add_argument("--sample", type=int, default=32)
    v.set_defaults(fn=cmd_verify)

    e = sub.add_parser("enum")
    e.add_argument("--base", type=lambda x: int(x, 0), required=True)
    e.add_argument("--count", type=int, default=4096)
    e.set_defaults(fn=cmd_enum)

    l = sub.add_parser("list")
    l.add_argument("--base", type=lambda x: int(x, 0), required=True)
    l.add_argument("--count", type=int, default=64)
    l.set_defaults(fn=cmd_list)

    ea = sub.add_parser("enumall")
    ea.add_argument("--min-items", type=int, default=32)
    ea.set_defaults(fn=cmd_enumall)

    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
