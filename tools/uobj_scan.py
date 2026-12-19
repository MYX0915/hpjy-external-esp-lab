# -*- coding: utf-8 -*-
r"""
全量 UObject 枚举（缓冲内 numpy 校验，一遍过全地址空间）

为什么需要它
------------
find_pawn / enum_objects 的判据只有"首 qword 指向模块 rdata"，任何指向 rdata 的
指针都会被当成对象起点 → 8 万"对象"里真 UObject 是 0 个（tools\uobj_val.py 已证）。
本工具用完整 UObject 头判据在**读出的缓冲里**直接筛，不再多花一次往返。

UE4.18 UObject 头（0x28）：
    +0x00 vtable ∈ rdata      +0x08 flags  (<0x40000000)   +0x0C index (0<i<4e6)
    +0x10 class  canonical 8 对齐堆指针                    +0x18 nameIdx (0<i<4e6)
    +0x1C nameNum (<1e5)

子命令
------
    scan     遍历 [lo,hi) 收集通过头校验的对象 → logs\uobj_scan.npz
    classes  校验 ClassPrivate 自身 → 分组统计 → logs\uobj_classes.json
    cam      在对象 +0x640 附近找 CameraCache.POV（SDK：loc+0x650 rot+0x668 fov+0x680）
    dump     打印若干对象的前 0x100 字节（排错用）

用法：
    python tools\uobj_scan.py scan --lo 0x01000000 --hi 0x200000000
    python tools\uobj_scan.py classes
    python tools\uobj_scan.py cam
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

LOGS = os.path.join(HERE, "logs")
SEG = 0x40000          # 256 KB/段
GROUP = 14             # 14 × 256KB = 3.67MB < 4MB 上限
PTR_MIN, PTR_MAX = 0x10000, 0x00007FFFFFFF0000

OBJ_NPZ = os.path.join(LOGS, "uobj_scan.npz")
CLS_JSON = os.path.join(LOGS, "uobj_classes.json")


# ---------------------------------------------------------------- 基础
def get_driver():
    d = Driver()
    if not d.alive():
        sys.exit("驱动不在线")
    return d


def build_rdata(drv):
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
    rdata = sorted(set(rdata))
    return rdata, mods


def in_rdata_vec(q, rlo, rhi):
    """q: uint64 数组；返回是否落在任一 rdata 段"""
    if q.size == 0:
        return np.zeros(q.shape, dtype=bool)
    idx = np.searchsorted(rlo, q, side="right") - 1
    ok = idx >= 0
    if ok.any():
        ii = np.clip(idx, 0, len(rhi) - 1)
        ok &= q < rhi[ii]
    return ok


def batch_read(drv, ops, tmo=6.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(read_group(drv, ops[i:i + 128], tmo=tmo))
    return out


BAD_NPZ = None


def _load_bad():
    global BAD_NPZ
    if BAD_NPZ is None:
        p = os.path.join(LOGS, "bad_blocks.json")
        try:
            BAD_NPZ = set(json.load(open(p)))
        except Exception:
            BAD_NPZ = set()
    return BAD_NPZ


def _save_bad():
    p = os.path.join(LOGS, "bad_blocks.json")
    json.dump(sorted(str(x) for x in _load_bad()), open(p, "w"))


def read_group(drv, ops, tmo=6.0):
    """
    安全批量读：
      ① 驱动一次请求总输出上限 4MB，超了整个请求会被截断 → 按 3.6MB 分片
      ② 驱动的失败段会写入"声明的长度"却不带数据，毒化整包（gen<=68）；
         gen 69 已修（失败段写 0），这里仍保留逐段兜底 + 坏块缓存
    """
    if not ops:
        return []
    # ① 按输出预算 + 128 段上限分片
    budget = 3_600_000
    chunks, cur, cur_sz = [], [], 0
    for o in ops:
        sz = o[1] + 4
        if cur and (cur_sz + sz > budget or len(cur) >= 128):
            chunks.append(cur)
            cur, cur_sz = [], 0
        cur.append(o)
        cur_sz += sz
    if cur:
        chunks.append(cur)
    if len(chunks) > 1:
        out = []
        for c in chunks:
            out.extend(read_group(drv, c, tmo=tmo))
        return out

    bad = _load_bad()
    res_map = {}
    keep = [(a, s) for a, s in ops if str(a) not in bad]
    if keep:
        res = drv.read_batch(keep, timeout=tmo)
        if drv.last_parse_ok:
            # 解析成功：其中的 None 表示"该段确实不可读"，直接采信（gen69 起不再毒化整包）
            for (a, s), r in zip(keep, res):
                res_map[a] = r
                if r is None:
                    bad.add(str(a))
            if any(r is None for r in res):
                _save_bad()
        else:
            newbad = 0
            for a, s in keep:
                r = drv.read_batch([(a, s)], timeout=tmo)[0]
                if r is None and drv.last_parse_ok:
                    bad.add(str(a))
                    newbad += 1
                res_map[a] = r
            if newbad:
                _save_bad()
    return [res_map.get(a) for a, s in ops]


# ---------------------------------------------------------------- probe
def cmd_probe(args):
    """
    快速建立"未映射块"表：对每个 256KB 块只读 4KB 探针。
    目的：让随后的 scan 不必对未映射区逐段重试（那会慢 10 倍以上）。
    """
    drv = get_driver()
    bad = _load_bad()
    bad.clear()
    addr = args.lo
    t0 = time.time()
    n = 0
    nbad = 0
    while addr < args.hi:
        ops = []
        a = addr
        while a < args.hi and len(ops) < 128:
            ops.append((a, 0x1000))
            a += args.seg
        res = drv.read_batch(ops, timeout=4.0)
        if drv.last_parse_ok:
            for (aa, _), r in zip(ops, res):
                if r is None:
                    bad.add(str(aa))
                    nbad += 1
        else:
            # 整包解析失败（极少见），逐段确认
            for aa, _ in ops:
                r = drv.read_batch([(aa, 0x1000)], timeout=4.0)[0]
                if r is None:
                    bad.add(str(aa))
                    nbad += 1
        n += len(ops)
        addr = a
        if n % 4096 == 0:
            print("    已探 %d 块  不可读 %d  %.1fs" % (n, nbad, time.time() - t0), flush=True)
    _save_bad()
    print("[probe] 探针 %d 块，不可读 %d 块，用时 %.1fs，已写入 bad_blocks.json"
          % (n, nbad, time.time() - t0))
    return 0


# ---------------------------------------------------------------- scan
def cmd_scan(args):
    drv = get_driver()
    rdata, _ = build_rdata(drv)
    print("[scan] rdata 段 %d" % len(rdata))
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)

    objs, clss, nidx_all = [], [], []
    addr = args.lo
    t0 = time.time()
    nseg = nfail = 0
    while addr < args.hi:
        ops = []
        a = addr
        while a < args.hi and len(ops) < GROUP:
            ops.append((a, SEG))
            a += SEG
        addr = a
        res = read_group(drv, ops, tmo=8.0)
        for (base, size), b in zip(ops, res):
            nseg += 1
            if not b or len(b) < 0x40:
                nfail += 1
                continue
            n8 = len(b) // 8 * 8
            q = np.frombuffer(b[:n8], dtype=np.uint64)
            hit = np.nonzero(in_rdata_vec(q, rlo, rhi))[0]
            if hit.size == 0:
                continue
            # 头部字段必须完整落在本缓冲内
            hit = hit[hit * 8 + 0x28 <= n8]
            if hit.size == 0:
                continue
            i32 = np.frombuffer(b[:n8], dtype=np.int32)
            flags = i32[hit * 2 + 2]
            index = i32[hit * 2 + 3]
            name = i32[hit * 2 + 6]
            num = i32[hit * 2 + 7]
            cls = q[hit + 2]
            ok = ((flags >= 0) & (flags < 0x80000000)
                  & (index > 0) & (index < 4_000_000)
                  & (cls > PTR_MIN) & (cls < PTR_MAX) & ((cls & 7) == 0)
                  & (name > 0) & (name < 4_000_000)
                  & (num >= 0) & (num < 100_000))
            if not ok.any():
                continue
            sel = hit[ok]
            for i, c, n in zip(sel, cls[ok], name[ok]):
                objs.append(base + int(i) * 8)
                clss.append(int(c))
                nidx_all.append(int(n))
        if nseg % 280 == 0:
            el = time.time() - t0
            done = (addr - args.lo) / max(1, addr - args.lo)  # noqa: F841
            print("    0x%X  段 %d 失败 %d 对象 %d  %.1f MB/s"
                  % (addr, nseg, nfail, len(objs),
                     (addr - args.lo) / 1e6 / max(el, 1e-9)), flush=True)

    el = time.time() - t0
    print("[scan] 完成 %.1fs：段 %d 失败 %d 对象 %d" % (el, nseg, nfail, len(objs)))
    if not objs:
        print("[scan] 没找到对象")
        return 1
    np.savez_compressed(OBJ_NPZ,
                        obj=np.array(objs, dtype=np.uint64),
                        cls=np.array(clss, dtype=np.uint64),
                        name=np.array(nidx_all, dtype=np.int32))
    print("[scan] 已存 %s" % OBJ_NPZ)
    return 0


# ---------------------------------------------------------------- classes
def cmd_classes(args):
    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs, clss = z["obj"], z["cls"]
    uniq = np.unique(clss)
    print("[cls] 对象 %d / 类候选 %d" % (objs.size, uniq.size))
    heads = batch_read(drv, [(int(c), 0x28) for c in uniq], tmo=3.0)
    rdata, mods = build_rdata(drv)
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)
    good = {}
    for c, h in zip(uniq, heads):
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        flags, index = struct.unpack_from("<II", h, 8)
        nidx, nnum = struct.unpack_from("<II", h, 0x18)
        if not in_rdata_vec(np.array([vt], dtype=np.uint64), rlo, rhi)[0]:
            continue
        if not (0 <= flags < 0x40000000) or not (0 < index < 4_000_000):
            continue
        if not (0 < nidx < 4_000_000) or not (0 <= nnum < 100_000):
            continue
        good[int(c)] = {"vt": int(vt), "nameIdx": int(nidx), "index": int(index)}
    print("[cls] 类对象合格 %d / %d" % (len(good), uniq.size))

    keep = np.isin(clss, np.array(list(good.keys()), dtype=np.uint64))
    print("[cls] ★ 真 UObject %d / %d" % (int(keep.sum()), objs.size))
    o2, c2 = objs[keep], clss[keep]

    groups = {}
    for o, c in zip(o2, c2):
        groups.setdefault(int(c), []).append(int(o))
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    print("[cls] 类数 %d；前 25：")
    for c, lst in ranked[:25]:
        g = good[c]
        print("    class=0x%-12X vt=0x%-11X nameIdx=%-7d 实例=%-6d 例=0x%X"
              % (c, g["vt"], g["nameIdx"], len(lst), lst[0]))
    json.dump({str(c): {"vt": good[c]["vt"], "nameIdx": good[c]["nameIdx"],
                        "count": len(lst), "objs": lst[:40]}
               for c, lst in groups.items()},
              open(CLS_JSON, "w"), indent=1)
    print("[cls] 已存 %s" % CLS_JSON)
    return 0


# ---------------------------------------------------------------- cam
def cmd_cam(args):
    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs, clss = z["obj"], z["cls"]
    if os.path.exists(CLS_JSON):
        good = set(int(k) for k in json.load(open(CLS_JSON)).keys())
        keep = np.array([int(c) in good for c in clss])
        objs, clss = objs[keep], clss[keep]
    print("[cam] 检查 %d 个对象在 +0x640 处是否符合 CameraCache.POV" % objs.size)

    PT = 0x630
    LN = 0x70
    res = batch_read(drv, [(int(o) + PT, LN) for o in objs])
    hits = []
    for o, b in zip(objs, res):
        if not b or len(b) < LN:
            continue
        f = np.frombuffer(b, dtype=np.float32)
        if not np.all(np.isfinite(f)):
            continue
        # SDK: mgr+0x650 loc, +0x668 rot, +0x680 fov  => 相对 PT: 0x20, 0x38, 0x50
        lx, ly, lz = f[8], f[9], f[10]
        pit, yaw, rol = f[14], f[15], f[16]
        fov = f[20]
        if not (1000.0 < abs(lx) < 2.0e6 and 1000.0 < abs(ly) < 2.0e6):
            continue
        if not (-5000.0 < lz < 200000.0):
            continue
        if not (-89.5 < pit < 89.5) or not (-180.5 < yaw < 180.5) or abs(rol) > 20:
            continue
        if not (30.0 < fov < 130.0):
            continue
        hits.append((int(o), (lx, ly, lz), (pit, yaw, rol), fov))
        print("[cam] ★ obj=0x%X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
              % (int(o), lx, ly, lz, pit, yaw, rol, fov), flush=True)
    print("[cam] 命中 %d" % len(hits))
    if hits:
        json.dump([{"obj": h[0], "loc": h[1], "rot": h[2], "fov": h[3]} for h in hits],
                  open(os.path.join(LOGS, "cam_hits.json"), "w"), indent=1)
    return 0


# ---------------------------------------------------------------- dump
def cmd_dump(args):
    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs = z["obj"]
    idx = np.random.default_rng(0).choice(objs.size, size=min(args.n, objs.size), replace=False)
    for i in idx:
        o = int(objs[i])
        b = drv.read(o, 0x100)
        print("\n=== 0x%X ===" % o)
        if not b:
            print("  读失败")
            continue
        for r in range(0, len(b), 16):
            chunk = b[r:r + 16]
            print("  +%03X  %s  |%s|" % (r, " ".join("%02X" % x for x in chunk),
                                         "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)))
    return 0


# ---------------------------------------------------------------- povscan
def cmd_povscan(args):
    """
    位置无关的 POV 特征扫描（只在真 UObject 体内找）
    特征（FMinimalViewInfo 语义，不绑定具体偏移）：
        +0x00 Location  = 3 float，地图量级（|x|,|y| ∈ [1e4, 2e6]，z ∈ [-20k, 2e5]）
        +0x18 Rotation  = pitch∈(-89,89) yaw∈(-180,180) |roll|<10
        +0x30 FOV       = (25, 130)
    """
    drv = get_driver()
    z = np.load(OBJ_NPZ)
    objs, clss = z["obj"], z["cls"]
    good = None
    if os.path.exists(CLS_JSON):
        good = {int(k) for k in json.load(open(CLS_JSON))}
        keep = np.array([int(c) in good for c in clss])
        objs, clss = objs[keep], clss[keep]
    objs = [int(o) for o in objs]
    print("[pov] 扫描 %d 个真 UObject 的前 0x%X 字节" % (len(objs), args.win))

    LN = args.win
    res = batch_read(drv, [(o, LN) for o in objs], tmo=3.0)
    hits = []
    nfloat = LN // 4
    for o, b in zip(objs, res):
        if not b or len(b) < LN:
            continue
        f = np.frombuffer(b, dtype=np.float32)
        m = nfloat - 14
        if m <= 0:
            continue
        ax, ay, az = np.abs(f[0:m]), np.abs(f[1:m + 1]), f[2:m + 2]
        pit, yaw, rol = f[6:m + 6], f[7:m + 7], f[8:m + 8]
        fov = f[12:m + 12]
        mask = ((ax > 1.0e4) & (ax < 2.0e6) & (ay > 1.0e4) & (ay < 2.0e6)
                & (az > -2.0e4) & (az < 2.0e5)
                & (pit > -89.0) & (pit < 89.0)
                & (yaw > -180.0) & (yaw < 180.0) & (np.abs(rol) < 10.0)
                & (fov > 25.0) & (fov < 130.0))
        idx = np.nonzero(mask)[0]
        for i in idx:
            hits.append({"obj": o, "off": int(i) * 4,
                         "loc": [float(f[i]), float(f[i + 1]), float(f[i + 2])],
                         "rot": [float(f[i + 6]), float(f[i + 7]), float(f[i + 8])],
                         "fov": float(f[i + 12])})
    print("[pov] 命中 %d 个" % len(hits))
    hits.sort(key=lambda h: (h["obj"], h["off"]))
    for h in hits[:40]:
        print("    obj=0x%-12X +0x%04X loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
              % (h["obj"], h["off"], h["loc"][0], h["loc"][1], h["loc"][2],
                 h["rot"][0], h["rot"][1], h["rot"][2], h["fov"]))
    out = args.out or os.path.join(LOGS, "pov_hits.json")
    json.dump(hits, open(out, "w"), indent=1)
    print("[pov] 已存 %s" % out)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--lo", type=lambda x: int(x, 0), default=0x01000000)
    s.add_argument("--hi", type=lambda x: int(x, 0), default=0x200000000)
    s.set_defaults(fn=cmd_scan)
    pb = sub.add_parser("probe")
    pb.add_argument("--lo", type=lambda x: int(x, 0), default=0x01000000)
    pb.add_argument("--hi", type=lambda x: int(x, 0), default=0x400000000)
    pb.add_argument("--seg", type=lambda x: int(x, 0), default=0x40000)
    pb.set_defaults(fn=cmd_probe)
    c = sub.add_parser("classes")
    c.set_defaults(fn=cmd_classes)
    m = sub.add_parser("cam")
    m.set_defaults(fn=cmd_cam)
    pv = sub.add_parser("povscan")
    pv.add_argument("--win", type=lambda x: int(x, 0), default=0x1000)
    pv.add_argument("--out", default=None)
    pv.set_defaults(fn=cmd_povscan)
    d = sub.add_parser("dump")
    d.add_argument("--n", type=int, default=5)
    d.set_defaults(fn=cmd_dump)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
