# -*- coding: utf-8 -*-
r"""按进程已提交内存区域扫 UObject（替代 uobj_scan 的 8GB 盲扫）

流程:
  VirtualQueryEx(PROCESS_QUERY_LIMITED_INFORMATION) 枚举 MEM_COMMIT 区域
  -> 按 0x40000 分段 -> 驱动 read_group -> 与 uobj_scan 相同的 UObject 头判据
  -> 写 logs\uobj_scan.npz（格式同 uobj_scan.py，classes 可直接用）

用法:
    python tools\uobj_scan_regions.py --pid 4860
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import (  # noqa: E402
    build_rdata, read_group, get_driver, in_rdata_vec,
    SEG, GROUP, OBJ_NPZ, PTR_MIN, PTR_MAX, LOGS,
)


def regions(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        raise SystemExit("OpenProcess failed: %d" % ctypes.get_last_error())

    class MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wt.DWORD), ("align1", wt.DWORD),
            ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
            ("Protect", wt.DWORD), ("Type", wt.DWORD), ("align2", wt.DWORD),
        ]

    k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    a = 0
    out = []
    while a < 0x7FFFFFFFFFFF:
        m = MBI()
        r = k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m))
        if not r:
            break
        base = m.BaseAddress or 0
        size = m.RegionSize or 0
        if size <= 0:
            break
        if m.State == 0x1000 and m.Protect != 0 and (m.Protect & 0x100) == 0:
            out.append((base, size))
        a = base + size
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--out", default=OBJ_NPZ)
    args = ap.parse_args()

    drv = get_driver()
    rdata, _ = build_rdata(drv)
    rlo = np.array([s for s, _ in rdata], dtype=np.uint64)
    rhi = np.array([e for _, e in rdata], dtype=np.uint64)
    regs = regions(args.pid)
    print("[rscan] regions=%d totalGB=%.2f rdata=%d"
          % (len(regs), sum(s for _, s in regs) / 2 ** 30, len(rdata)), flush=True)

    objs, clss, nidx = [], [], []
    t0 = time.time()
    nseg = nfail = nread = 0
    for rb, rsz in regs:
        start = rb & ~7
        end = rb + rsz
        addr = start
        while addr < end:
            ops = []
            a = addr
            while a < end and len(ops) < GROUP:
                sz = min(SEG, end - a)
                ops.append((a, int(sz)))
                a += SEG
            addr = a
            res = read_group(drv, ops, tmo=6.0)
            for (base, size), b in zip(ops, res):
                nseg += 1
                if not b or len(b) < 0x40:
                    nfail += 1
                    continue
                nread += len(b)
                n8 = len(b) // 8 * 8
                q = np.frombuffer(b[:n8], dtype=np.uint64)
                hit = np.nonzero(in_rdata_vec(q, rlo, rhi))[0]
                if hit.size == 0:
                    continue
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
                    nidx.append(int(n))
            if nseg % 2000 == 0:
                print("    seg=%d fail=%d objects=%d %.0fMB/s"
                      % (nseg, nfail, len(objs), nread / 1e6 / max(time.time() - t0, 1e-9)),
                      flush=True)

    print("[rscan] %.1fs seg=%d fail=%d read=%.1fMB objects=%d"
          % (time.time() - t0, nseg, nfail, nread / 1e6, len(objs)), flush=True)
    if not objs:
        print("[rscan] no objects")
        return 1
    np.savez_compressed(args.out, obj=np.array(objs, dtype=np.uint64),
                        cls=np.array(clss, dtype=np.uint64),
                        name=np.array(nidx, dtype=np.int32))
    print("[rscan] saved", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
