# -*- coding: utf-8 -*-
r"""
全内存按 64 位值精确查找（客户端版 find64，比内核版快得多）

用途：已知类对象地址，找"所有以它为 class 的实例"
      —— 实例的 +0x10 就是类指针，所以直接搜这个 qword，
         不依赖我们对象表里的头校验（能捞到被判据漏掉的活体）。

用法：
    python tools\find_val64.py 0x1C64DE00
    python tools\find_val64.py 0x1C64DE00 --lo 0x01000000 --hi 0x400000000 --depth 0x1000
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

from tools.uobj_scan import read_group, get_driver, SEG, GROUP  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("value", type=lambda x: int(x, 0))
    ap.add_argument("--lo", type=lambda x: int(x, 0), default=0x01000000)
    ap.add_argument("--hi", type=lambda x: int(x, 0), default=0x400000000)
    ap.add_argument("--classoff", type=lambda x: int(x, 0), default=0x10)
    ap.add_argument("--probe", type=lambda x: int(x, 0), default=0x0,
                    help="命中后读取候选对象前 N 字节并打印摘要")
    args = ap.parse_args()

    drv = get_driver()
    v = np.uint64(args.value)
    hits = []
    addr = args.lo
    t0 = time.time()
    nseg = 0
    while addr < args.hi:
        ops = []
        a = addr
        while a < args.hi and len(ops) < GROUP:
            ops.append((a, SEG))
            a += SEG
        addr = a
        res = read_group(drv, ops, tmo=4.0)
        for (base, size), b in zip(ops, res):
            if not b:
                continue
            n8 = len(b) // 8 * 8
            q = np.frombuffer(b[:n8], dtype=np.uint64)
            idx = np.nonzero(q == v)[0]
            for i in idx:
                hits.append(base + int(i) * 8)
        nseg += len(ops)
        if nseg % 1000 == 0:
            print("    0x%X  段 %d 命中 %d  %.1f MB/s"
                  % (addr, nseg, len(hits), (addr - args.lo) / 1e6 / max(time.time() - t0, 1e-9)),
                  flush=True)
    print("[f64] 扫描 %.1fs，命中 %d 处" % (time.time() - t0, len(hits)))

    objs = [h - args.classoff for h in hits if h >= args.classoff]
    try:
        outp = os.path.join(HERE, "logs", "find64_%X.json" % args.value)
        json.dump({"value": args.value, "hits": hits, "objs": objs}, open(outp, "w"))
        print("[f64] 已保存 %s（hits=%d）" % (outp, len(hits)))
    except Exception as e:
        print("[f64] 保存失败 %r" % (e,))
    print("[f64] 候选对象（命中-$0x%X）：" % args.classoff)
    for o in objs[:60]:
        b = drv.read(o, 0x30)
        if not b or len(b) < 0x30:
            print("    obj=0x%-12X （读失败）" % o)
            continue
        vt, = struct.unpack_from("<Q", b, 0)
        fl, ix = struct.unpack_from("<II", b, 8)
        cls, = struct.unpack_from("<Q", b, 0x10)
        ni, nn = struct.unpack_from("<II", b, 0x18)
        print("    obj=0x%-12X vt=0x%-11X flags=0x%-8X idx=%-7d cls=0x%-11X nameIdx=%-7d"
              % (o, vt, fl, ix, cls, ni))
        if args.probe:
            body = drv.read(o, args.probe)
            if body:
                for r in range(0, min(len(body), 0x200), 16):
                    ch = body[r:r + 16]
                    print("        +%03X  %s  |%s|"
                          % (r, " ".join("%02X" % x for x in ch),
                             "".join(chr(x) if 32 <= x < 127 else "." for x in ch)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
