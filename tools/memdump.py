# -*- coding: utf-8 -*-
r"""
把目标进程的可读内存一次性落盘（供离线静态分析），减少对驱动/对局的依赖

输出（logs\dumps\ 下）：
    mem_<pid>_<ts>.bin      原始内存（256KB 块顺序拼接）
    mem_<pid>_<ts>.json     索引：[[base, file_off, size], ...]
    mem_<pid>_<ts>.meta.json  rdata 段 / 模块 / image_base

本轮新增：**覆盖率校验**
    · probe 用 4KB 探针把可读块记下来（12 秒 / 全地址空间）
    · dump 完之后统计「探针说可读、但没落盘」的块；差 >5% 就补抓（最多 3 轮）
    · 之前那份只落了 9060 / 12400 = 73%，类链在缺块处断掉。

用法：
    python tools\memdump.py --lo 0x01000000 --hi 0x400000000
    python tools\memdump.py --list
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import read_group, get_driver  # noqa: E402

DUMPS = os.path.join(HERE, "logs", "dumps")
SEG = 0x40000
GROUP = 14


def probe(drv, lo, hi):
    """返回 (可读块集合, 不可读块集合)"""
    good, bad = [], set()
    addr = lo
    t0 = time.time()
    n = 0
    while addr < hi:
        ops = []
        a = addr
        while a < hi and len(ops) < 128:
            ops.append((a, 0x1000))
            a += SEG
        res = drv.read_batch(ops, timeout=4.0)
        if drv.last_parse_ok:
            for (aa, _), r in zip(ops, res):
                if r:
                    good.append(aa)
                else:
                    bad.add(aa)
        else:
            for aa, _ in ops:
                r = drv.read_batch([(aa, 0x1000)], timeout=4.0)[0]
                if r:
                    good.append(aa)
                else:
                    bad.add(aa)
        addr = a
        n += len(ops)
        if n % 8192 == 0:
            print("    探 %d 块 可读 %d  %.1fs" % (n, len(good), time.time() - t0), flush=True)
    return good, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", type=lambda x: int(x, 0), default=0x01000000)
    ap.add_argument("--hi", type=lambda x: int(x, 0), default=0x400000000)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--max-retry", type=int, default=3)
    args = ap.parse_args()

    os.makedirs(DUMPS, exist_ok=True)
    if args.list:
        for p in sorted(glob.glob(os.path.join(DUMPS, "mem_*.json"))):
            if p.endswith(".meta.json"):
                continue
            try:
                ix = json.load(open(p))
                tot = sum(r[2] for r in ix)
                print("  %-40s 块%5d  %.2f GB" % (os.path.basename(p), len(ix), tot / 1e9))
            except Exception as e:
                print("  %-40s (坏索引: %s)" % (os.path.basename(p), e))
        return 0

    drv = get_driver()
    t0 = time.time()
    print("[dump] probe（4KB 探针，扫全地址空间）…")
    good_list, bad = probe(drv, args.lo, args.hi)
    good = set(good_list)
    print("[dump] 探针完成：可读块 %d，不可读 %d（%.1fs）"
          % (len(good), len(bad), time.time() - t0))

    pid = 0
    try:
        import subprocess
        out = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Process wgprojectm).Id"],
                             capture_output=True, text=True, timeout=10)
        pid = int(out.stdout.strip() or 0)
    except Exception:
        pass
    ts = time.strftime("%Y%m%d_%H%M%S")
    stem = os.path.join(DUMPS, "mem_%d_%s" % (pid, ts))
    binpath, idxpath, metapath = stem + ".bin", stem + ".json", stem + ".meta.json"

    try:
        from tools.uobj_scan import build_rdata
        rdata, mods = build_rdata(drv)
        json.dump({"pid": pid, "image_base": drv.module_base(),
                   "rdata": [[s, e] for s, e in rdata],
                   "modules": [[b, e, n] for b, e, n in mods]}, open(metapath, "w"))
        print("[dump] 元数据：rdata 段 %d，模块 %d" % (len(rdata), len(mods)))
    except Exception as ex:
        print("[dump] 元数据采集失败: %s" % ex)

    index = []
    total = 0
    written = set()
    with open(binpath, "wb") as f:
        def dump_blocks(blocks, tag):
            nonlocal total
            addr = blocks[0] if blocks else 0
            i = 0
            nb = len(blocks)
            while i < nb:
                ops = [(blocks[i + j], SEG) for j in range(min(GROUP, nb - i))]
                i += len(ops)
                res = read_group(drv, ops, tmo=8.0)
                for (base, size), b in zip(ops, res):
                    if not b:
                        continue
                    off = f.tell()
                    f.write(b)
                    index.append([base, off, len(b)])
                    total += len(b)
                    written.add(base)
                if i % 2000 == 0:
                    print("    %s: %d/%d 块  %.2f GB" % (tag, i, nb, total / 1e9), flush=True)
                    json.dump(index, open(idxpath, "w"))

        allblocks = sorted(good)
        dump_blocks(allblocks, "pass0")
        # 补抓：探针说可读但这次失败的
        for r in range(args.max_retry):
            missing = sorted(good - written)
            if not missing:
                break
            pct = 100.0 * len(missing) / max(1, len(good))
            print("[dump] 补抓第 %d 轮：缺 %d 块（%.1f%%）" % (r + 1, len(missing), pct))
            dump_blocks(missing, "retry%d" % (r + 1))

    json.dump(index, open(idxpath, "w"))
    missing = len(good - written)
    print("\n[dump] 完成 %.1fs：写入 %d 块 %.2f GB；可读 %d 块，缺失 %d（%.1f%%）"
          % (time.time() - t0, len(index), total / 1e9, len(good), missing,
             100.0 * missing / max(1, len(good))))
    print("[dump] bin=%s" % binpath)
    print("[dump] idx=%s" % idxpath)
    return 0 if missing <= len(good) * 0.05 else 2


if __name__ == "__main__":
    sys.exit(main())
