# -*- coding: utf-8 -*-
r"""
按名字精确定位类 → 实例地址

链路（本轮实测建立）：
  ① 游戏里有一张连续的"名字表"：记录 = [qword][int32 table_idx][ASCII 名字][补 0 到 8]
     表首 0xE2B0000，idx 从 0("None") 单调递增
  ② table_idx = 2 × UE FName 索引（因为 None=0/ByteProperty=2/IntProperty=4…）
  ③ UObject 头 +0x18 存的正是 UE FName 索引（我们对象表里的 nameIdx）
  ⇒ 名字 → table_idx/2 → 在 574k 对象表里查 nameIdx → 得到全部实例地址

用法：
    python tools\name_lookup.py STPlayerCameraManager STExtraPlayerCharacter
    python tools\name_lookup.py --raw Character
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import numpy as np                                   # noqa: E402

from tools.uobj_scan import read_group, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402
from tools.nametable import parse_window              # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
FINDSTR_OUT = os.path.join(PD, "sc_findstr.txt")


def findstr(drv, text: str):
    pat = "0x" + text.encode("ascii").hex()
    try:
        os.remove(FINDSTR_OUT)
    except OSError:
        pass
    drv.cmd("findstr " + pat, wait=r"findstr done", timeout=300)
    if not os.path.exists(FINDSTR_OUT):
        return []
    txt = open(FINDSTR_OUT, "rb").read().decode("utf-8", "replace")
    return [int(l.split()[1], 16) for l in txt.splitlines() if l.startswith("hit ")]


def record_at(drv, addr):
    """读出包含 addr 的那条名字记录 → (table_idx, name)"""
    lo = max(0x10000, addr - 0x100)
    b = drv.read(lo, 0x200)
    if not b:
        return None
    for idx, name, ptr, at in parse_window(b, lo):
        end = at + 12 + len(name) + 1
        if at <= addr < end + 8:
            return idx, name
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("names", nargs="*", default=[])
    ap.add_argument("--raw", default=None, help="只搜字符串，不做索引换算")
    args = ap.parse_args()

    drv = get_driver()
    # 用已缓存的类表（含每个类的 nameIdx 与实例列表），不再重读类头
    cls_tab = json.load(open(CLS_JSON))
    by_name = {}
    groups = {}
    for cs, rec in cls_tab.items():
        c = int(cs)
        by_name.setdefault(int(rec["nameIdx"]), []).append(c)
        groups[c] = [int(x) for x in rec.get("objs", [])]
        groups[c + 0] = groups[c]
    counts = {int(cs): int(rec["count"]) for cs, rec in cls_tab.items()}

    names = args.names or ([args.raw] if args.raw else [])
    for nm in names:
        hits = findstr(drv, nm)
        print("\n=== %s  命中 %d 处 ===" % (nm, len(hits)))
        seen = {}
        for a in hits[:40]:
            r = record_at(drv, a)
            if not r:
                continue
            tidx, full = r
            seen[tidx] = full
        for tidx, full in sorted(seen.items()):
            ue = tidx // 2
            cls_list = by_name.get(ue, [])
            n = sum(counts.get(c, len(groups.get(c, []))) for c in cls_list)
            print("    table_idx=%-7d ue_idx=%-7d %-42s 类%2d 实例%d"
                  % (tidx, ue, full, len(cls_list), n))
            for c in cls_list:
                inst = groups.get(c, [])
                print("         class=0x%-12X 实例=%-5d %s"
                      % (c, counts.get(c, len(inst)),
                         ("例=0x%X" % inst[0]) if inst else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
