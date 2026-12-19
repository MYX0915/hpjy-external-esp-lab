# -*- coding: utf-8 -*-
r"""
一次性把 dump 里所有类的名字解出来（目标索引集合版）

用法：
    python tools\dump_resolve_all.py --dump logs\dumps\mem_...
输出：
    logs\dump_classnames.json   {clsAddr: {"nameIdx":.., "name":.., "count":..}}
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

from lib.dumpmem import DumpMem  # noqa: E402

PRINT = re.compile(rb"[\x20-\x7e]{2,400}\x00")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--classes", default=os.path.join(HERE, "logs", "uobj_dumpA_classes.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "dump_classnames.json"))
    args = ap.parse_args()

    cj = json.load(open(args.classes))
    print("[all] 类 %d" % len(cj))
    targets = {}
    for cs, rec in cj.items():
        targets.setdefault(int(rec["nameIdx"]) * 2, []).append(int(cs))

    m = DumpMem(args.dump)
    found = {}
    for base, off, size in m.index:
        b = m.read(base, size)
        if not b:
            continue
        for mt in PRINT.finditer(b):
            s = mt.start()
            if s < 12:
                continue
            at = base + s - 12
            if at % 8:
                continue
            idx = int.from_bytes(b[s - 4:s], "little", signed=True)
            if idx in targets:
                ptr = int.from_bytes(b[s - 12:s - 4], "little")
                if 0x10000 < ptr < 0x7FFFFFFFFFFF:
                    name = mt.group(0)[:-1].decode("ascii", "replace")
                    found.setdefault(idx, name)

    out = {}
    for tidx, lst in targets.items():
        nm = found.get(tidx, "")
        for cs in lst:
            out[cs] = {"nameIdx": tidx // 2, "name": nm}
    js = json.load(open(args.classes))
    for cs, rec in js.items():
        if int(cs) in out:
            out[int(cs)]["count"] = rec.get("count", 0)

    print("[all] 解析出名字 %d / %d 类" % (sum(1 for v in out.values() if v["name"]), len(out)))
    json.dump({str(k): v for k, v in out.items()}, open(args.out, "w"))
    print("[all] 已存 %s" % args.out)

    # 关键字速览
    for kw in ("Controller", "CameraManager", "CameraComponent", "Pawn", "Character", "HUD", "World"):
        rows = [(k, v) for k, v in out.items() if kw.lower() in v["name"].lower()]
        rows.sort(key=lambda kv: -(kv[1].get("count") or 0))
        print("\n[all] 含 %s 的类 %d 个：" % (kw, len(rows)))
        for k, v in rows[:12]:
            print("    0x%-12X %-44s 实例=%s" % (k, v["name"][:44], v.get("count")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
