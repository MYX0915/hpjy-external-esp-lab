# -*- coding: utf-8 -*-
r"""
内核侧数值搜索的封装（配合 mdump_hot.sys 的 scani32 snap/diff）

流程（你只打一枪，不需要报数字）：
    python tools\kfind.py snap 28        # 记住所有等于 28 的地址（约 30-60 秒）
    # 打一枪
    python tools\kfind.py diff 27        # 只回读那些地址，留变成 27 的（0.2 秒）
    python tools\kfind.py list           # 看剩下的候选 + 当前值
    # 若还剩几个，再打一枪
    python tools\kfind.py diff 26
    python tools\kfind.py chain          # 唯一了就建链（ptr_scan）

输出文件：C:\ProgramData\sc_scani32.txt（驱动写），本工具解析后存 logs\kfind.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
PD = os.environ.get("ProgramData", r"C:\ProgramData")
OUT = os.path.join(PD, "sc_scani32.txt")
STATE = os.path.join(HERE, "logs", "kfind.json")


def parse():
    try:
        txt = open(OUT, "rb").read().decode("utf-8", "replace")
    except OSError:
        return [], ""
    hits = [int(m, 16) for m in re.findall(r"hit=0x([0-9A-Fa-f]+)", txt)]
    tail = txt.splitlines()[-1] if txt.splitlines() else ""
    return hits, tail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["snap", "diff", "list", "chain"])
    ap.add_argument("value", nargs="?", type=lambda s: int(s, 0))
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0)
    args = ap.parse_args()

    from lib.drv import Driver
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")

    if args.cmd in ("snap", "diff"):
        if args.value is None:
            sys.exit("需要值，例如 snap 28")
        if args.cmd == "snap":
            cmd = "scani32 snap 0x%X" % args.value
            if args.lo and args.hi:
                cmd += " 0x%X 0x%X" % (args.lo, args.hi)
            drv.cmd(cmd, wait=r"scani32 snap", timeout=290)
        else:
            drv.cmd("scani32 diff 0x%X" % args.value, wait=r"scani32 diff", timeout=120)
        hits, tail = parse()
        print("[kfind] %s %s → %s" % (args.cmd, args.value, tail))
        print("[kfind] 命中 %d 个" % len(hits))
        json.dump({"value": args.value, "addrs": hits}, open(STATE, "w"))
        for a in hits[:10]:
            print("    0x%X" % a)
        return 0

    st = json.load(open(STATE)) if os.path.exists(STATE) else {"addrs": []}
    addrs = st["addrs"]

    if args.cmd == "list":
        print("[kfind] 候选 %d 个（上次值=%s）" % (len(addrs), st.get("value")))
        for a in addrs[:40]:
            print("    0x%-12X = %s" % (a, drv.i32(a)))
        return 0

    if args.cmd == "chain":
        if len(addrs) != 1:
            sys.exit("候选 %d 个，先 diff 到唯一" % len(addrs))
        a = addrs[0]
        print("[kfind] 唯一地址 0x%X → 建链" % a)
        rc = os.system('"%s" -u "%s" --target 0x%X --levels 3 --win 0x40'
                       % (sys.executable, os.path.join(HERE, "tools", "ptr_scan.py"), a))
        return 0 if rc == 0 else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
