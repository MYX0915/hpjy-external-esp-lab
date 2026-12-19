# -*- coding: utf-8 -*-
r"""
相机记录定位（全自动）：先锁 yaw 记录，再抖它周围 0x400 窗口找 pitch

为什么这样做：
  · 今天的实测证明"临时 POV 缓冲"地址会变，追它没意义
  · 但 yaw 记录曾经在同一地址上稳定出现过两次（0x110708B2C 那类）
  · 所以：先用摆动视角筛出"yaw 在变、地址不变"的记录，然后把它的 0x400 窗口
    整体抖一遍，逐字段看谁跟着 pitch 变 —— pitch 一定在同一条记录的邻近字段里

全程用合成输入（不需要人工转视角）。

用法：
    python tools\cam_yaw_record.py --pos 428808.8,693385.3,365.1
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402
import input_sim as IS                      # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
CAM_OUT = os.path.join(PD, "sc_scancam.txt")
STATE = os.path.join(HERE, "logs", "cam_yaw.json")
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]
TITLE = "和平精英模拟器高清版"


def kcmd(drv, cmd, path, wait=200):
    if os.path.exists(path):
        os.remove(path)
    t0 = time.time()
    drv.cmd(cmd, wait=None, timeout=20)
    while time.time() - t0 < wait and not os.path.exists(path):
        time.sleep(0.25)
    return open(path, "rb").read().decode("utf-8", "replace") if os.path.exists(path) else ""


def read_triples(drv, addrs):
    out = {}
    for k in range(0, len(addrs), 128):
        part = addrs[k:k + 128]
        res = drv.read_batch([(a, 28) for a in part], timeout=0.4)
        for a, b in zip(part, res):
            if b and len(b) == 28:
                out[a] = struct.unpack("<7f", b)
    return out


def wiggle(seconds, title=TITLE, dy=120):
    """上下摆视角（pitch 为主），同时带一点水平偏移"""
    IS.focus(title)
    t0 = time.time()
    i = 0
    while time.time() - t0 < seconds:
        IS.mouse_move(0, -dy if i % 2 == 0 else dy)
        i += 1
        time.sleep(0.05)
    return i


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True)
    ap.add_argument("--gap", type=float, default=6.0)
    ap.add_argument("--top", type=int, default=6)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    bx, by, bz = [struct.unpack("<I", struct.pack("<f", v))[0] for v in (px, py, pz)]
    txt = ""
    for lo0, hi0 in RANGES:
        txt += kcmd(drv, "scancam 0x%X 0x%X 0x%X 0x%X 0x%X" % (bx, by, bz, lo0, hi0), CAM_OUT)
    addrs = sorted({int(m, 16) for m in re.findall(r"hit=0x([0-9A-Fa-f]+)", txt)})
    print("[yaw] 候选 %d" % len(addrs))
    if not addrs:
        return 1

    v1 = read_triples(drv, addrs)
    print("[yaw] 摆动视角 %.0f 秒…" % args.gap)
    wiggle(args.gap)
    v2 = read_triples(drv, addrs)
    ch = []
    for a in v1:
        if a not in v2:
            continue
        dyaw = abs(v2[a][4] - v1[a][4])
        dpit = abs(v2[a][3] - v1[a][3])
        if dyaw > 3 or dpit > 3:
            ch.append((max(dyaw, dpit), dyaw, dpit, a))
    ch.sort(key=lambda t: -t[0])
    print("[yaw] 变化的记录 %d 条：" % len(ch))
    for d, dy, dp, a in ch[: args.top]:
        print("    0x%-12X Δyaw=%.1f Δpitch=%.1f  loc=(%.0f,%.0f,%.0f)"
              % (a, dy, dp, v2[a][0], v2[a][1], v2[a][2]))
    if not ch:
        return 1

    # 取 yaw 变化最大的那条，抖它 ±0x200 的窗口
    a = ch[0][3]
    lo = max(0x10000, a - 0x200)
    w1 = drv.read_batch([(lo, 0x400)], timeout=1.0)[0]
    if not w1:
        return 1
    print("[yaw] 窗口 0x%X 已快照，再摆一次…" % lo)
    wiggle(args.gap)
    w2 = drv.read_batch([(lo, 0x400)], timeout=1.0)[0]
    if not w2:
        return 1

    print("\n[yaw] 窗口内变化的 4 字节字段（前 24 个）：")
    changed = []
    for o in range(0, 0x400 - 4, 4):
        f1, = struct.unpack_from("<f", w1, o)
        f2, = struct.unpack_from("<f", w2, o)
        if f1 == f1 and f2 == f2 and abs(f2 - f1) > 0.01:
            changed.append((abs(f2 - f1), o, f1, f2))
    changed.sort(key=lambda t: -t[0])
    for d, o, f1, f2 in changed[:24]:
        print("    +0x%-4X (0x%X)  %12.3f → %12.3f" % (o, lo + o, f1, f2))

    json.dump({"record": a, "win_lo": lo,
               "changed": [{"off": o, "from": f1, "to": f2} for _, o, f1, f2 in changed[:40]]},
              open(STATE, "w"), indent=2)
    print("\n[yaw] 已存 logs\\cam_yaw.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
