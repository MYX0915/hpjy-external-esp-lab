# -*- coding: utf-8 -*-
r"""
Pawn 列表探测：列出当前所有 BP_TrainPlayerPawn_C 及敌我/假人候选字段

    python tools\pawns.py [--lp 0x57B1A280]

每行：地址、self、位置、PlayerState、TeamID、AIPlayerTeamID、bIsABot、PlayerHealth、PlayerName
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lp", type=lambda x: int(x, 0), default=0x57B1A280)
    args = ap.parse_args()
    d = Driver()

    def q(a):
        b = d.read(a, 8)
        return struct.unpack("<Q", b)[0] if b else 0

    pc = q(args.lp + 0x30)
    pawn = q(pc + 0x668) if pc else 0
    if not pc or not pawn:
        sys.exit("链断: LP=0x%X PC=0x%X Pawn=0x%X" % (args.lp, pc, pawn))
    pawn_cls = q(pawn + 0x10)
    level = q(pawn + 0x20)
    b = d.read(level + 0xA0, 16)
    arr_ptr, arr_cnt, _ = struct.unpack("<QII", b)
    arr = d.read(arr_ptr, arr_cnt * 8)
    objs = struct.unpack("<" + "Q" * arr_cnt, arr)

    print("PC=0x%X Pawn=0x%X class=0x%X Level=0x%X actors=%d" % (pc, pawn, pawn_cls, level, arr_cnt))
    rows = []
    for o in objs:
        h = d.read(o + 0x10, 8)
        if not h or struct.unpack("<Q", h)[0] != pawn_cls:
            continue
        pos = struct.unpack("<3f", d.read(o + 0x180, 12))
        ps = q(o + 0x5F8)
        team = bot = ai_team = hp = -1
        if ps:
            v = d.read(ps + 0x7DC, 4)
            if v:
                team = struct.unpack("<i", v)[0]
            v = d.read(ps + 0x5FC, 1)
            if v:
                bot = v[0]
            v = d.read(ps + 0x7E4, 4)
            if v:
                ai_team = struct.unpack("<i", v)[0]
            v = d.read(ps + 0x16D0, 4)
            if v:
                hp = struct.unpack("<i", v)[0]
        rows.append((o, pos, ps, team, ai_team, bot, hp))
    print("%-12s %-4s %-16s %-12s %5s %8s %5s %5s" % ("pawn", "self", "pos", "ps", "team", "aiteam", "bot", "hp"))
    for o, pos, ps, team, ai_team, bot, hp in sorted(rows):
        print("0x%-10X %-4s (%7.0f,%7.0f,%5.0f) 0x%-10X %5d %8d %5d %5d" %
              (o, "Y" if o == pawn else "", pos[0], pos[1], pos[2], ps, team, ai_team, bot, hp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
