# -*- coding: utf-8 -*-
r"""自动找当前 session 的 Character/Pawn 候选（不硬编码类地址）

流程:
  1. 用 tools/name_lookup 的 findstr/record_at 精确解析锚点名字（如 STExtraPlayerCharacter）
     -> 得到本 session 的 ue_idx（名字索引每局会变）
  2. 在 logs\uobj_classes.json 里按 nameIdx 找到锚点 UClass 地址
  3. 对全部类批量 read_batch 读 SuperStruct(+0x30)，向上走链，
     收集所有锚点派生类（含自身）
  4. 对实例数 >0 的派生类，输出实例字段: flags / pos(+0x180) / hp(+0x1060)
     / ps(+0x5F8) / team(ps+0x7DC) / root(+0x260)

用法:
    python tools\pawn_scan.py
    python tools\pawn_scan.py --names STExtraPlayerCharacter,STExtraPlayerCharacter
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver  # noqa: E402
from tools.name_lookup import findstr, record_at  # noqa: E402

POS_OFF = 0x180
HP_OFF = 0x1060
PS_OFF = 0x5F8
ROOT_OFF = 0x260
SUPER_OFF = 0x30


def resolve_name_indices(drv, name):
    """精确名字 -> ue_idx 集合"""
    out = set()
    hits = findstr(drv, name)
    for a in hits:
        r = record_at(drv, a)
        if not r:
            continue
        idx, nm = r
        if nm == name:
            out.add(idx // 2)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", default="STExtraPlayerCharacter,Character")
    ap.add_argument("--max-depth", type=int, default=32)
    ap.add_argument("--clsjson", default=os.path.join(HERE, "logs", "uobj_classes.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "pawn_scan.json"))
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        print("[pawn] 驱动不在线")
        return 1
    cls = json.load(open(args.clsjson, encoding="utf-8", errors="ignore"))

    anchors = {}
    for name in [x.strip() for x in args.names.split(",") if x.strip()]:
        ues = resolve_name_indices(drv, name)
        print("anchor %-28s ue_idx=%s" % (name, sorted(ues) or "NOT FOUND"))
        anchors[name] = ues

    anchor_cls = set()
    for k, rec in cls.items():
        ni = int(rec.get("nameIdx", -1))
        for v in anchors.values():
            if ni in v:
                anchor_cls.add(int(k))
    print("anchor classes:", [hex(x) for x in anchor_cls])
    if not anchor_cls:
        print("[pawn] 锚点类没找到（名字解析失败？）")
        return 1

    keys = [int(k) for k in cls]
    sup = {}
    for i in range(0, len(keys), 128):
        chunk = keys[i:i + 128]
        res = drv.read_batch([(c, 0x40) for c in chunk])
        for c, b in zip(chunk, res):
            if b and len(b) >= 0x38:
                sup[c] = struct.unpack_from("<Q", b, SUPER_OFF)[0]
    print("super map %d/%d" % (len(sup), len(keys)))

    derived = []
    for c in keys:
        cur = c
        for _ in range(args.max_depth):
            if cur in anchor_cls:
                derived.append(c)
                break
            cur = sup.get(cur, 0)
            if not cur:
                break
    print("derived classes:", len(derived))

    out = []
    for c in derived:
        rec = cls[str(c)]
        cnt = int(rec.get("count", 0))
        if cnt <= 0:
            continue
        objs = [int(x) for x in rec.get("objs", [])]
        items = []
        for a in objs:
            h = drv.read(a + 8, 0x10)
            if not h:
                continue
            fl, _ix = struct.unpack_from("<II", h, 0)
            if fl & 0x10:
                continue
            pos = drv.read(a + POS_OFF, 12)
            hp = drv.read(a + HP_OFF, 12)
            ps = drv.read(a + PS_OFF, 8)
            rc = drv.read(a + ROOT_OFF, 8)
            x, y, z = struct.unpack("<3f", pos) if pos and len(pos) == 12 else (0, 0, 0)
            h0 = struct.unpack_from("<f", hp, 0)[0] if hp else 0.0
            h2 = struct.unpack_from("<f", hp, 8)[0] if hp else 0.0
            psv = struct.unpack("<Q", ps)[0] if ps else 0
            rcv = struct.unpack("<Q", rc)[0] if rc else 0
            team = None
            if 0x10000 < psv < 0x7FFFFFFFFFFF0000:
                t = drv.read(psv + 0x7DC, 4)
                if t:
                    team = struct.unpack("<i", t)[0]
            if not (x == x and abs(x) < 1e6 and abs(y) < 1e6 and abs(z) < 1e4):
                continue
            items.append({"actor": hex(a), "flags": hex(fl), "pos": [round(x, 1), round(y, 1), round(z, 1)],
                          "hp": round(h0, 1), "hp2": round(h2, 1), "ps": hex(psv), "team": team,
                          "root": hex(rcv)})
        out.append({"class": hex(c), "ni": rec.get("nameIdx"), "count": cnt, "items": items})

    json.dump(out, open(args.out, "w"), indent=1)
    print("results ->", args.out)
    for d in out:
        print("class %s ni=%s count=%d items=%d" % (d["class"], d["ni"], d["count"], len(d["items"])))
        for it in d["items"][:6]:
            print("   ", it)
    return 0


if __name__ == "__main__":
    sys.exit(main())
