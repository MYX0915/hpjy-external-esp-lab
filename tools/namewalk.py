# -*- coding: utf-8 -*-
r"""
顺序走名字表：从块首逐条解析，得到完整 index → 名字（不漏记录）

记录布局（实测）：[qword][int32 table_idx][ASCII 名字][补 0 到 8 字节]
下一记录 = align8(本条起始 + 12 + len(name) + 1)

用法：
    python tools\namewalk.py --base 0xE2B0000 --size 0x80000
    python tools\namewalk.py --base 0xE2B0000 --size 0x80000 --find World,LocalPlayer
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from tools.uobj_scan import read_group, LOGS, get_driver  # noqa: E402

CHUNK = 0x10000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--size", type=lambda x: int(x, 0), default=0x80000)
    ap.add_argument("--find", default="")
    ap.add_argument("--out", default=os.path.join(LOGS, "names_seq.json"))
    ap.add_argument("--show", type=int, default=0)
    args = ap.parse_args()

    drv = get_driver()
    buf = b""
    got = 0
    while got < args.size:
        b = read_group(drv, [(args.base + got, min(CHUNK, args.size - got))], tmo=4.0)[0]
        if not b:
            break
        buf += b
        got += len(b)
        if len(b) < CHUNK:
            break
    print("[walk] 读到 0x%X 字节" % len(buf))

    recs = {}
    off = 0
    bad = 0
    while off + 13 <= len(buf):
        idx = int.from_bytes(buf[off + 8:off + 12], "little", signed=True)
        end = buf.find(b"\x00", off + 12, min(off + 12 + 512, len(buf)))
        if end < 0:
            break
        raw = buf[off + 12:end]
        if not (0 <= idx < 4_000_000) or not raw or len(raw) > 400:
            off += 8
            bad += 1
            if bad > 4000:
                break
            continue
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            off += 8
            bad += 1
            if bad > 4000:
                break
            continue
        recs.setdefault(idx, name)
        nxt = end + 1
        nxt = (nxt + 7) // 8 * 8
        off = nxt
        bad = 0

    ks = sorted(recs)
    print("[walk] 记录 %d，idx %s..%s" % (len(recs), ks[0] if ks else "-", ks[-1] if ks else "-"))
    if args.show:
        for k in ks[:args.show]:
            print("    idx=%-7d %s" % (k, recs[k]))
    if args.find:
        print("\n[walk] 查询：")
        for w in args.find.split(","):
            hit = [k for k, v in recs.items() if v == w]
            if hit:
                print("    %-24s UE idx=%-7d table idx=%d" % (w, hit[0], hit[0] * 2))
            else:
                print("    %-24s 未找到" % w)
    if recs:
        json.dump({str(k): v for k, v in recs.items()}, open(args.out, "w"), indent=0)
        print("\n[walk] 已存 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
