# -*- coding: utf-8 -*-
r"""
反射路线第一步：找 GNames（FName 名字表），然后用名字找 World / Level / 玩家类

UE4.18 的 GNames 结构（TNameEntryArray）：
    .data 里的一个指针 V  →  数组 A（堆，元素是 FNameEntry*）
    A[0] → FNameEntry（堆），内容以 "None" 开头
    A[1] → FNameEntry，"ByteProperty"

找到 A 之后，任意 UObject 的 NamePrivate(+0x18) 是 (uint32 Index, uint32 Number)，
    字符串 = Entry[A[Index >> 16] + (Index & 0xFFFF) * Stride]
Stride 一般是 2（ANSI），本工具会自适应验证。

用途：
    ① 打印前 20 个名字，确认 A 找对了（应是 None / ByteProperty / IntProperty …）
    ② 在 .data 的候选对象里按名字找 World / Level / STExtraPlayerCharacter 等
    ③ 找到 "World" 就顺带验证 PersistentLevel / Levels，写 offsets.json

用法：
    python tools\hunt_names.py
    python tools\hunt_names.py --targets World,Level,STExtraPlayerCharacter,PlayerController
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CACHE = os.path.join(HERE, "logs", "hunt_cache_v2.pkl")
DEFAULT_TARGETS = ("World", "Level", "STExtraPlayerCharacter", "PlayerController",
                   "PlayerCameraManager", "GameInstance", "GameEngine")


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default=None)
    args = ap.parse_args()
    targets = tuple(args.targets.split(",")) if args.targets else DEFAULT_TARGETS

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    imgs = [(base, base + info.size_of_image)]
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    import re
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if mb and msz:
                imgs.append((mb, mb + msz))

    def is_heap(x):
        return bool(x) and 0x10000 <= x < 0x7FFF_FFFF_FFFF and not any(s <= x < e for s, e in imgs)

    if not os.path.exists(CACHE):
        sys.exit("缺缓存：先跑 tools\\hunt_v2.py")
    cache = pickle.load(open(CACHE, "rb"))
    DATA = cache["data"]

    # ---------- ① .data 里所有堆指针候选（去重）
    cands = set()
    for s, b in DATA:
        for o in range(0, len(b) - 8, 8):
            v, = struct.unpack_from("<Q", b, o)
            if is_heap(v):
                cands.add(v)
    cands = sorted(cands)
    print("[names] .data 里的堆指针候选 %d" % len(cands), flush=True)

    # ---------- ② V → A → A[0] 是否 "None"
    lvl1 = batch(drv, [(v, 0x28) for v in cands])
    arrs = []
    for v, b in zip(cands, lvl1):
        if not b or len(b) < 8:
            continue
        a, = struct.unpack_from("<Q", b, 0)
        if is_heap(a):
            arrs.append((v, a))
    arrs = sorted(set(arrs), key=lambda t: t[1])
    print("[names] 二级候选(V→A) %d" % len(arrs), flush=True)

    lvl2 = batch(drv, [(a, 0x40) for _, a in arrs])
    triples = []
    for (v, a), b in zip(arrs, lvl2):
        if not b or len(b) < 0x10:
            continue
        p0, = struct.unpack_from("<Q", b, 0)
        p1, = struct.unpack_from("<Q", b, 8)
        if is_heap(p0) and is_heap(p1) and p0 != p1:
            triples.append((v, a, p0, p1))
    print("[names] 三级候选(V→A→p0,p1) %d" % len(triples), flush=True)
    if not triples:
        sys.exit("没找到候选名字表")

    lvl3 = batch(drv, [(p0, 0x40) for _, _, p0, _ in triples])
    hits = []
    for (v, a, p0, p1), b in zip(triples, lvl3):
        if not b:
            continue
        if b"None" in b[:0x40]:
            hits.append((v, a, p0, p1, b))
    print("[names] p0 含 'None' 的候选 %d" % len(hits), flush=True)
    for v, a, p0, p1, b in hits[:5]:
        print("        V=0x%X A=0x%X p0=0x%X head=%r" % (v, a, p0, b[:24]), flush=True)
    if not hits:
        sys.exit("没有候选的 p0 含 'None' —— 可能 GNames 不是这形状（或需要更长的名字块）")

    V, A, P0, P1, head = hits[0]
    print("\n[names] 采用 V=0x%X  A=0x%X" % (V, A))

    # ---------- ③ 解码器：Entry 布局 = 2 字节头 + 字符
    def entry_text(ptr):
        b = drv.read(ptr, 0x60)
        if not b or len(b) < 3:
            return None
        hdr, = struct.unpack_from("<H", b, 0)
        for shift in (6, 1):
            ln = hdr >> shift
            wide = bool(hdr & 1)
            if not (0 < ln < 0x50):
                continue
            n = ln * (2 if wide else 1)
            body = b[2:2 + n]
            if len(body) < n:
                continue
            try:
                s = body.decode("utf-16-le") if wide else body.decode("latin1")
            except UnicodeDecodeError:
                continue
            if all(32 <= ord(c) < 127 for c in s):
                return s
        return None

    def name_of_index(idx):
        blk, off = idx >> 16, idx & 0xFFFF
        b = drv.read(A + blk * 8, 8)
        if not b:
            return None
        ptr, = struct.unpack("<Q", b)
        if not is_heap(ptr):
            return None
        for stride in (2, 1):
            t = entry_text(ptr + off * stride)
            if t:
                return t
        return None

    print("[names] 前 12 个名字（应为 None/ByteProperty/IntProperty…）：")
    ok = 0
    for i in range(12):
        t = name_of_index(i)
        print("        [%2d] %s" % (i, t))
        if t in ("None", "ByteProperty", "IntProperty", "BoolProperty", "FloatProperty"):
            ok += 1
    if ok < 2:
        print("[names] ⚠ 名字不像标准表头，可能 A 选错；继续按目标名搜索试试")

    # ---------- ④ 在 .data 候选对象里按名字找目标
    objs = [v for v in cands if v % 8 == 0][:20000]
    print("\n[names] 在 %d 个候选对象里搜名字…" % len(objs), flush=True)
    nm_blobs = batch(drv, [(o + 0x18, 8) for o in objs], tmo=3.0)
    idxs = []
    for o, b in zip(objs, nm_blobs):
        if b and len(b) >= 8:
            i32, = struct.unpack_from("<I", b, 0)
            idxs.append((o, i32))
    print("[names] 可读 NamePrivate 的对象 %d" % len(idxs), flush=True)

    uniq_idx = sorted({i for _, i in idxs})
    imap = {}
    for i in uniq_idx[:4000]:
        t = name_of_index(i)
        if t:
            imap[i] = t
    print("[names] 解出名字 %d 个" % len(imap), flush=True)

    found = {}
    for o, i in idxs:
        t = imap.get(i)
        if t and any(t == x or t.startswith(x) for x in targets):
            found.setdefault(t, []).append(o)
    print("\n[names] 命中目标名的对象：")
    for t, lst in sorted(found.items(), key=lambda kv: -len(kv[1]))[:20]:
        print("        %-28s %d 个  例 0x%X" % (t, len(lst), lst[0]))

    if found:
        json.dump({k: [hex(x) for x in v[:20]] for k, v in found.items()},
                  open(os.path.join(HERE, "logs", "named_objects.json"), "w", encoding="utf-8"), indent=2)
        print("\n[names] 明细写入 logs\\named_objects.json")

        # 若找到 World，验证 PersistentLevel/Levels 并写 offsets
        for cand_name in ("World", "WorldSettings", "Level"):
            for o in found.get(cand_name, [])[:5]:
                win = drv.read(o, 0x600) or b""
                if not win:
                    continue
                lvl = None
                for off in (0x30, 0x38, 0x40, 0x28, 0x48):
                    if off + 8 > len(win):
                        continue
                    l, = struct.unpack_from("<Q", win, off)
                    if not is_heap(l):
                        continue
                    lb = drv.read(l, 0x280)
                    if not lb:
                        continue
                    for ao in range(0, len(lb) - 16, 8):
                        d2, n2, m2 = struct.unpack_from("<Qii", lb, ao)
                        if is_heap(d2) and 3 <= n2 <= 4000 and n2 <= m2 <= 4000:
                            lvl = (off, l, ao, n2)
                            break
                    if lvl:
                        break
                print("        %s 0x%X → PL=%s" % (cand_name, o, lvl))
                if lvl and cand_name == "World":
                    off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
                    off_j.setdefault("uworld", {})
                    off_j["uworld"]["PersistentLevel"] = lvl[0]
                    off_j.setdefault("ulevel", {})["Actors"] = lvl[2]
                    off_j["gworld_va"] = o
                    off_j["gworld_slot_note"] = "found by FName, slot TBD"
                    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
                    print("        ✔ 已写入 offsets.json（World 由名字定位）")
                    return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
