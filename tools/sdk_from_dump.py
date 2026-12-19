# -*- coding: utf-8 -*-
r"""
离线 SDK 提取器：从 memdump 的 dump 里走 UClass / UStruct / UField 元数据，
还原「类 → 字段名 → 偏移」的完整表（不注入、不需要游戏在跑）。

依赖（都已在 dump 上验证过）：
    UField::Next            +0x28   （Children 链，能读出 UberGraphFrame / OnRep_* 等）
    UStruct::SuperStruct    +0x30   （BP 类的父类链）
    UStruct::Children       +0x38
    UClass::ClassDefaultObject +0xF8

用法：
    python tools\sdk_from_dump.py --dump logs\dumps\mem_7808_... --names logs\dump_names.json
    python tools\sdk_from_dump.py --dump ... --inspect 0x5663AF00   # 打印某个类的成员链
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.dumpmem import DumpMem  # noqa: E402

UOBJECT = os.path.join(HERE, "logs", "uobj_dumpA.npz")


def load_names(path):
    """返回 {ueNameIdx: name}。兼容两种键：UE 索引（dump_names 新格式）或表索引（旧 dump_names.json，=2*UE 索引）"""
    if path and os.path.exists(path):
        raw = json.load(open(path))
        d = {int(k): v for k, v in raw.items()}
        if d.get(656040) == "BP_TrainPlayerPawn_C":
            return d                      # 已经是 UE 索引
        if d.get(1312080) == "BP_TrainPlayerPawn_C":
            return {k // 2: v for k, v in d.items() if k % 2 == 0}
        return d
    return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--names", default=os.path.join(HERE, "logs", "dump_names.json"))
    ap.add_argument("--npz", default=UOBJECT)
    ap.add_argument("--inspect", default="", help="只打印这个 UClass 的成员链")
    ap.add_argument("--out", default=os.path.join(HERE, "logs", "sdk_from_dump.json"))
    args = ap.parse_args()

    m = DumpMem(args.dump)
    names = load_names(args.names)
    import numpy as np
    z = np.load(args.npz)
    objs = [int(v) for v in z["obj"]]
    clss = [int(v) for v in z["cls"]]
    objset = set(objs)
    clsmap = dict(zip(objs, clss))
    print("[sdk] dump 块 %d，对象表 %d（%s）" % (len(m.index), len(objs), os.path.basename(args.dump)))

    def nm(ni):
        return names.get(int(ni), "")

    # ---- 类对象 = 对象表里出现过的所有 class 指针（任何 UObject 的 class 必然是一个 UClass 对象）
    # 之前想用 "cls==自身" 找 Class 元类，再把元类以下都当 UClass —— 会把所有对象都算进来，不可用。
    uclass_objs = sorted(set(clss))
    print("[sdk] 类对象（对象表里出现过的 class）%d" % len(uclass_objs))

    def chain(head, stride):
        """沿 UField::Next(+0x28) 走链，最多 600 步"""
        out, cur = [], head
        for _ in range(600):
            if not cur or cur not in objset:
                break
            h = m.read(cur, 0x30)
            if not h or len(h) < 0x30:
                break
            out.append(cur)
            cur = struct.unpack_from("<Q", h, 0x28)[0]
        return out

    def read_class(addr):
        h = m.read(addr, 0x50)
        if not h:
            return None
        super_p = struct.unpack_from("<Q", h, 0x30)[0]
        child_p = struct.unpack_from("<Q", h, 0x38)[0]
        return {"addr": addr, "name_idx": struct.unpack_from("<I", h, 0x18)[0],
                "name": nm(struct.unpack_from("<I", h, 0x18)[0]),
                "super": super_p, "children": child_p}

    if args.inspect:
        a = int(args.inspect, 16)
        for depth in range(8):
            c = read_class(a)
            if not c:
                break
            print("\n=== class 0x%X nameIdx=%d %s ===" % (c["addr"], c["name_idx"], c["name"]))
            kids = chain(c["children"], 0x28)
            print("  children %d" % len(kids))
            for k in kids[:60]:
                kk = m.read(k, 0x28)
                if not kk:
                    continue
                ni = struct.unpack_from("<I", kk, 0x18)[0]
                cl = struct.unpack_from("<Q", kk, 0x10)[0]
                ch0 = m.read(cl, 0x28) if cl else None
                cn = nm(struct.unpack_from("<I", ch0, 0x18)[0]) if ch0 else ""
                print("    0x%X  %-28s  cls=%s" % (k, nm(ni) or ("idx%d" % ni), cn))
            a = c["super"]
            if not a:
                break
            print("  --- super ---")
        return 0

    out = {}
    for o in uclass_objs:
        c = read_class(o)
        if not c:
            continue
        members = []
        for k in chain(c["children"], 0x28):
            h = m.read(k, 0x60)
            if not h:
                continue
            ni = struct.unpack_from("<I", h, 0x18)[0]
            cl = struct.unpack_from("<Q", h, 0x10)[0]
            cn = ""
            if cl:
                ch = m.read(cl, 0x28)
                if ch:
                    cn = nm(struct.unpack_from("<I", ch, 0x18)[0])
            members.append({"addr": k, "name": nm(ni) or ("idx%d" % ni),
                            "nameIdx": ni, "cls": cn,
                            "offset": struct.unpack_from("<i", h, 0x44)[0],
                            "dword48": struct.unpack_from("<i", h, 0x48)[0]})
        out[hex(o)] = {"name": c["name"], "nameIdx": c["name_idx"],
                       "super": hex(c["super"]) if c["super"] else None,
                       "members": members}

    json.dump(out, open(args.out, "w"))
    named = sum(1 for v in out.values() if v["name"])
    print("[sdk] 输出 %d 个类（有名 %d），已存 %s" % (len(out), named, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
