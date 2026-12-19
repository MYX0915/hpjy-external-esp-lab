# -*- coding: utf-8 -*-
r"""
找 GNames（FName 名字表）—— 利用"堆里的名字块"定位，不需要 VM

依据（实测）：驱动的 findstr 是**从低地址往高地址**扫的，而这游戏的堆在低地址
（`0x0E_xxxxxx` 一带 ≈ 230MB），exe 映像在 `0x140000000`（5.3GB）。
所以 findstr "ByteProperty" 命中的前若干个地址**就是堆里的 FNameEntry**，
不是映像里的字符串字面量（之前那条 0xB92151 / 0xE14C74 就是证据）。

流程：
    ① findstr ByteProperty → 取命中里 < 映像基址的那些（= 堆）
    ② hit & ~0xFFFF 当块基址，读块首 0x40，要求出现 "None"
    ③ findptrs <块基址> → 找 .data 里指向它的槽 → 池基址 = 槽 - 0x10 / 0x08 / 0x00
    ④ 校验池：+0x08 的 CurrentBlock 合理；池里第 0 个块指针 == 块基址
    ⑤ 解前 30 个名字（应出现 None / ByteProperty / IntProperty / BoolProperty …）

拿到池之后，任意 FName(index) 都能解码 → 后续可给 5,041 个类对象贴名字，
进而定位 STExtraPlayerCharacter 的 UClass。

用法：
    python tools\hunt_gnames2.py
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG = os.path.join(PD, "sc_findstr.txt")
PTRS = os.path.join(PD, "sc_findptrs.txt")


def read_hits(path):
    try:
        txt = open(path, "rb").read().decode("utf-8", "replace")
    except OSError:
        return []
    return [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]{4,16})", txt)]


def main():
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要先跑起来：驱动只在目标进程活着时才服务请求）")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    print("[names2] exe base=0x%X（堆地址应远低于它）" % base)

    # ① findstr
    drv.cmd("findstr ByteProperty", wait=r"findstr done", timeout=40)
    hits = read_hits(SIG)
    heap_hits = [h for h in hits if h < base]
    print("[names2] findstr 命中 %d，其中落在堆的 %d 个" % (len(hits), len(heap_hits)))
    for h in heap_hits[:10]:
        print("        hit 0x%X" % h)
    if not heap_hits:
        sys.exit("没有堆内命中：可能名字块在更高地址，或 findstr 已被 256 上限截断")

    # ② 块基址 + "None"
    blocks = []
    for h in heap_hits[:64]:
        blk = h & ~0xFFFF
        b = drv.read(blk, 0x40)
        if b and b"None" in b:
            blocks.append(blk)
    blocks = sorted(set(blocks))
    print("[names2] 块首含 'None' 的块 %d 个: %s"
          % (len(blocks), ", ".join("0x%X" % b for b in blocks[:6])))
    if not blocks:
        sys.exit("没有块首含 'None'（可能 64KB 对齐假设不成立）")

    # ③ findptrs 反查 .data 槽
    for blk in blocks[:8]:
        drv.cmd("findptrs 0x%X" % blk, wait=r"findptrs\] done", timeout=25.0)
        slots = [a for a in read_hits(PTRS) if base <= a < base + info.size_of_image]
        print("[names2] 块 0x%X：.data 里指向它的槽 %d 个 %s"
              % (blk, len(slots), ", ".join("0x%X" % s for s in slots[:4])), flush=True)
        for slot in slots[:4]:
            for off in (0x10, 0x08, 0x00):
                pool = slot - off
                # ④ 校验池
                cb = drv.u32(pool + 0x08)
                b0 = drv.ptr(pool + off)
                head = drv.read(blk, 0x20) if b0 == blk else None
                if not head:
                    continue
                if cb is None or not (0 < cb < 0x2000):
                    continue
                print("\n[names2] ★ 池基址=0x%X  store_off=0x%X  CurrentBlock=%d" % (pool, off, cb))

                # ⑤ 解码前 30 个名字
                def decode(idx):
                    blkidx, boff = idx >> 16, idx & 0xFFFF
                    bp = drv.ptr(pool + off + blkidx * 8)
                    if not bp:
                        return None
                    raw = drv.read(bp + boff, 0x60)
                    if not raw or len(raw) < 3:
                        return None
                    hdr, = struct.unpack_from("<H", raw, 0)
                    for shift in (6, 1):
                        ln = hdr >> shift
                        wide = bool(hdr & 1)
                        if not (0 < ln < 0x50):
                            continue
                        n = ln * (2 if wide else 1)
                        body = raw[2:2 + n]
                        if len(body) < n:
                            continue
                        try:
                            s = body.decode("utf-16-le") if wide else body.decode("latin1")
                        except UnicodeDecodeError:
                            continue
                        if all(32 <= ord(c) < 127 for c in s):
                            return s
                    return None

                names = [decode(i) for i in range(30)]
                print("        前 30 个名字：")
                for i, nm in enumerate(names):
                    print("          [%2d] %s" % (i, nm))
                hit_flags = sum(1 for nm in names if nm in
                                ("None", "ByteProperty", "IntProperty", "BoolProperty",
                                 "FloatProperty", "DoubleProperty", "NameProperty",
                                 "StrProperty", "TextProperty", "StructProperty",
                                 "ClassProperty", "ObjectProperty"))
                print("        标准名字命中 %d 个" % hit_flags)
                if hit_flags >= 3:
                    try:
                        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
                    except Exception:
                        off_j = {}
                    off_j["gnames"] = {"Pool": pool, "StoreOff": off, "Block0": blk}
                    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
                    print("\n[names2] ✔ 已写入 offsets.json: gnames.Pool=0x%X" % pool)
                    return 0
    print("\n[names2] 没找到可用的池（块的 64KB 对齐或 store_off 需要调整）")
    return 1


if __name__ == "__main__":
    sys.exit(main())
