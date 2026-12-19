# -*- coding: utf-8 -*-
r"""
UWorld 定位（代码引用法）：在游戏模块的代码里找 `mov reg, [rip+disp]` 指向 .data 的位置

思路
  引擎全局 GWorld 在 .data 里，代码每次用它都要 `48 8B 05/0D/15/1D/35/3D` 这类
  RIP 相对寻址。先在**小的那个模块**（wgprojectmBase.dll，代码 5.5MB）里扫这些指令，
  把目标算出来，只保留落在 exe .data 的槽，然后再做结构校验。
  比"把 .data 里 30 万个候选逐个读 8 字节"便宜得多。

成本
  sigscan 5.5MB × 6 个 opcode，按 64KB 分块（驱动单次最多 64 个命中）
    → 约 500 次命令 ≈ 15~30s
  然后只对"落在 .data 的目标槽"做读取（几十~几百个）

用法
  python tools\hunt_sig.py
  python tools\hunt_sig.py --module wgprojectmBase.dll --chunk 0x20000
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402
from lib import ue4                          # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG_OUT = os.path.join(PD, "sc_sig.txt")

# mov r64, [rip+disp32] 的 6 种常见寄存器
OPCODES = [
    (0x48, 0x8B, 0x05),   # rax
    (0x48, 0x8B, 0x0D),   # rcx
    (0x48, 0x8B, 0x15),   # rdx
    (0x48, 0x8B, 0x1D),   # rbx
    (0x48, 0x8B, 0x35),   # rsi
    (0x48, 0x8B, 0x3D),   # rdi
]

CAND_LEVEL = (0x30, 0x38, 0x40)
CAND_ACTORS = (0xA0, 0x1F0, 0xB0, 0x1B8, 0x1D0)


def parse_sig(path):
    try:
        txt = open(path, "rb").read().decode("utf-8", "replace")
    except OSError:
        return []
    return [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]{6,16})", txt)]


def batch(drv, ops, size_default=None):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", default="wgprojectm.exe")
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=0x10000)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    data_ranges = info.data_ranges(0x1000)
    rdata = info.rdata_ranges(0x1000)
    print("[sig] exe base=0x%X  .data 段 %d  rdata 段 %d" % (base, len(data_ranges), len(rdata)))

    # 把 .data 整段读进本地（21MB，顺序读很快），后面查槽值不再打驱动
    DATA = []
    for s0, e0 in data_ranges:
        buf = bytearray()
        off = s0
        while off < e0:
            n = min(0x200000, e0 - off)
            blk = drv.read(off, n)
            buf += blk if blk else bytes(n)
            off += n
        DATA.append((s0, bytes(buf)))
        print("[sig] .data 0x%X 读入 %.1f MB" % (s0, len(buf) / 1048576), flush=True)

    # ---------- 找模块
    drv.cmd("peb", wait=r"\[inject\] peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if not m:
        sys.exit("拿不到 PEB")
    mods = pemod.enumerate_modules(drv, int(m.group(1), 16))
    target = None
    for name, mb, msz in mods:
        if name.lower().endswith(args.module.lower()):
            target = (name, mb, msz)
            break
    if not target:
        sys.exit("找不到模块 %s" % args.module)
    name, mbase, msize = target
    rdata_all = list(rdata)
    for nm, mb2, msz2 in mods:
        if not mb2 or mb2 == base:
            continue
        try:
            mi = pemod.from_memory(drv, mb2)
        except Exception:
            continue
        rdata_all += mi.rdata_ranges(0x1000)
    print("[sig] 合法 vtable 段合计 %d" % len(rdata_all))
    minfo = pemod.from_memory(drv, mbase)
    print("[sig] 目标模块 %s base=0x%X size=0x%X 节 %d" % (name, mbase, minfo.size_of_image, len(minfo.sections)))

    # ---------- sigscan
    hits = set()
    codes = minfo.code_ranges(0x1000)
    total = sum(e - s for s, e in codes)
    print("[sig] 代码段合计 %.1f MB，按 0x%X 分块扫 %d 个 opcode"
          % (total / 1048576, args.chunk, len(OPCODES)), flush=True)
    for (b1, b2, b3) in OPCODES:
        pat = "%02X %02X %02X ?? ?? ?? ??" % (b1, b2, b3)
        done = 0
        for s, e in codes:
            a = s
            while a < e:
                n = min(args.chunk, e - a)
                drv.cmd("sigscan 0x%X 0x%X %s" % (a, n, pat), wait=r"sigscan done", timeout=8.0)
                hs = parse_sig(SIG_OUT)
                hits.update(hs)
                a += n
                done += n
        print("        %02X %02X %02X : 累计 %d 个命中 (%.1f MB 扫完)"
              % (b1, b2, b3, len(hits), done / 1048576), flush=True)

    if not hits:
        sys.exit("没有命中（模块可能不是 x64 常规寻址，或分块太大被 64 命中上限截断）")
    print("[sig] 命中指令 %d 条" % len(hits), flush=True)

    # ---------- 算目标槽
    addrs = sorted(hits)
    disp_blobs = batch(drv, [(a + 3, 4) for a in addrs])
    slots = set()
    for a, b in zip(addrs, disp_blobs):
        if not b or len(b) < 4:
            continue
        d, = struct.unpack("<i", b)
        t = a + 7 + d
        for s, e in data_ranges:
            if s <= t < e:
                slots.add(t)
                break
    print("[sig] 落在 exe .data 的目标槽 %d 个" % len(slots), flush=True)
    if not slots:
        sys.exit("目标槽为空（这些指令的目标不在 .data）")

    slots = sorted(slots)

    # ---------- 查槽值 + vtable 过滤
    #  .data 已整段读进 DATA，槽值直接本地查，不打驱动
    def _local_q(addr):
        for s0, b0 in DATA:
            if s0 <= addr < s0 + len(b0):
                o = addr - s0
                return struct.unpack_from("<Q", b0, o)[0] if o + 8 <= len(b0) else None
        return None

    cands = []
    for s in slots:
        v = _local_q(s)
        if not v or not ue4.plausible_heap_ptr(v) or info.in_image(v):
            continue
        cands.append((s, v))
    print("[sig] 堆指针槽 %d 个，开始 vtable 过滤" % len(cands), flush=True)

    # vtable 只对"槽值指向的对象"读一次（几百个，批量）
    vts = batch(drv, [(v, 8) for _, v in cands])
    keep = []
    for (s, v), b in zip(cands, vts):
        if not b or len(b) < 8:
            continue
        vt, = struct.unpack("<Q", b)
        if any(rs <= vt < re_ for rs, re_ in rdata_all):
            keep.append((s, v, vt))
    cands = keep
    print("[sig] vtable 合格的槽 %d 个" % len(cands), flush=True)
    for s, v, vt in cands[:20]:
        print("        slot=0x%X -> V=0x%X vt=0x%X" % (s, v, vt), flush=True)

    # ---------- 预过滤：UWorld 窗口的前 0x80 字节里必须有堆指针（PersistentLevel 一类）
    #   这一步把 5580 个候选压到几百个，避免对每个候选都做 0x1000 深读
    w80 = batch(drv, [(v, 0x80) for _, v, _ in cands])
    pre = []
    for (s, v, vt), b in zip(cands, w80):
        if not b or len(b) < 0x48:
            continue
        hit = False
        for o in (0x30, 0x38, 0x40, 0x28, 0x48, 0x50):
            if o + 8 <= len(b):
                p2, = struct.unpack_from("<Q", b, o)
                if 0x10000 <= p2 < 0x7FFF_FFFF_FFFF and not info.in_image(p2):
                    hit = True
                    break
        if hit:
            pre.append((s, v, vt))
    cands = pre
    print("[sig] 预过滤后 %d 个候选（窗口前 0x80 内有堆指针）" % len(cands), flush=True)
    # ---------- 再过滤：窗口前 0x280 里必须存在 TArray{Data,Num,Max}
    w280 = batch(drv, [(v, 0x280) for _, v, _ in cands])
    short = []
    for (s, v, vt), b in zip(cands, w280):
        if not b or len(b) < 0x120:
            continue
        ok = False
        for o in range(0, len(b) - 16, 8):
            d2, n2, m2 = struct.unpack_from("<Qii", b, o)
            if 0x10000 <= d2 < 0x7FFF_FFFF_FFFF and 5 <= n2 <= 4000 and n2 <= m2 <= 4000:
                ok = True
                break
        if ok:
            short.append((s, v, vt))
    cands = short
    print("[sig] TArray 预判后 %d 个候选" % len(cands), flush=True)
    # ---------- 结构校验：V 窗口里有 Level，且 Actor->Outer==V
    def find_level(v):
        win = drv.read(v, 0x600)
        if not win:
            return None
        tries = []
        for off in range(0, len(win) - 8, 8):
            l, = struct.unpack_from("<Q", win, off)
            if ue4.plausible_heap_ptr(l) and not info.in_image(l):
                tries.append((off, l))
        tries.sort(key=lambda t: (CAND_LEVEL.index(t[0]) if t[0] in CAND_LEVEL else 99))
        for off, l in tries[:8]:
            blob = drv.read(l, 0x1000)
            if not blob:
                continue
            offs = []
            for o in range(0, len(blob) - 16, 8):
                data, num, mx = struct.unpack_from("<Qii", blob, o)
                if ue4.plausible_heap_ptr(data) and 3 <= num <= 4000 and num <= mx <= 4000:
                    offs.append((o, data, num))
            offs.sort(key=lambda t: (CAND_ACTORS.index(t[0]) if t[0] in CAND_ACTORS else 99))
            for ao, data, num in offs[:4]:
                arr = drv.read(data, 8 * min(num, 4))
                if not arr:
                    continue
                actors = [struct.unpack_from("<Q", arr, i * 8)[0] for i in range(len(arr) // 8)]
                heads = batch(drv, [(a, 0x28) for a in actors if ue4.plausible_heap_ptr(a)])
                ok = 0
                for h in heads:
                    if not h or len(h) < 0x28:
                        continue
                    avt, = struct.unpack_from("<Q", h, 0)
                    outer, = struct.unpack_from("<Q", h, 0x20)
                    avok = any(s <= avt < e for s, e in rdata_all)
                    if avok and outer == v:
                        ok += 1
                if ok >= 2:
                    return (off, l, ao, num, ok)
        return None

    for s, v, vt in cands:
        got = find_level(v)
        if not got:
            continue
        pl, level, ao, num, ok = got
        win = drv.read(v, 0x400) or b""
        lv = None
        for o in range(0, len(win) - 16, 8):
            dd, ln, lmx = struct.unpack_from("<Qii", win, o)
            if ue4.plausible_heap_ptr(dd) and 0 < ln <= 64:
                fb = drv.read(dd, 8)
                if fb and struct.unpack("<Q", fb)[0] == level:
                    lv = o
                    break
        print("[sig] 命中 slot=0x%X W=0x%X L=0x%X PL=0x%X Actors=0x%X num=%d ok=%d Levels=%s"
              % (s, v, level, pl, ao, num, ok, hex(lv) if lv is not None else "-"))

        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        off_j.setdefault("uworld", {})
        off_j["uworld"]["PersistentLevel"] = pl
        off_j["uworld"]["Levels"] = lv
        off_j.setdefault("ulevel", {})["Actors"] = ao
        off_j["gworld_va"] = v
        off_j["_slot_va"] = s
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("\n[sig] 写入 offsets.json: gworld_va=0x%X slot=0x%X PL=0x%X Actors=0x%X num=%d"
              % (v, s, pl, ao, num))
        print("下一步： python tools\\discover.py slot 0x%X" % s)
        return 0

    print("\n[sig] 候选都未通过结构校验。可以把同样的 sigscan 也跑在 exe 的 .text 上（更慢但更全）")
    return 1


if __name__ == "__main__":
    sys.exit(main())
