# -*- coding: utf-8 -*-
r"""
GNames 第二步：从"堆里的名字块"反推 block0，然后线性走表解出名字

已知（实测）：findstr ByteProperty 的 256 个命中**全部落在堆**（全 < 映像基址 0x140000000），
所以它们就是 FName 池里的条目，不是映像字面量。

本脚本：
    ① 对每个命中，向前读 32KB，找 "None"（块 0 的第一条名字）
    ② 校验：block_start 处是 2 字节头 + "None"
    ③ 从 block_start 线性走表：每条 = 2 字节头 + 字符 (+终止/对齐)，
       解出前 N 个名字；如果第一条是 None、第二条 ByteProperty、第三条 IntProperty…
       就说明块 0 找对了
    ④ 打印"名字 → 在块内偏移"，这个偏移就是 FName 索引的低 16 位
       （配合 block 号即可解任意 UObject.Name）

用法：
    python tools\hunt_names_block0.py
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
SIG = os.path.join(PD, "sc_findstr.txt")
EXPECT = ("None", "ByteProperty", "IntProperty", "BoolProperty", "FloatProperty",
          "DoubleProperty", "NameProperty", "StrProperty", "TextProperty")


def hits():
    import re
    try:
        txt = open(SIG, "rb").read().decode("utf-8", "replace")
    except OSError:
        return []
    return [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]+)", txt)]


def entry_at(drv, base_addr, off):
    """从块内偏移解一条名字；返回 (name, next_off) 或 (None, None)"""
    raw = drv.read(base_addr + off, 0x60)
    if not raw or len(raw) < 4:
        return None, None
    hdr, = struct.unpack_from("<H", raw, 0)
    for shift, term in ((6, 1), (1, 1)):
        ln = hdr >> shift
        wide = bool(hdr & 1)
        if not (0 < ln < 0x60):
            continue
        n = ln * (2 if wide else 1)
        body = raw[2:2 + n]
        if len(body) < n:
            continue
        try:
            s = body.decode("utf-16-le") if wide else body.decode("latin1")
        except UnicodeDecodeError:
            continue
        if not all(32 <= ord(c) < 127 for c in s):
            continue
        size = 2 + n + (2 if wide else 1)
        if size % 2:
            size += 1
        return s, off + size
    return None, None


def main():
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")
    base = drv.module_base(refresh=True)
    hs = [h for h in hits() if h < base]
    print("[b0] 堆内命中 %d 个" % len(hs))
    if not hs:
        sys.exit("没有堆内命中：先跑 tools\\hunt_gnames2.py 生成 sc_findstr.txt")

    candidates = []
    for h in hs[:32]:
        for back in (0x8000, 0x20000, 0x800, 0x80):
            start = h - back
            if start < 0x10000:
                continue
            for chunk_off in range(0, back, 0x2000):
                buf = drv.read(start + chunk_off, 0x2000)
                if not buf:
                    continue
                i = buf.find(b"None")
                if i < 0:
                    continue
                for delta in (0, 1, -1):
                    bs = start + chunk_off + i - 2 + delta
                    head = drv.read(bs, 8)
                    if not head:
                        continue
                    if head[2:6] != b"None":
                        continue
                    candidates.append(bs)
                    break
                if candidates:
                    break
            if candidates:
                break
        if len(candidates) >= 4:
            break

    candidates = sorted(set(candidates))
    print("[b0] 候选 block0 起点 %d 个: %s"
          % (len(candidates), ", ".join("0x%X" % c for c in candidates[:6])))
    if not candidates:
        sys.exit("没找到以 None 开头的块（可能块首不在命中前 32KB 内）")

    for bs in candidates[:4]:
        print("\n[b0] === 尝试 block0 = 0x%X ===" % bs)
        off = 0
        names = []
        for _ in range(80):
            nm, nxt = entry_at(drv, bs, off)
            if nm is None:
                break
            names.append((off, nm))
            off = nxt
        if len(names) < 5:
            print("     走表失败（解不出名字）")
            continue
        for o, nm in names[:25]:
            print("       +0x%-5X %s" % (o, nm))
        got = [nm for _, nm in names[:12]]
        score = sum(1 for i, e in enumerate(EXPECT) if i < len(got) and got[i] == e)
        print("      前 12 条与标准顺序吻合 %d 条" % score)
        if score >= 5:
            print("\n[b0] ✔ block0 确认 = 0x%X（块内偏移即 FName 索引低 16 位）" % bs)
            print("      验证：索引 0 → %s；索引 1 → %s"
                  % (got[0], got[1] if len(got) > 1 else "?"))
            return 0
    print("\n[b0] 没确认到 block0；把上面的走表输出发我，我按实际头部布局调 shift/对齐")
    return 1


if __name__ == "__main__":
    sys.exit(main())
