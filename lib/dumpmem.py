# -*- coding: utf-8 -*-
r"""
离线 dump 读取器：把 memdump.py 产出的 bin+索引 当成"内存"来查

与 Driver 的接口对齐（read / read_batch），所以离线分析可以直接替换读源。

用法：
    from lib.dumpmem import DumpMem
    m = DumpMem(r"logs\dumps\mem_7516_...")
    m.read(0x140000000, 0x40)
    m.read_batch([(0x140000000, 0x40), (0x100000000, 0x10)])
"""

from __future__ import annotations

import json
import os
import struct


class DumpMem:
    def __init__(self, idx_path: str):
        if not idx_path.endswith(".json"):
            idx_path = idx_path + ".json"
        self.idx_path = idx_path
        self.base_path = idx_path[:-5]          # 去掉 .json
        self.index = json.load(open(idx_path))  # [[base, off, size], ...]
        self.bin_path = idx_path[:-5] + ".bin"
        if not os.path.exists(self.bin_path):
            # 索引名可能是 xxx.meta.json 的情况
            self.bin_path = self.base_path.replace(".meta", "") + ".bin"
        self.f = open(self.bin_path, "rb", buffering=0)
        # 合并连续块成区段，便于 O(log n) 查找
        regs = []
        for base, off, size in self.index:
            if regs and regs[-1][0] + regs[-1][2] == base and regs[-1][1] + regs[-1][2] == off:
                regs[-1][2] += size
            else:
                regs.append([base, off, size])
        self.regs = sorted(regs)
        self.starts = [r[0] for r in self.regs]

    def read(self, addr: int, size: int):
        i = self._find(addr)
        if i is None:
            return None
        base, off, sz = self.regs[i]
        if addr + size > base + sz:
            return None
        self.f.seek(off + (addr - base))
        b = self.f.read(size)
        return b if len(b) == size else None

    def read_batch(self, ops):
        return [self.read(a, s) for a, s in ops]

    def _find(self, addr):
        import bisect
        i = bisect.bisect_right(self.starts, addr) - 1
        if i < 0:
            return None
        base, off, sz = self.regs[i]
        return i if base <= addr < base + sz else None

    def u32(self, addr):
        b = self.read(addr, 4)
        return struct.unpack("<I", b)[0] if b else None

    def u64(self, addr):
        b = self.read(addr, 8)
        return struct.unpack("<Q", b)[0] if b else None
