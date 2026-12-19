# -*- coding: utf-8 -*-
"""
UE4 外部读取层（引擎侧通用，不绑定具体游戏）

覆盖：
  * FNamePool 定位与 FName 解码（三种头部布局自适应）
  * UObject 基础：vtable / FName / Outer
  * TArray 解析、UWorld → Levels[] → Actors
  * W2S（世界 → 屏幕）与轴序自标定
  * FTransform → 4x4、父子骨骼串联

设计原则和 inject-kit 一致：这里只做"读 + 算"，不做扫描策略。
扫描策略在 tools/discover.py，渲染在 esp/overlay.cpp。

协议参考：驱动 findstr 输出 sc_findstr.txt（`hit 0xVA` 行），
          findptrs 输出 sc_findptrs.txt（`HIT rva=0x.. addr=0x..` 行）。
"""

from __future__ import annotations

import os
import re
import struct

PD = os.environ.get("ProgramData", r"C:\ProgramData")


def _hits_from_file(path: str):
    """从驱动扫描结果文件里抽出所有 0x 开头的地址/数值。"""
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for m in re.finditer(r"0x([0-9A-Fa-f]{4,16})", text):
        out.append(int(m.group(1), 16))
    return out


# ------------------------------------------------------------------ FNamePool

class FNamePool:
    """
    4.25+ 结构： Lock(8/16B) | uint32 CurrentBlock | uint32 CurrentByteCursor | uint8* Blocks[8192]
    Blocks[] 相对 pool 的偏移随版本在 0x10 / 0x08 / 0x00 之间变，这里用内容校验选。
    块内索引 = fname_index & 0xFFFF（是**字节偏移**，不是条目序号）。
    """

    STORE_OFFSETS = (0x10, 0x08, 0x00)

    def __init__(self, drv, pool: int, store_off: int = 0x10):
        self.drv = drv
        self.pool = pool
        self.store_off = store_off
        self._block_cache = {}

    # ---------------- 定位
    @classmethod
    def locate(cls, drv, verbose=True):
        """
        1) findstr ByteProperty（进程级扫描，256 命中上限）
        2) 每个命中点向前 0x200 找 "None"，且块起点(64KB 对齐)内容像名字块
        3) findptrs 该块 → 模块 .data 里指向块的槽位 → pool = 槽位 - STORE_OFF
        """
        drv.cmd("findstr ByteProperty", wait=r"findstr done", timeout=25.0)
        hits = _hits_from_file(os.path.join(PD, "sc_findstr.txt"))
        if verbose:
            print("[fname] ByteProperty 命中 %d" % len(hits))
        for va in hits:
            blk = va & ~0xFFFF
            head = drv.read(blk, 0x200)
            if not head or b"None" not in head:
                continue
            if b"ByteProperty" not in head and b"IntProperty" not in head:
                continue
            pool = cls._resolve_pool(drv, blk, verbose)
            if pool:
                return pool
        return None

    @classmethod
    def _resolve_pool(cls, drv, block0, verbose=True):
        drv.cmd("findptrs 0x%X" % block0, wait=r"findptrs\] done", timeout=25.0)
        slots = [v for v in _hits_from_file(os.path.join(PD, "sc_findptrs.txt"))]
        for off in cls.STORE_OFFSETS:
            for slot in slots:
                pool = slot - off
                cb = drv.u32(pool + 0x08)
                if cb is None or not (0 < cb < 0x2000):
                    continue
                head = drv.read(block0, 0x40)
                if head and head.find(b"None") == 2:
                    if verbose:
                        print("[fname] pool=0x%X store_off=0x%X slot=0x%X" % (pool, off, slot))
                    return cls(drv, pool, off)
        return None

    # ---------------- 解码
    def block_ptr(self, idx: int):
        if idx not in self._block_cache:
            self._block_cache[idx] = self.drv.ptr(self.pool + self.store_off + idx * 8)
        return self._block_cache[idx]

    def name(self, fname_index, number: int = 0):
        if not fname_index:
            return None
        block = fname_index >> 16
        off = fname_index & 0xFFFF
        bptr = self.block_ptr(block)
        if not bptr:
            return None
        blob = self.drv.read(bptr + off, 0x80)
        if not blob or len(blob) < 4:
            return None
        hdr, = struct.unpack_from("<H", blob, 0)
        for shift in (6, 1):          # 4.27+: Len=hdr>>6; 4.22-: Len=hdr>>1
            length = hdr >> shift
            is_wide = bool(hdr & 1)
            if not (0 < length < 0x60):
                continue
            n = length * (2 if is_wide else 1)
            body = blob[2:2 + n]
            if len(body) < n:
                continue
            try:
                s = body.decode("utf-16-le") if is_wide else body.decode("latin1")
            except UnicodeDecodeError:
                continue
            if all(32 <= ord(c) < 127 for c in s):
                return s
        return None

    def fname_at(self, addr: int):
        """读一个 FName{uint32 index; uint32 number} 并解码"""
        blob = self.drv.read(addr, 8)
        if not blob:
            return None
        idx, num = struct.unpack("<II", blob)
        return self.name(idx, num)


# ------------------------------------------------------------------ UObject

DEFAULT_UOBJ = {"NameOffset": 0x18, "ClassOffset": 0x10, "OuterOffset": 0x20}


class UObject:
    __slots__ = ("drv", "addr", "off", "pool")

    def __init__(self, drv, addr, off=None, pool=None):
        self.drv = drv
        self.addr = addr
        self.off = off or DEFAULT_UOBJ
        self.pool = pool

    @property
    def vtable(self):
        return self.drv.ptr(self.addr)

    def fname_index(self):
        return self.drv.u32(self.addr + self.off["NameOffset"])

    def outer(self):
        return self.drv.ptr(self.addr + self.off["OuterOffset"])

    def uclass(self):
        return self.drv.ptr(self.addr + self.off["ClassOffset"])

    def name(self):
        return self.pool.name(self.fname_index()) if self.pool else None

    def class_name(self):
        if not self.pool:
            return None
        cls = self.uclass()
        if not cls:
            return None
        return self.pool.name(self.drv.u32(cls + self.off["NameOffset"]))


# ------------------------------------------------------------------ 结构读取

def read_tarray(drv, addr: int, elem_size: int = 8):
    """UE4 TArray<Ptr>：{ Data*, Num, Max }（4.27 后 Num/Max 前有 ArrayNum 的 4B 填充）"""
    blob = drv.read(addr, 16)
    if not blob:
        return None, 0, 0
    data, num, mx = struct.unpack("<Qii", blob)
    if not data or num < 0 or num > 0x400000:
        return None, 0, 0
    if mx < num or mx > 0x400000:
        return None, 0, 0
    return data, num, mx


def plausible_heap_ptr(v: int) -> bool:
    """用户态堆指针的粗筛：不在低 64KB、不超过 47 位、8 对齐。"""
    return bool(v) and 0x10000 <= v < 0x7FFF_FFFF_FFFF and (v & 7) == 0


def scan_aligned_qwords(drv, start: int, end: int, chunk: int = 0x200000):
    """按 8 字节对齐遍历 [start,end)，产出 (addr, value)。"""
    addr = start
    while addr < end:
        size = min(chunk, end - addr)
        blob = drv.read(addr, size)
        if blob:
            n = len(blob) // 8
            for i in range(n):
                v, = struct.unpack_from("<Q", blob, i * 8)
                yield addr + i * 8, v
        addr += size


# ------------------------------------------------------------------ 数学

def w2s(matrix, wx, wy, wz, width, height):
    """
    行主序 4x4 投影矩阵（UE4 FMatrix 转置后按行喂入即可）：
        sx = m0*x + m1*y + m2*z + m3
        sy = m4*x + m5*y + m6*z + m7
        sw = m12*x + m13*y + m14*z + m15
    """
    m = matrix
    sw = m[12] * wx + m[13] * wy + m[14] * wz + m[15]
    if sw < 1e-5:
        return None
    sx = (m[0] * wx + m[1] * wy + m[2] * wz + m[3]) / sw
    sy = (m[4] * wx + m[5] * wy + m[6] * wz + m[7]) / sw
    return (sx * width * 0.5 + width * 0.5,
            -sy * height * 0.5 + height * 0.5)


def matrix_from_bytes(blob: bytes):
    return struct.unpack("<16f", blob[:64])


def project_error(matrix, world, screen, width, height):
    p = w2s(matrix, world[0], world[1], world[2], width, height)
    if p is None:
        return 1e9
    return abs(p[0] - screen[0]) + abs(p[1] - screen[1])


def pick_matrix(candidates, world, width, height, center=None):
    """
    自校验选矩阵：把「本地玩家世界坐标」投影，必须落在屏幕中心附近。
    candidates: [(addr_or_tag, matrix), ...]
    """
    if center is None:
        center = (width * 0.5, height * 0.5)
    best = None
    for tag, m in candidates:
        e = project_error(m, world, center, width, height)
        if best is None or e < best[0]:
            best = (e, tag, m)
    return best


def transform_mul(a, b):
    out = [0.0] * 16
    for r in range(4):
        for c in range(4):
            out[r * 4 + c] = sum(a[r * 4 + k] * b[k * 4 + c] for k in range(4))
    return out


def read_transform(drv, addr: int):
    """FTransform{ Quat(16B) | Translation(12B) | pad | Scale(12B) } → 4x4"""
    blob = drv.read(addr, 0x30)
    if not blob:
        return None
    qx, qy, qz, qw = struct.unpack_from("<4f", blob, 0)
    tx, ty, tz = struct.unpack_from("<3f", blob, 0x10)
    sx, sy, sz = struct.unpack_from("<3f", blob, 0x20)
    xx, yy, zz = qx * qx, qy * qy, qz * qz
    xy, xz, yz = qx * qy, qx * qz, qy * qz
    wx, wy, wz = qw * qx, qw * qy, qw * qz
    return [
        (1 - 2 * (yy + zz)) * sx, 2 * (xy - wz) * sx, 2 * (xz + wy) * sx, 0.0,
        2 * (xy + wz) * sy, (1 - 2 * (xx + zz)) * sy, 2 * (yz - wx) * sy, 0.0,
        2 * (xz - wy) * sz, 2 * (yz + wx) * sz, (1 - 2 * (xx + yy)) * sz, 0.0,
        tx, ty, tz, 1.0,
    ]


def dist3(a, b):
    dx, dy, dz = a[0] - b[0], a[1] - b[1], a[2] - b[2]
    return (dx * dx + dy * dy + dz * dz) ** 0.5


def uu_to_m(units, per_meter=100.0):
    """手游派生 UE4 工程一般 1 m = 100 uu（Apex 是 39.37，别混用）"""
    return units / per_meter
