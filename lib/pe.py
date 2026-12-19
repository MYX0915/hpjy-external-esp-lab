# -*- coding: utf-8 -*-
"""
PE 结构解析（文件态 / 运行时态）

用途：
  * 运行时：拿节表 → 知道哪些 RVA 是可写数据区（GWorld 这类全局变量住这里），
    哪些是可读非执行区（vtable 住这里）。这是外部 ESP 定位的前提。
  * 文件态：静态特征码找 RVA，运行时按 base+RVA 换算，避开硬编码 VA。

注意：wgprojectm.exe 的节名被腾讯混淆成重复的 ".std"（见 docs/00），
      所以**一律按节属性(chr)判断用途，不按节名判断**。
"""

from __future__ import annotations

import struct

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


class Section:
    __slots__ = ("name", "rva", "vsize", "raddr", "rsize", "chars")

    def __init__(self, name, rva, vsize, raddr, rsize, chars):
        self.name = name
        self.rva = rva
        self.vsize = vsize
        self.raddr = raddr
        self.rsize = rsize
        self.chars = chars

    @property
    def executable(self):
        return bool(self.chars & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self):
        return bool(self.chars & IMAGE_SCN_MEM_WRITE)

    @property
    def readable(self):
        return bool(self.chars & IMAGE_SCN_MEM_READ)

    def __repr__(self):
        flags = ("R" if self.readable else "-") + ("W" if self.writable else "-") + ("X" if self.executable else "-")
        return "<%s RVA 0x%X vsize 0x%X %s>" % (self.name, self.rva, self.vsize, flags)


class PEInfo:
    """一个已加载（或磁盘上）的 PE 映像的节视图。"""

    def __init__(self, imagebase, size_of_image, sections, source=""):
        self.imagebase = imagebase
        self.size_of_image = size_of_image
        self.sections = sections
        self.source = source

    # ---- 判定
    def in_image(self, addr: int) -> bool:
        return self.imagebase <= addr < self.imagebase + self.size_of_image

    def rva(self, addr: int) -> int:
        return addr - self.imagebase

    def in_section(self, addr: int, pred) -> bool:
        r = self.rva(addr)
        for s in self.sections:
            if pred(s) and s.rva <= r < s.rva + max(s.vsize, s.rsize):
                return True
        return False

    def is_vtable_candidate(self, addr: int) -> bool:
        """vtable 指针必须落在可读非执行的映像节里（.rdata）"""
        return self.in_section(addr, lambda s: s.readable and not s.executable)

    def is_code(self, addr: int) -> bool:
        return self.in_section(addr, lambda s: s.executable)

    # ---- 扫描范围
    def data_ranges(self, min_size=0x1000):
        """可写数据区（全局变量）。返回 [(va_start, va_end)]，按大小降序。"""
        out = []
        for s in self.sections:
            if s.writable and s.vsize >= min_size:
                out.append((self.imagebase + s.rva, self.imagebase + s.rva + s.vsize))
        out.sort(key=lambda t: t[1] - t[0], reverse=True)
        return out

    def rdata_ranges(self, min_size=0x1000):
        out = []
        for s in self.sections:
            if s.readable and not s.executable and s.vsize >= min_size:
                out.append((self.imagebase + s.rva, self.imagebase + s.rva + s.vsize))
        out.sort(key=lambda t: t[1] - t[0], reverse=True)
        return out

    def code_ranges(self, min_size=0x1000):
        out = [(self.imagebase + s.rva, self.imagebase + s.rva + s.vsize)
               for s in self.sections if s.executable and s.vsize >= min_size]
        out.sort(key=lambda t: t[1] - t[0], reverse=True)
        return out

    def describe(self):
        lines = ["imagebase=0x%X size=0x%X (%d MB)  %s"
                 % (self.imagebase, self.size_of_image, self.size_of_image >> 20, self.source)]
        for s in self.sections:
            lines.append("  %-10s RVA 0x%08X vsize 0x%08X %s"
                         % (s.name, s.rva, s.vsize,
                            ("R" if s.readable else "-") + ("W" if s.writable else "-") + ("X" if s.executable else "-")))
        return "\n".join(lines)

    def __repr__(self):
        return "<PEInfo base=0x%X size=0x%X secs=%d>" % (self.imagebase, self.size_of_image, len(self.sections))


# ---------------------------------------------------------------- 文件态
def from_file(path: str) -> PEInfo:
    with open(path, "rb") as f:
        dos = f.read(0x40)
        if dos[:2] != b"MZ":
            raise ValueError("不是 PE 文件: %s" % path)
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(e_lfanew)
        nt = f.read(0x18 + 0xF0)
    if nt[:4] != b"PE\0\0":
        raise ValueError("PE 签名不符")
    nsec, = struct.unpack_from("<H", nt, 6)
    optsz, = struct.unpack_from("<H", nt, 20)
    magic, = struct.unpack_from("<H", nt, 24)
    imagebase, = struct.unpack_from("<Q", nt, 24 + 24) if magic == 0x20B else (struct.unpack_from("<I", nt, 24 + 28)[0],)
    size_of_image, = struct.unpack_from("<I", nt, 24 + 56)
    secs = []
    off = e_lfanew + 24 + optsz
    with open(path, "rb") as f:
        for i in range(nsec):
            f.seek(off + i * 40)
            sh = f.read(40)
            name = sh[:8].rstrip(b"\0").decode("latin1", "replace")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", sh, 8)
            chars, = struct.unpack_from("<I", sh, 36)
            secs.append(Section(name, vaddr, vsize, raddr, rsize, chars))
    return PEInfo(imagebase, size_of_image, secs, source=path)


# ---------------------------------------------------------------- 运行时态
def from_memory(drv, base: int) -> PEInfo:
    """用驱动读目标进程里的 PE 头（节表在加载后仍可读）。"""
    dos = drv.read(base, 0x40)
    if dos is None or dos[:2] != b"MZ":
        raise ValueError("读不到 DOS 头 (base=0x%X)" % base)
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    nt = drv.read(base + e_lfanew, 0x18 + 0xF0)
    if nt is None or nt[:4] != b"PE\0\0":
        raise ValueError("读不到 NT 头")
    nsec, = struct.unpack_from("<H", nt, 6)
    optsz, = struct.unpack_from("<H", nt, 20)
    magic, = struct.unpack_from("<H", nt, 24)
    if magic == 0x20B:
        imagebase, = struct.unpack_from("<Q", nt, 24 + 24)
    else:
        imagebase, = struct.unpack_from("<I", nt, 24 + 28)
    size_of_image, = struct.unpack_from("<I", nt, 24 + 56)
    secs = []
    table = e_lfanew + 24 + optsz
    blob = drv.read(base + table, nsec * 40)
    if blob is None:
        raise ValueError("读不到节表")
    for i in range(nsec):
        sh = blob[i * 40:(i + 1) * 40]
        name = sh[:8].rstrip(b"\0").decode("latin1", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", sh, 8)
        chars, = struct.unpack_from("<I", sh, 36)
        secs.append(Section(name, vaddr, vsize, raddr, rsize, chars))
    return PEInfo(base, size_of_image, secs, source="mem@0x%X" % base)


# ---------------------------------------------------------------- 模块枚举
def enumerate_modules(drv, peb: int):
    """
    走 PEB → Ldr → InLoadOrderModuleList，列出所有已加载模块。
    不依赖驱动提供模块枚举命令（驱动只有 peb 打印 PEB 地址）。
    返回 [(name, base, size), ...]
    """
    ldr = drv.ptr(peb + 0x18)
    if not ldr:
        return []
    head = ldr + 0x10
    cur = drv.ptr(head)
    out = []
    seen = set()
    for _ in range(512):
        if not cur or cur == head or cur in seen:
            break
        seen.add(cur)
        # LDR_DATA_TABLE_ENTRY (x64):
        #   +0x30 DllBase  +0x40 SizeOfImage
        #   +0x48 FullDllName(UNICODE_STRING: Len) / +0x50 Buffer
        #   +0x58 BaseDllName(Len)               / +0x60 Buffer
        base = drv.ptr(cur + 0x30)
        size = drv.u32(cur + 0x40)
        ln = drv.u16(cur + 0x58) or 0
        buf = drv.ptr(cur + 0x60)
        name = ""
        if buf and 0 < ln < 520:
            raw = drv.read(buf, ln)
            if raw:
                name = raw.decode("utf-16-le", "replace")
        if base:
            out.append((name, base, size or 0))
        cur = drv.ptr(cur)
    return out
