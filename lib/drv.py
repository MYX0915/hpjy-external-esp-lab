# -*- coding: utf-8 -*-
r"""
mdump.sys 用户态客户端（Python 版）

与 inject-kit\lib\drv.ps1 使用**同一套文件 IPC 协议**，所以驱动不用改协议，只改绑定的进程名：

    请求：  C:\\ProgramData\\sc_req.tmp  --MoveFileEx-->  sc_req.txt
    读回：  C:\\ProgramData\\sc_rd.bin     'RD01' | count | (len | data)*
    写回：  日志出现 "wrm done"
    视角：  C:\\ProgramData\\sc_ang.bin    nonce,f32 pitch,yaw, f32 camX,camY,camZ
    日志：  C:\\ProgramData\\kmaplog.txt

用法：
    from lib.drv import Driver
    d = Driver()
    d.alive()                      # 驱动在线？
    d.u64(0x7FF6_0000_0000)        # 单值读
    d.read_batch([(0x1000, 0x100), (0x2000, 8)])   # 批量读，128 段上限
    d.cmd("modinfo", wait_path=..., timeout=5)

注意：
  * sc_req.txt 快速连发会丢包（驱动是轮询式），批量接口里已串行化并加锁
  * rdm 返回的“失败段”是 None，和“读到零”必须区分（见 README 探针判定法）
"""

from __future__ import annotations

import ctypes
import os
import re
import struct
import threading
import time

PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
LOG = os.path.join(PROGRAM_DATA, "kmaplog.txt")
ANG = os.path.join(PROGRAM_DATA, "sc_ang.bin")
RD = os.path.join(PROGRAM_DATA, "sc_rd.bin")
REQ_T = os.path.join(PROGRAM_DATA, "sc_req.tmp")
REQ_D = os.path.join(PROGRAM_DATA, "sc_req.txt")

MAGIC_RD = 0x31304452  # 'RD01'
MOVEFILE_REPLACE_EXISTING = 0x1
MOVEFILE_WRITE_THROUGH = 0x8

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
_k32.CreateMutexW.restype = ctypes.c_void_p
_k32.GetLastError.restype = ctypes.c_ulong
_k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
_k32.WaitForSingleObject.restype = ctypes.c_ulong

_MUTEX = None

WAIT_OBJECT_0 = 0x00000000
WAIT_ABANDONED = 0x00000080
WAIT_TIMEOUT = 0x00000102


def _acquire_single_client():
    """同一时刻只允许一个驱动客户端：两个进程同时发 rdm 会互相抢 sc_req/sc_rd，读回数据错乱

    注意：不要用 CreateMutexW 之后看 GetLastError 的办法判"已存在"——
    该函数成功时不会清零 last error，上一次调用残留的 183 会造成误报。
    正确做法是以 0 超时 WaitForSingleObject 抢一次所有权：
        抢到(或前一个持有者异常退出) → 我是唯一客户端
        WAIT_TIMEOUT                 → 确实有别的客户端在跑
    """
    global _MUTEX
    if _MUTEX:
        return
    h = _k32.CreateMutexW(None, 0, "Global\\hpjy_drv_client")
    if not h:
        return
    r = _k32.WaitForSingleObject(h, 0)
    if r == WAIT_TIMEOUT:
        raise DriverError("已有另一个驱动客户端在跑（互斥量被占用）。先结束其它 esp_probe/hunt/discover 进程")
    _MUTEX = h
_k32.MoveFileExW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
_k32.MoveFileExW.restype = ctypes.c_int


class DriverError(RuntimeError):
    pass


def _atomic_replace(src: str, dst: str) -> bool:
    return bool(_k32.MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))


class Driver:
    """单例式驱动客户端；内部加锁，可多线程（读线程 + 主线程）共用。"""

    def __init__(self, log=LOG, rd=RD, req_t=REQ_T, req_d=REQ_D, ang=ANG):
        self.log = log
        self.rd = rd
        self.req_t = req_t
        self.req_d = req_d
        self.ang = ang
        self._lock = threading.RLock()
        self._mb = 0
        _acquire_single_client()
        self.last_error = ""
        self.last_parse_ok = False   # 上一次 read_batch 是否真的解析成功（区分"不可读"与"丢包"）

    # ------------------------------------------------------------------ 底层
    def send(self, text: str) -> None:
        with self._lock:
            with open(self.req_t, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            # 驱动轮询期间可能正好在读/删 sc_req.txt，此时替换会瞬时失败；
            # 重试直到驱动把上一次请求处理完。
            last = 0
            for _ in range(200):
                if _atomic_replace(self.req_t, self.req_d):
                    return
                last = ctypes.get_last_error()
                time.sleep(0.001)
            raise DriverError("MoveFileEx 失败（重试 200 次仍失败，last_error=%d）" % last)

    def log_size(self) -> int:
        try:
            return os.path.getsize(self.log)
        except OSError:
            return 0

    def log_tail(self, nbytes: int = 65536) -> str:
        try:
            with open(self.log, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - nbytes))
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def wait_log(self, pattern: str, timeout: float = 3.0, start_at: int | None = None) -> bool:
        """等待日志中出现正则 pattern。start_at 指定从哪个字节开始看（默认看当前末尾之后）。"""
        if start_at is None:
            start_at = self.log_size()
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with open(self.log, "rb") as f:
                    f.seek(0, os.SEEK_END)
                    size = f.tell()
                    if size > start_at:
                        f.seek(start_at)
                        chunk = f.read(size - start_at).decode("utf-8", "replace")
                        if rx.search(chunk):
                            return True
            except OSError:
                pass
            time.sleep(0.002)
        return False

    def cmd(self, text: str, wait: str | None = None, timeout: float = 3.0) -> bool:
        """发一条驱动命令；wait 是日志正则，None 表示不等。"""
        if not text.endswith("\r\n"):
            text += "\r\n"
        with self._lock:
            at = self.log_size()
            self.send(text)
            if wait is None:
                return True
            return self.wait_log(wait, timeout, at)

    # ------------------------------------------------------------ 原语 1：读
    def read_batch(self, ops, timeout: float = 8.0):
        """
        ops: [(addr, size), ...]（最多 128 段）
        返回 list[bytes | None]，失败段为 None。
        """
        ops = list(ops)
        if not ops:
            return []
        if len(ops) > 128:
            raise ValueError("一次最多 128 段")
        parts = ["rdm %d" % len(ops)]
        for addr, size in ops:
            size = int(size) or 4
            parts.append(" %X %d" % (int(addr) & 0xFFFFFFFFFFFFFFFF, size))
        req = "".join(parts) + "\r\n"

        with self._lock:
            # 只接受"本次请求之后写入"的响应：
            # 驱动可能正握着 sc_rd.bin 的句柄，此时 os.remove 会失败（被静默忽略），
            # 紧接着就会读到上一次请求的旧内容 —— 表现为地址和值错位、
            # 比如 0x140000000 读出 PE 头而 MZ 出现在 +0x200。
            try:
                old_mtime = os.stat(self.rd).st_mtime_ns
            except OSError:
                old_mtime = None
            try:
                os.remove(self.rd)
            except OSError:
                pass
            self.last_parse_ok = False
            self.send(req)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                time.sleep(0.0005)
                try:
                    st = os.stat(self.rd)
                except OSError:
                    continue
                if old_mtime is not None and st.st_mtime_ns == old_mtime:
                    continue          # 还是旧响应，等驱动写完
                try:
                    with open(self.rd, "rb") as f:
                        blob = f.read()
                except OSError:
                    continue
                out = self._parse_rd(blob, len(ops))
                if out is not None:
                    self.last_parse_ok = True     # 解析成功：返回里的 None 是"该段不可读"，不是丢包
                    return out
            self.last_error = "rdm 超时（驱动离线或命令丢失）"
            return [None] * len(ops)

    @staticmethod
    def _parse_rd(blob: bytes, want: int):
        if len(blob) < 8:
            return None
        magic, count = struct.unpack_from("<II", blob, 0)
        if magic != MAGIC_RD or count != want:
            return None
        pos = 8
        out = []
        for _ in range(count):
            if pos + 4 > len(blob):
                return None
            seglen = struct.unpack_from("<I", blob, pos)[0]
            pos += 4
            if seglen == 0:
                out.append(None)
                continue
            if pos + seglen > len(blob):
                return None  # 还没写完
            out.append(bytes(blob[pos:pos + seglen]))
            pos += seglen
        return out

    def read(self, addr: int, size: int):
        # 用户态地址范围校验：防止把内核/非法指针交给驱动（曾导致 0x50 蓝屏）
        addr = int(addr) & 0xFFFFFFFFFFFFFFFF
        if addr < 0x10000 or addr >= 0x00007FFFFFFF0000:
            return None
        for _ in range(4):
            r = self.read_batch([(addr, size)])[0]
            if r is not None:
                time.sleep(0.003)
                return r
            time.sleep(0.05)
        return None

    def u8(self, addr):
        b = self.read(addr, 1)
        return b[0] if b and len(b) >= 1 else None

    def u16(self, addr):
        b = self.read(addr, 2)
        return struct.unpack("<H", b)[0] if b and len(b) >= 2 else None

    def u32(self, addr):
        b = self.read(addr, 4)
        return struct.unpack("<I", b)[0] if b and len(b) >= 4 else None

    def i32(self, addr):
        b = self.read(addr, 4)
        return struct.unpack("<i", b)[0] if b and len(b) >= 4 else None

    def u64(self, addr):
        b = self.read(addr, 8)
        return struct.unpack("<Q", b)[0] if b and len(b) >= 8 else None

    def f32(self, addr):
        b = self.read(addr, 4)
        return struct.unpack("<f", b)[0] if b and len(b) >= 4 else None

    def ptr(self, addr):
        """读一个指针；0 或读失败都返回 None。"""
        v = self.u64(addr)
        return v if v else None

    def vec3(self, addr):
        b = self.read(addr, 12)
        return struct.unpack("<3f", b) if b and len(b) >= 12 else None

    # ------------------------------------------------------------ 原语 2：写
    def write(self, addr: int, data: bytes, timeout: float = 5.0) -> bool:
        hexs = data.hex()
        return self.cmd("wrm 1 %X %s" % (int(addr) & 0xFFFFFFFFFFFFFFFF, hexs), wait="wrm done", timeout=timeout)

    def write_u32(self, addr, value):
        return self.write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    def write_f32(self, addr, value):
        return self.write(addr, struct.pack("<f", value))

    # ------------------------------------------------------- 原语 3：视角推送
    def angle(self, retries: int = 3):
        """读驱动 8ms 推送的 sc_ang.bin（约 0.3ms，无需往返）。"""
        for _ in range(retries):
            try:
                with open(self.ang, "rb") as f:
                    blob = f.read(24)
            except OSError:
                time.sleep(0.001)
                continue
            if len(blob) < 12:
                continue
            nonce, pitch, yaw = struct.unpack_from("<Iff", blob, 0)
            out = {"nonce": nonce, "pitch": pitch, "yaw": yaw,
                   "cam": None, "has_cam": False}
            if len(blob) >= 24:
                cx, cy, cz = struct.unpack_from("<3f", blob, 12)
                out["cam"] = (cx, cy, cz)
                out["has_cam"] = not (cx == 0.0 and cy == 0.0 and cz == 0.0)
            return out
        return None

    # ---------------------------------------------------------------- 辅助
    def module_base(self, refresh: bool = False) -> int:
        """主模块基址。优先日志里的 module=0x...，日志被轮转后回退 PEB 枚举。"""
        if self._mb and not refresh:
            return self._mb
        txt = self.log_tail(8 << 20)
        ms = re.findall(r"module=0x([0-9A-Fa-f]+)", txt)
        if ms:
            self._mb = int(ms[-1], 16)
            return self._mb
        # ---- 回退：PEB → Ldr 模块链，找 wgprojectm.exe
        try:
            self.cmd("peb", wait=r"inject\] peb", timeout=5.0)
            ms2 = re.findall(r"peb=0x([0-9A-Fa-f]+)", self.log_tail(4 << 20))
            if ms2:
                from lib import pe as _pe
                for nm, b, _sz in _pe.enumerate_modules(self, int(ms2[-1], 16)):
                    if nm.lower().endswith("wgprojectm.exe"):
                        self._mb = b
                        break
        except Exception as e:
            print("[drv] module_base PEB 回退失败: %s" % e)
        return self._mb

    def alive(self, max_age: float = 20.0) -> bool:
        try:
            age = time.time() - os.path.getmtime(self.log)
        except OSError:
            return False
        return age < max_age

    def wait_file(self, path: str, timeout: float = 10.0, settle: float = 0.02):
        """等驱动写出的命令结果文件（probe/scan 类命令用）。返回 bytes 或 None。"""
        try:
            seen = os.path.getmtime(path)
        except OSError:
            seen = 0.0
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            time.sleep(settle)
            try:
                m = os.path.getmtime(path)
                if m != seen:
                    with open(path, "rb") as f:
                        return f.read()
            except OSError:
                pass
        return None


if __name__ == "__main__":  # 自检：python -m lib.drv
    d = Driver()
    print("驱动在线:", d.alive())
    print("主模块基址: 0x%X" % d.module_base())
    a = d.angle()
    print("视角推送:", a)
