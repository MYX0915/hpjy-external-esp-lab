# -*- coding: utf-8 -*-
"""在 game+0x1A36661 调用点附近做寄存器级采样。
高频率 SuspendThread/GetThreadContext 遍历线程，若 RIP 落在
[0x141A36650, 0x141A36670] 就打印 RCX/RSI/RAX/RDX/R8/R9，
另收集 dxgi 区间的采样(打印 rip/rcx)。运行 30 秒。结果写 logs/stack_scan5.out。"""
import ctypes
import ctypes.wintypes as wt
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from poc_patch2 import find_pid

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

LO, HI = 0x141A36650, 0x141A36670
DXGI = (0x7FFC8DB10000, 0x7FFC8DB10000 + 0x300000)


class TE(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ThreadID', wt.DWORD),
                ('th32OwnerProcessID', wt.DWORD), ('tpBasePri', wt.LONG),
                ('tpDeltaPri', wt.LONG), ('dwFlags', wt.DWORD)]


def threads(pid):
    h = k32.CreateToolhelp32Snapshot(4, 0)
    t = TE(); t.dwSize = ctypes.sizeof(t)
    out = []
    if k32.Thread32First(h, ctypes.byref(t)):
        while True:
            if t.th32OwnerProcessID == pid:
                out.append(t.th32ThreadID)
            if not k32.Thread32Next(h, ctypes.byref(t)):
                break
    k32.CloseHandle(h)
    return out


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        return
    tids = threads(pid)
    hs = {}
    for t in tids:
        h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, t)
        if h:
            hs[t] = h
    print('threads', len(hs), flush=True)
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    t0 = time.time()
    n = 0
    nhit = 0
    ndxgi = 0
    while time.time() - t0 < 30:
        for t, h in hs.items():
            if k32.SuspendThread(h) == 0xFFFFFFFF:
                continue
            ctypes.memset(al, 0, 0x4D0)
            struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
            ok = k32.GetThreadContext(h, ctx)
            k32.ResumeThread(h)
            if not ok:
                continue
            n += 1
            rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
            if LO <= rip <= HI or DXGI[0] <= rip < DXGI[1]:
                rcx = struct.unpack_from('<Q', buf, al - a0 + 0x80)[0]
                rsi = struct.unpack_from('<Q', buf, al - a0 + 0xA8)[0]
                rax = struct.unpack_from('<Q', buf, al - a0 + 0x78)[0]
                rdx = struct.unpack_from('<Q', buf, al - a0 + 0x88)[0]
                r8 = struct.unpack_from('<Q', buf, al - a0 + 0xB8)[0]
                r9 = struct.unpack_from('<Q', buf, al - a0 + 0xC0)[0]
                rsp = struct.unpack_from('<Q', buf, al - a0 + 0x98)[0]
                if LO <= rip <= HI:
                    nhit += 1
                    print('\nCALLSITE tid %d rip=0x%X rcx=0x%X rsi=0x%X rax=0x%X rdx=0x%X r8=0x%X r9=0x%X rsp=0x%X'
                          % (t, rip, rcx, rsi, rax, rdx, r8, r9, rsp), flush=True)
                else:
                    ndxgi += 1
                    print('\nDXGI tid %d rip=0x%X rcx=0x%X rsi=0x%X rax=0x%X rsp=0x%X'
                          % (t, rip, rcx, rsi, rax, rsp), flush=True)
    print('\nsamples', n, 'callsite', nhit, 'dxgi', ndxgi, 'elapsed %.1f' % (time.time() - t0), flush=True)


if __name__ == '__main__':
    main()
