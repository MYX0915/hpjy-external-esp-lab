# -*- coding: utf-8 -*-
"""定向线程栈扫描：只挑 RIP 或栈前 0x400 字节里出现 dxgi/d3d11 指针的线程。
需要管理员（OpenThread）。结果写 logs/stack_scan2.out。"""
import ctypes
import ctypes.wintypes as wt
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
from poc_patch2 import find_pid, klog_text

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

DXGI = 0x7FFC8DB10000
D3D11 = 0x7FFC8D8A0000
# 用模块大小给个宽松窗口（dxgi ~1.4MB, d3d11 ~几 MB）
RANGES = {'dxgi': (DXGI, DXGI + 0x300000), 'd3d11': (D3D11, D3D11 + 0x800000)}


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


def rd(d, addr, n, tries=6):
    for _ in range(tries):
        b = d.read(addr, n)
        if b is not None and len(b) == n:
            return b
        time.sleep(0.02)
    return None


def hit(a):
    for k, (lo, hi) in RANGES.items():
        if lo <= a < hi:
            return k, a - lo
    return None


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        return
    d = Driver()
    tids = threads(pid)
    print('threads', len(tids), flush=True)
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    for n, tid in enumerate(tids):
        h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, tid)
        if not h:
            continue
        k32.SuspendThread(h)
        ctypes.memset(al, 0, 0x4D0)
        struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
        ok = k32.GetThreadContext(h, ctx)
        k32.ResumeThread(h)
        k32.CloseHandle(h)
        if not ok:
            continue
        rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
        rsp = struct.unpack_from('<Q', buf, al - a0 + 0x98)[0]
        rh = hit(rip)
        blob = rd(d, rsp, 0x400) or b''
        sh = []
        for i in range(0, len(blob) - 7, 8):
            v = struct.unpack_from('<Q', blob, i)[0]
            hh = hit(v)
            if hh:
                sh.append((i, hh[0], v))
        if rh or sh:
            print('\ntid %d rip=%s rsp=0x%X' % (tid, (rh[0] + '+0x%X' % rh[1]) if rh else 'other', rsp), flush=True)
            for i, mn, v in sh[:20]:
                print('   [rsp+0x%X] %s' % (i, mn), flush=True)


if __name__ == '__main__':
    main()
