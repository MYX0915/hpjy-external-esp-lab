# -*- coding: utf-8 -*-
"""高频重复采样：200 轮 × 20ms，只看线程 RIP 是否落在 dxgi/d3d11。
抓到命中线程后再用驱动读一次它的栈，输出栈里 dxgi/d3d11 返回地址。
结果写 logs/stack_scan3.out。需要管理员。"""
import ctypes
import ctypes.wintypes as wt
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
from poc_patch2 import find_pid

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

DXGI = (0x7FFC8DB10000, 0x7FFC8DB10000 + 0x300000)
D3D11 = (0x7FFC8D8A0000, 0x7FFC8D8A0000 + 0x800000)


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


def region(a):
    if DXGI[0] <= a < DXGI[1]:
        return 'dxgi'
    if D3D11[0] <= a < D3D11[1]:
        return 'd3d11'
    return None


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        return
    tids = threads(pid)
    print('threads', len(tids), flush=True)
    hs = {}
    for t in tids:
        h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, t)
        if h:
            hs[t] = h

    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    hits = {}
    for r in range(200):
        for t, h in hs.items():
            if k32.SuspendThread(h) == 0xFFFFFFFF:
                continue
            ctypes.memset(al, 0, 0x4D0)
            struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
            ok = k32.GetThreadContext(h, ctx)
            k32.ResumeThread(h)
            if not ok:
                continue
            rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
            g = region(rip)
            if g:
                hits.setdefault(t, []).append((r, g, rip))
        time.sleep(0.02)
        if r % 50 == 0:
            print('round', r, 'hits', len(hits), flush=True)

    print('\n== hit threads:', len(hits), flush=True)
    for t, hv in sorted(hits.items(), key=lambda x: -len(x[1]))[:10]:
        print('tid %d hits %d first_r %d %s 0x%X' % (t, len(hv), hv[0][0], hv[0][1], hv[0][2]), flush=True)

    # 栈采样（只对命中线程）
    if hits:
        d = Driver()
        buf2 = (ctypes.c_ubyte * 0x600)()
        b0 = ctypes.addressof(buf2); bl = (b0 + 15) & ~15
        c2 = ctypes.c_void_p(bl)
        for t in list(hits.keys())[:10]:
            h = hs[t]
            k32.SuspendThread(h)
            ctypes.memset(bl, 0, 0x4D0)
            struct.pack_into('<I', buf2, bl - b0 + 0x30, 0x0010001F)
            ok = k32.GetThreadContext(h, c2)
            k32.ResumeThread(h)
            if not ok:
                continue
            rsp = struct.unpack_from('<Q', buf2, bl - b0 + 0x98)[0]
            blob = d.read(rsp, 0x800) or b''
            print('\nstack tid %d rsp 0x%X' % (t, rsp), flush=True)
            for i in range(0, len(blob) - 7, 8):
                v = struct.unpack_from('<Q', blob, i)[0]
                g = region(v)
                if g:
                    print('   [rsp+0x%X] %s +0x%X' % (i, g, v - (DXGI[0] if g == 'dxgi' else D3D11[0])), flush=True)
    else:
        print('no dxgi/d3d11 RIP hits in 200x20ms sampling', flush=True)


if __name__ == '__main__':
    main()
