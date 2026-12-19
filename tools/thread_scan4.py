# -*- coding: utf-8 -*-
"""抓 tid 20696（上次命中的 d3d11 线程）命中瞬间的调用链：
循环采样，命中 d3d11/dxgi 后立即让 GPU 驱动读 0x2000 栈，列出所有返回地址（wgprojectm / d3d11 / dxgi）。"""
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
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

BASE = 0x140000000
GAME_END = 0x140000000 + 0x1C000000
DXGI = (0x7FFC8DB10000, 0x7FFC8DB10000 + 0x300000)
D3D11 = (0x7FFC8D8A0000, 0x7FFC8D8D0000)


def region(a):
    if D3D11[0] <= a < D3D11[1]:
        return ('d3d11', a - D3D11[0])
    if DXGI[0] <= a < DXGI[1]:
        return ('dxgi', a - DXGI[0])
    if BASE <= a < GAME_END:
        return ('game', a - BASE)
    return None


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        return
    d = Driver()
    tid = None
    for a in sys.argv[1:]:
        try:
            tid = int(a)
        except ValueError:
            pass
    print('tid', tid, flush=True)
    if not tid:
        print('usage: thread_scan4.py <tid>'); return
    h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, tid)
    if not h:
        print('OpenThread failed', ctypes.get_last_error()); return
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)

    for r in range(600):
        if k32.SuspendThread(h) == 0xFFFFFFFF:
            continue
        ctypes.memset(al, 0, 0x4D0)
        struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
        ok = k32.GetThreadContext(h, ctx)
        k32.ResumeThread(h)
        if not ok:
            continue
        rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
        rsp = struct.unpack_from('<Q', buf, al - a0 + 0x98)[0]
        g = region(rip)
        if g and g[0] in ('d3d11', 'dxgi'):
            blob = d.read(rsp, 0x2000) or b''
            print('\n=== hit round %d rip=%s+0x%X rsp=0x%X' % (r, g[0], g[1], rsp), flush=True)
            for i in range(0, len(blob) - 7, 8):
                v = struct.unpack_from('<Q', blob, i)[0]
                gg = region(v)
                if gg:
                    print('  [rsp+0x%X] %s+0x%X' % (i, gg[0], gg[1]), flush=True)
        time.sleep(0.02)


if __name__ == '__main__':
    main()
