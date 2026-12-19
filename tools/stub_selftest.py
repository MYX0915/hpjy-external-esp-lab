# -*- coding: utf-8 -*-
"""无 ACE 本地自测：用同一套 build_stub 劫持本进程的一个 Python 线程，
只做 保存寄存器/XMM -> 写 marker -> 恢复 -> jmp 回原 RIP，验证 stub 本身没有缺陷。"""
import ctypes
import ctypes.wintypes as wt
import struct
import sys
import threading
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
import hijack_dll as H

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.SetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]

tid_box = []
counter = [0.0]
stop = [False]


def worker():
    tid_box.append(threading.get_ident())
    x = 1.25
    while not stop[0]:
        x = x * 1.000001 + 0.5
        if x > 1e6:
            x = 1.25
        counter[0] += x
        time.sleep(0.001)


def main():
    th = threading.Thread(target=worker, daemon=True)
    th.start()
    while not tid_box:
        time.sleep(0.01)
    tid = tid_box[0]
    print('worker tid', tid)

    page = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
    marker = (ctypes.c_ubyte * 16)()
    marker_addr = ctypes.addressof(marker)
    marker[0] = 0

    h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, tid)
    if not h:
        print('OpenThread fail', ctypes.get_last_error()); return

    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf)
    al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)

    k32.SuspendThread(h)
    try:
        ctypes.memset(al, 0, 0x4D0)
        struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
        ok = k32.GetThreadContext(h, ctx)
        if not ok:
            print('GetThreadContext fail', ctypes.get_last_error()); return
        rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
        print('orig rip 0x%X' % rip)
        stub = H.build_stub(0, 0, 0, [], rip, marker_addr)
        print('stub len', len(stub))
        ctypes.memmove(page, stub, len(stub))
        before = counter[0]
        struct.pack_into('<Q', buf, al - a0 + 0xF8, page)
        ok = k32.SetThreadContext(h, ctx)
        print('SetThreadContext', ok)
    finally:
        k32.ResumeThread(h)
        k32.CloseHandle(h)

    time.sleep(1.0)
    after = counter[0]
    print('marker[0] = 0x%02X (expect 0x40)' % marker[0])
    print('counter before=%.6f after=%.6f delta=%.6f' % (before, after, after - before))
    print('worker alive:', th.is_alive(), 'main process alive: yes')
    stop[0] = True


if __name__ == '__main__':
    main()
