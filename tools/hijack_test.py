# -*- coding: utf-8 -*-
"""线程劫持测试：把 mapdll 映射好的 probe2b 通过现有线程的 RIP 重定向执行"""
import ctypes
import ctypes.wintypes as wt
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
from lib.drv import Driver  # noqa

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.SetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

TH32CS_SNAPTHREAD = 0x4
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG),
                ("tpDeltaPri", wt.LONG), ("dwFlags", wt.DWORD)]


def list_threads(pid):
    h = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if h in (0, -1, 0xFFFFFFFFFFFFFFFF):
        return []
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    out = []
    if k32.Thread32First(h, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                out.append(te.th32ThreadID)
            if not k32.Thread32Next(h, ctypes.byref(te)):
                break
    k32.CloseHandle(h)
    return out


def build_stub(hinst, entry, orig_rip):
    b = bytearray()
    b += b'\x9C'                  # pushfq
    for op in (0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57):
        b.append(op)              # push rax rcx rdx rbx rbp rsi rdi
    for op in range(0x50, 0x58):
        b += bytes([0x41, op])    # push r8..r15
    b += b'\x48\x89\xE5'          # mov rbp,rsp
    b += b'\x48\x83\xE4\xF0'      # and rsp,-16
    b += b'\x48\x83\xEC\x20'      # sub rsp,0x20
    b += b'\x48\xB9' + struct.pack('<Q', hinst)   # mov rcx,hinst
    b += b'\xBA\x01\x00\x00\x00'                  # mov edx,1
    b += b'\x45\x31\xC0'                          # xor r8d,r8d
    b += b'\x48\xB8' + struct.pack('<Q', entry)   # mov rax,entry
    b += b'\xFF\xD0'                              # call rax
    b += b'\x48\x89\xEC'                          # mov rsp,rbp
    for op in range(0x5F, 0x57, -1):
        b += bytes([0x41, op])    # pop r15..r8
    for op in (0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58):
        b.append(op)              # pop rdi rsi rbp rbx rdx rcx rax
    b += b'\x9D'                  # popfq
    b += b'\xFF\x25\x00\x00\x00\x00'  # jmp qword ptr [rip+0]
    b += struct.pack('<Q', orig_rip)
    return bytes(b)


def main():
    d = Driver()
    log = d.log_tail(40000)
    mm = None
    for line in log.split('\n'):
        if '[mmap] mapped at' in line:
            mm = line
    if not mm:
        print('no mmap line'); return
    m = re.search(r'mapped at 0x([0-9A-Fa-f]+)', mm)
    base = int(m.group(1), 16)
    stub_addr = None
    for line in log.split('\n'):
        if '[mmap] stub=' in line:
            stub_addr = int(re.search(r'stub=([0-9A-Fa-f]+)', line).group(1), 16)
    print('base=0x%X stub=0x%X' % (base, stub_addr))
    entry = base + 0x1000

    pid = 7808
    tids = list_threads(pid)
    print('threads:', len(tids), tids[:8])

    buf = (ctypes.c_ubyte * 0x600)()
    addr = ctypes.addressof(buf)
    aligned = (addr + 15) & ~15
    ctx = ctypes.c_void_p(aligned)

    chosen = None
    for tid in reversed(tids):
        h = k32.OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, False, tid)
        if not h:
            continue
        chosen = (tid, h)
        break
    if not chosen:
        print('no openable thread'); return
    tid, h = chosen
    print('chosen tid', tid)
    prev = k32.SuspendThread(h)
    try:
        ctypes.memset(aligned, 0, 0x4D0)
        struct.pack_into('<I', buf, aligned - addr + 0x30, 0x0010001F)
        ok = k32.GetThreadContext(h, ctx)
        if not ok:
            print('GetThreadContext fail', ctypes.get_last_error()); return
        boot = aligned - addr
        rip = struct.unpack_from('<Q', buf, boot + 0xF8)[0]
        rsp = struct.unpack_from('<Q', buf, boot + 0x98)[0]
        print('ctx rip=0x%X rsp=0x%X' % (rip, rsp))
        stub = build_stub(base, entry, rip)
        print('stub len', len(stub))
        w = d.write(stub_addr, stub)
        print('write ok', w)
        struct.pack_into('<Q', buf, boot + 0xF8, stub_addr)
        ok = k32.SetThreadContext(h, ctx)
        print('SetThreadContext', ok, ctypes.get_last_error())
    finally:
        k32.ResumeThread(h)
        k32.CloseHandle(h)

    time.sleep(1.5)
    import os
    p = r'C:\ProgramData\esp_probe2.txt'
    print('probe2 file exists:', os.path.exists(p))
    if os.path.exists(p):
        print(open(p).read())


if __name__ == '__main__':
    main()
