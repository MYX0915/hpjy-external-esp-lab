# -*- coding: utf-8 -*-
"""采样游戏线程栈，确认渲染/Present 实际使用的模块路径。
需要管理员（OpenThread）。输出到 logs/stack_scan.out。"""
import ctypes
import ctypes.wintypes as wt
import re
import struct
import subprocess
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


def rd(d, addr, n, tries=20):
    for _ in range(tries):
        b = d.read(addr, n)
        if b is not None and len(b) == n:
            return b
        time.sleep(0.05)
    return None


def modules(d):
    t = klog_text()
    n0 = t.count('[inject] peb=')
    d.cmd('peb', wait=None)
    for _ in range(40):
        time.sleep(0.1)
        if klog_text().count('[inject] peb=') > n0:
            break
    t = klog_text()
    m = re.findall(r'\[inject\] peb=0x([0-9A-Fa-f]+)', t)
    peb = int(m[-1], 16)
    ldr = struct.unpack('<Q', rd(d, peb + 0x18, 8))[0]
    head = ldr + 0x10
    cur = struct.unpack('<Q', rd(d, head, 8))[0]
    out = []
    for i in range(600):
        if cur == 0 or cur == head:
            break
        nb, nl = rd(d, cur + 0x60, 8), rd(d, cur + 0x58, 2)
        if not nb or not nl or len(nl) < 2:
            print('modwalk stop at', i, hex(cur), flush=True)
            break
        nm = rd(d, struct.unpack('<Q', nb)[0], struct.unpack('<H', nl)[0])
        b = rd(d, cur + 0x30, 8)
        if nm is None or b is None or len(b) < 8:
            print('modwalk b stop at', i, hex(cur), flush=True)
            break
        out.append((struct.unpack('<Q', b)[0], nm.decode('utf-16', 'ignore')))
        cur = struct.unpack('<Q', rd(d, cur, 8))[0]
    out.sort()
    return out


def modof(mods, a):
    lo = 0
    name = '?'
    for b, n in mods:
        if b <= a:
            name = n; lo = b
        else:
            break
    if name == '?' or a - lo > 0x4000000:
        return '?'
    return name


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        return
    d = Driver()
    mods = modules(d)
    print('modules', len(mods), flush=True)
    tids = threads(pid)
    print('threads', len(tids), flush=True)
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    for tid in tids:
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
        print('\ntid %d rip=%s+0x%X rsp=0x%X' % (tid, modof(mods, rip), rip - (dict((n, b) for b, n in mods).get(modof(mods, rip), 0)), rsp), flush=True)
        # sample stack
        try:
            blob = rd(d, rsp, 0x800) or b''
        except Exception as e:
            print('  read err', e); continue
        cnt = {}
        for i in range(0, len(blob) - 7, 8):
            v = struct.unpack_from('<Q', blob, i)[0]
            mn = modof(mods, v)
            cnt[mn] = cnt.get(mn, 0) + 1
        top = sorted(cnt.items(), key=lambda x: -x[1])[:6]
        print('  stack top:', top, flush=True)


if __name__ == '__main__':
    main()
