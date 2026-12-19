# -*- coding: utf-8 -*-
"""挂载点方案2：patch 游戏主窗口 WndProc 入口 -> trampoline -> EspStart。
窗口消息（含我们 PostMessage 的 WM_NULL）都会经过 WndProc，不依赖消息泵是否调 PeekMessage。"""
import ctypes
import ctypes.wintypes as wt
import os
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
import hijack_dll as H  # noqa
import capstone
from poc_patch2 import find_pid, klog_text, build_tramp

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'
u32 = ctypes.WinDLL('user32', use_last_error=True)
u32.GetWindowLongPtrW.restype = ctypes.c_void_p
u32.GetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int]


def windows_of(pid):
    res = []
    EnumProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(hwnd, l):
        p = wt.DWORD(0)
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and u32.IsWindowVisible(hwnd):
            r = wt.RECT()
            u32.GetWindowRect(hwnd, ctypes.byref(r))
            buf = ctypes.create_unicode_buffer(256)
            u32.GetWindowTextW(hwnd, buf, 256)
            res.append((hwnd, r.right - r.left, r.bottom - r.top, buf.value))
        return True

    u32.EnumWindows(EnumProc(cb), 0)
    return res


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()

    wins = windows_of(pid)
    print('windows', [(hex(h), w, hh, t[:30]) for h, w, hh, t in wins])
    if not wins:
        print('no visible window'); return
    wins.sort(key=lambda x: x[1] * x[2], reverse=True)
    hwnd = wins[0][0]
    u32.ShowWindow(hwnd, 9)
    u32.SetForegroundWindow(hwnd)
    time.sleep(0.5)

    wp = u32.GetWindowLongPtrW(hwnd, -4)
    print('wndproc 0x%X' % [(wp if wp else 0)][0])
    if not wp:
        print('no wndproc'); return

    info = H.pe_info(DLL)
    if 'EspStart' not in info['exports']:
        print('no EspStart'); return

    before = klog_text().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in DLL.encode('ascii') + b'\0')
    d.cmd('mapdll ' + hx, wait=None)
    base = stub_page = None
    t0 = time.time()
    while time.time() - t0 < 10:
        time.sleep(0.5)
        txt = klog_text()
        if txt.count('[mmap] mapped at') > before:
            idx = txt.rfind('[mmap] mapped at')
            block = txt[idx:]
            mb = re.search(r'mapped at 0x([0-9A-Fa-f]+)', block)
            sb = re.search(r'stub=([0-9A-Fa-f]+) tls=', block)
            if mb and sb:
                base = int(mb.group(1), 16); stub_page = int(sb.group(1), 16)
                break
    if not base or not stub_page:
        print('map failed'); return
    es = base + info['exports']['EspStart']
    print('mapped 0x%X stub_page 0x%X es 0x%X' % (base, stub_page, es))

    code = d.read(wp, 64)
    if not code:
        print('read wndproc fail'); return
    print('wndproc prologue', code[:24].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, wp):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('overwrite', total, 'bytes')
    for ins in insns:
        print('  %X %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
    if total < 14:
        print('not enough'); return

    tramp = build_tramp(es, insns, wp + total, stub_page + 0x800)
    if tramp is None:
        print('build tramp failed'); return
    if len(tramp) > 0x700:
        print('tramp too big', len(tramp)); return
    chunks = [tramp[i:i + 64] for i in range(0, len(tramp), 64)]
    n0 = klog_text().count('[wpw] wrote')
    for i, ch in enumerate(chunks):
        d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
    t0 = time.time()
    while time.time() - t0 < 6:
        if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
            break
        time.sleep(0.2)
    print('tramp len', len(tramp), 'chunks', len(chunks))

    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
    d.cmd('wpw %X %s' % (wp, patch.hex()), wait=None)
    time.sleep(0.3)

    # 投递消息强制走 WndProc
    for i in range(10):
        u32.PostMessageW(hwnd, 0, 0, 0)
        time.sleep(0.05)

    fb = d.read(stub_page + 0x800, 4)
    pb = d.read(wp, 14)
    print('probe mxcsr', fb.hex() if fb else None, '| wndproc', pb.hex() if pb else None)
    time.sleep(2)
    fb = d.read(stub_page + 0x800, 4)
    print('probe2 mxcsr', fb.hex() if fb else None)

    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-800:])


if __name__ == '__main__':
    main()
