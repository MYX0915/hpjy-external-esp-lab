# -*- coding: utf-8 -*-
"""分段定位实验：
  python poc_stage.py direct [dll]   # 只调 EspStart（不跑 TLS / 不跑 DllMainCRTStartup）
  python poc_stage.py crt   [dll]   # TLS回调 + DllMainCRTStartup + EspStart
patch user32!PeekMessageW 入口 -> trampoline -> ..."""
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
from poc_patch2 import find_pid, klog_text, mod_base, export_addr, build_tramp
from poc_patch4 import build_stage

DEFAULT_DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_stage.dll'


def focus_game(pid):
    import ctypes
    import ctypes.wintypes as wt
    u32 = ctypes.WinDLL('user32', use_last_error=True)
    res = []
    EnumProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(hwnd, l):
        p = wt.DWORD(0)
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and u32.IsWindowVisible(hwnd):
            res.append(hwnd)
        return True

    u32.EnumWindows(EnumProc(cb), 0)
    for h in res:
        u32.ShowWindow(h, 9)
        u32.SetForegroundWindow(h)
    return res


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'direct'
    dll = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_DLL
    pid = find_pid()
    print('pid', pid, 'mode', mode, 'dll', os.path.basename(dll))
    if not pid:
        print('game not running'); return

    d = Driver()
    hs = focus_game(pid)
    print('visible windows', [hex(x) for x in hs])
    time.sleep(1.0)
    info = H.pe_info(dll)
    if 'EspStart' not in info['exports']:
        print('no EspStart'); return

    before = klog_text().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in dll.encode('ascii') + b'\0')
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
    print('mapped 0x%X stub_page 0x%X es 0x%X entry 0x%X' % (base, stub_page, es, base + info['entry']))

    cb_list = []
    if info.get('tls_rva'):
        arrb = d.read(base + info['tls_rva'] + 24, 8)
        if arrb:
            cb_va = struct.unpack('<Q', arrb)[0]
            if cb_va:
                arr = d.read(cb_va, 8 * 16) or b''
                seen = False
                for i in range(len(arr) // 8):
                    v = struct.unpack_from('<Q', arr, i * 8)[0]
                    if v == 0:
                        if seen:
                            break
                        continue
                    seen = True
                    cb_list.append(v)
    print('tls cbs', [hex(x) for x in cb_list])

    ub = mod_base(d, 'user32.dll')
    tname = sys.argv[3] if len(sys.argv) > 3 else 'PeekMessageW'
    tgt = export_addr(d, ub, tname) if ub else 0
    print('user32 base', hex(ub) if ub else ub, 'peek', hex(tgt) if tgt else tgt)
    if not tgt:
        print('no PeekMessageW'); return
    code = d.read(tgt, 48)
    print('peek prologue', code[:16].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, tgt):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    if total < 14:
        print('not enough'); return

    if mode == 'direct':
        tramp = build_tramp(es, insns, tgt + total, stub_page + 0x800)
    elif mode == 'tls':
        tramp = build_stage(es, 0, base, cb_list, insns, tgt + total, stub_page + 0x800)
    elif mode == 'crtnt':
        tramp = build_stage(es, base + info['entry'], base, [], insns, tgt + total, stub_page + 0x800)
    else:
        tramp = build_stage(es, base + info['entry'], base, cb_list, insns, tgt + total, stub_page + 0x800)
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
    d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=None)
    time.sleep(0.4)

    def rdump(label, addr, n):
        try:
            b = d.read(addr, n)
            return b
        except Exception as e:
            print(label, 'read err', e); return None

    fb = rdump('flag', stub_page + 0x800, 4)
    mb = rdump('mxcsr', stub_page + 0x804, 4)
    pb = rdump('peek', tgt, 14)
    print('probe flag', fb.hex() if fb else None, '| mxcsr', mb.hex() if mb else None,
          '| peek', pb.hex() if pb else None)

    time.sleep(2)
    fb2 = rdump('flag2', stub_page + 0x800, 4)
    mb2 = rdump('mxcsr2', stub_page + 0x804, 4)
    pb2 = rdump('peek2', tgt, 14)
    print('probe2 flag', fb2.hex() if fb2 else None, '| mxcsr', mb2.hex() if mb2 else None,
          '| peek', pb2.hex() if pb2 else None)

    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-600:])


if __name__ == '__main__':
    main()
