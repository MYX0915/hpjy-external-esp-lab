# -*- coding: utf-8 -*-
"""直接把 dxgi 的 Present 函数入口 patch 到 trampoline -> call EspStart。
不依赖任何消息泵/窗口消息触发，每帧渲染都会进入。"""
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
PRESENT = 0x7FFC8DB181F0


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()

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

    code = d.read(PRESENT, 48)
    print('present prologue', code[:20].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, PRESENT):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('overwrite', total, 'bytes')
    for ins in insns:
        print('  %X %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
    if total < 14:
        print('not enough'); return

    tramp = build_tramp(es, insns, PRESENT + total, stub_page + 0x800)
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
    d.cmd('wpw %X %s' % (PRESENT, patch.hex()), wait=None)
    time.sleep(0.5)

    fb = d.read(stub_page + 0x800, 4)
    pb = d.read(PRESENT, 14)
    print('probe mxcsr', fb.hex() if fb else None, '| present', pb.hex() if pb else None)

    time.sleep(2)
    fb = d.read(stub_page + 0x800, 4)
    print('probe2 mxcsr', fb.hex() if fb else None)

    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-800:])


if __name__ == '__main__':
    main()
