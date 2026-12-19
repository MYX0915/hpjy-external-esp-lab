# -*- coding: utf-8 -*-
"""code patch POC v5：PeekMessageW + probe4（EspStart 只做 g_hit++，不碰文件/API）。
用来区分：patched 后卡死是 ACE 反应，还是日志文件 IO 在消息泵里出的问题。"""
import os
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
import hijack_dll as H  # noqa
import capstone
from poc_patch2 import build_tramp, find_pid, klog_text, mod_base, export_addr

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\probe4b.dll'


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()

    info = H.pe_info(DLL)
    es0 = info['exports'].get('EspStart')
    hit_rva = info['exports'].get('?g_hit@@3JC')
    if not es0 or hit_rva is None:
        print('exports?', info['exports']); return

    before = klog_text().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in DLL.encode('ascii') + b'\0')
    d.cmd('mapdll ' + hx, wait=None)
    base = stub_page = None
    t0 = time.time()
    while time.time() - t0 < 8:
        time.sleep(0.4)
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
    es = base + es0
    hit_addr = base + hit_rva
    print('mapped 0x%X stub_page 0x%X es 0x%X g_hit 0x%X' % (base, stub_page, es, hit_addr))

    ub = mod_base(d, 'user32.dll')
    tgt = export_addr(d, ub, 'PeekMessageW')
    print('user32 0x%X PeekMessageW 0x%X' % (ub, tgt))
    if not tgt:
        print('no PeekMessageW'); return

    code = d.read(tgt, 48)
    print('prologue:', code[:24].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, tgt):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('overwrite %d bytes / %d insns' % (total, len(insns)))
    for ins in insns:
        print('  %X %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
    if total < 14:
        print('not enough'); return

    tramp = build_tramp(es, insns, tgt + total)
    if tramp is None:
        print('unsupported insn in prologue'); return
    if len(tramp) > 0xF00:
        print('tramp too big'); return
    # wrm 被驱动只读模式拦截（wrm done 0/1），改用 wpw（RtlCopyMemory 直写），每次最多 64 字节
    chunks = [tramp[i:i + 64] for i in range(0, len(tramp), 64)]
    n0 = klog_text().count('[wpw] wrote')
    for i, ch in enumerate(chunks):
        d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
    t0 = time.time()
    while time.time() - t0 < 5:
        if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
            break
        time.sleep(0.2)
    print('tramp len', len(tramp), 'chunks', len(chunks),
          'wpw wrote count', klog_text().count('[wpw] wrote') - n0)

    pre = d.read(hit_addr, 4)
    print('g_hit before', struct.unpack('<i', pre)[0] if pre else None)

    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
    ok = d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=r'\[wpw\] wrote', timeout=4)
    print('patch cmd', ok)
    time.sleep(1.5)
    back = d.read(tgt, 14)
    print('patched bytes:', back.hex() if back else None)

    time.sleep(2)
    post = d.read(hit_addr, 4)
    print('g_hit after', struct.unpack('<i', post)[0] if post else None)


if __name__ == '__main__':
    main()
