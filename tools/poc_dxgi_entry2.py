# -*- coding: utf-8 -*-
"""重试 patch dxgi+0xB3E0，10 秒观测：每 0.5s 读 stub_page+0x800 (MXCSR 槽) + 目标入口字节，
并检查进程是否存活、日志是否出现 EspStart enter / hook installed。"""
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
TGT = 0x7FFC8DB1B3E0


def alive(pid):
    try:
        import subprocess
        out = subprocess.check_output(['tasklist', '/FI', 'PID eq %d' % pid, '/NH'],
                                      text=True, errors='ignore')
        return str(pid) in out
    except Exception:
        return False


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

    code = d.read(TGT, 64)
    if not code:
        print('read target fail'); return
    print('target prologue', code[:20].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, TGT):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('overwrite', total, 'bytes')
    if total < 14:
        print('not enough'); return

    tramp = build_tramp(es, insns, TGT + total, stub_page + 0x800)
    if tramp is None:
        print('build tramp failed'); return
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
    d.cmd('wpw %X %s' % (TGT, patch.hex()), wait=None)
    print('patched, observing 10s ...')
    t_start = time.time()
    for i in range(20):
        time.sleep(0.5)
        mb = d.read(stub_page + 0x800, 4)
        pb = d.read(TGT, 14)
        print('t+%.1fs alive=%s mxcsr=%s tgt=%s' % (
            time.time() - t_start, alive(pid),
            mb.hex() if mb else None, (pb[:2].hex() if pb else None)))
        if mb and mb != b'\x00\x00\x00\x00':
            print('HIT! mxcsr value', mb.hex())
        if not alive(pid):
            print('process gone at t+%.1fs' % (time.time() - t_start))
            break

    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-1000:])


if __name__ == '__main__':
    main()
