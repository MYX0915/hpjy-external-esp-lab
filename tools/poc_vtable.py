# -*- coding: utf-8 -*-
"""扫 dxgi 里所有 swapchain 系列 vtable 的第 8 项（Present）并 patch 成转发桩：
桩 = 保存全部 GPR/XMM/MXCSR -> call EspStart -> 恢复 -> jmp 原 Present 实现函数。"""
import os
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
import hijack_dll as H  # noqa
from poc_patch2 import find_pid, klog_text, build_tramp

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'
PRESENT = 0x7FFC8DB181F0
SLOTS = [0x7FFC8DBE32E0, 0x7FFC8DBE36A8, 0x7FFC8DBE3918, 0x7FFC8DBE41F8]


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

    # 转发桩：保存 -> call EspStart -> 恢复 -> 绝对跳到原 Present 实现
    stub = build_tramp(es, [], PRESENT, stub_page + 0x800)
    if stub is None:
        print('build stub failed'); return
    print('stub len', len(stub))
    chunks = [stub[i:i + 64] for i in range(0, len(stub), 64)]
    n0 = klog_text().count('[wpw] wrote')
    for i, ch in enumerate(chunks):
        d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
    t0 = time.time()
    while time.time() - t0 < 6:
        if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
            break
        time.sleep(0.2)

    for slot in SLOTS:
        ptr = struct.pack('<Q', stub_page)
        d.cmd('wpw %X %s' % (slot, ptr.hex()), wait=None)
    time.sleep(0.3)
    mb = d.read(stub_page + 0x800, 4)
    print('probe mxcsr', mb.hex() if mb else None)
    time.sleep(1.2)
    for slot in SLOTS:
        v = d.read(slot, 8)
        print(hex(slot), v.hex() if v else None)
    mb = d.read(stub_page + 0x800, 4)
    print('probe2 mxcsr', mb.hex() if mb else None)

    time.sleep(2)
    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-800:])


if __name__ == '__main__':
    main()
