# -*- coding: utf-8 -*-
"""exe 侧 DrawHUD 类函数入口 hook 测试（阶段1：只验证挂载点是否每帧触发）。
依次尝试候选函数：读入口 -> 反汇编覆盖 >=14 字节 -> build_tramp -> wpw 写 stub_page ->
入口 14 字节改 FF25 跳到 stub_page -> 观测 10 秒（MXCSR 槽 / 进程存活 / 日志）。
不发生命中的候选恢复原字节后继续下一个。
"""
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
from poc_patch2 import find_pid, klog_text, build_tramp

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'
BASE = 0x140000000
CANDS = [
    ('AutoLockAimAssistComponent.DrawHUD', 0x82AED4C),
    ('SeekAndLockCrossHairComponent.DrawHUD', 0x8AD7E08),
    ('FPVSeekAndLockCrossHairComponent.CustomDrawHUD', 0x86CD450),
    ('BarrageHUDDrawObject.OnDrawHUD', 0x91E7FDC),
]


def alive(pid):
    try:
        out = subprocess.check_output(['tasklist', '/FI', 'PID eq %d' % pid, '/NH'],
                                      text=True, errors='ignore')
        return str(pid) in out
    except Exception:
        return False


def rd(d, addr, n, tries=10):
    for _ in range(tries):
        b = d.read(addr, n)
        if b is not None and len(b) == n:
            return b
        time.sleep(0.05)
    return None


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        print('game not running', flush=True); return
    d = Driver()

    info = H.pe_info(DLL)
    if 'EspStart' not in info['exports']:
        print('no EspStart', flush=True); return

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
        print('map failed', flush=True); return
    es = base + info['exports']['EspStart']
    print('mapped 0x%X stub_page 0x%X es 0x%X' % (base, stub_page, es), flush=True)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    for name, rva in CANDS:
        tgt = BASE + rva
        print('\n=== candidate %s 0x%X' % (name, tgt), flush=True)
        if not alive(pid):
            print('process gone', flush=True); return
        code = rd(d, tgt, 64)
        if not code:
            print('  read fail', flush=True); continue
        print('  prologue', code[:20].hex(), flush=True)
        insns = []; total = 0
        for ins in md.disasm(code, tgt):
            if total >= 14:
                break
            insns.append(ins); total += ins.size
        print('  overwrite %d bytes' % total, flush=True)
        for ins in insns:
            print('    %X %-10s %s' % (ins.address, ins.mnemonic, ins.op_str), flush=True)
        if total < 14:
            print('  not enough', flush=True); continue

        tramp = build_tramp(es, insns, tgt + total, stub_page + 0x800)
        if tramp is None:
            print('  build_tramp rejected (rip-rel / relative branch)', flush=True); continue
        chunks = [tramp[i:i + 64] for i in range(0, len(tramp), 64)]
        n0 = klog_text().count('[wpw] wrote')
        for i, ch in enumerate(chunks):
            d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
        t0 = time.time()
        while time.time() - t0 < 6:
            if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
                break
            time.sleep(0.2)
        print('  tramp len %d chunks %d written' % (len(tramp), len(chunks)), flush=True)

        orig14 = bytes(code[:14])
        patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
        d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=None)
        time.sleep(0.4)
        hit = False
        dead = False
        ts = time.time()
        for i in range(20):
            time.sleep(0.5)
            mb = rd(d, stub_page + 0x800, 4, tries=3)
            a = alive(pid)
            print('  t+%.1fs alive=%s mxcsr=%s' % (time.time() - ts, a, mb.hex() if mb else None), flush=True)
            if mb and mb != b'\x00\x00\x00\x00':
                print('  *** HIT! mxcsr=%s' % mb.hex(), flush=True); hit = True
            if not a:
                print('  process gone', flush=True); dead = True
                break
            if hit:
                break
            if time.time() - ts > 10:
                break
        if hit:
            logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
            if os.path.exists(logp):
                print('  LOG:', open(logp, 'r', errors='replace').read()[-800:], flush=True)
            print('  HIT at candidate %s -- stop' % name, flush=True)
            return
        if dead:
            print('  process dead, stop', flush=True); return
        # 没命中：恢复原入口字节，再试下一个
        d.cmd('wpw %X %s' % (tgt, orig14.hex()), wait=None)
        print('  restored original bytes, next...', flush=True)
        time.sleep(0.3)

    print('\nall candidates tried, none hit', flush=True)


if __name__ == '__main__':
    main()
