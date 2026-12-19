# -*- coding: utf-8 -*-
"""用 wgprojectm.exe 的 .pdata (RUNTIME_FUNCTION) 从候选 RVA 反查函数起点，
再按 14 字节入口 patch 流程测试（trampoline -> EspStart -> 观测 MXCSR 槽 10s）。"""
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
PDATA_RVA = 0x1a762000
PDATA_SIZE = 0xb90b20
CANDS = 0x82AED4C, 0x8AD7E08, 0x86CD450, 0x91E7FDC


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


def find_func(d, rva):
    n = PDATA_SIZE // 12
    lo, hi = 0, n - 1
    addr0 = BASE + PDATA_RVA
    while lo <= hi:
        mid = (lo + hi) // 2
        b = rd(d, addr0 + mid * 12, 12, tries=5)
        if not b:
            return None
        beg, end, unw = struct.unpack('<III', b)
        if rva < beg:
            hi = mid - 1
        elif rva >= end:
            lo = mid + 1
        else:
            return beg, end
    return None


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        print('game not running', flush=True); return
    d = Driver()

    starts = []
    if len(sys.argv) > 1:
        for a in sys.argv[1:]:
            v = int(a, 16)
            starts.append((v, None, v))
    else:
        for rva in CANDS:
            f = find_func(d, rva)
            print('cand 0x%X -> func %s' % (rva, ('[0x%X,0x%X)' % f) if f else None), flush=True)
            if f and f[0] not in [s[0] for s in starts]:
                starts.append((f[0], f[1], rva))

    info = H.pe_info(DLL)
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

    for beg, end, src in starts:
        tgt = BASE + beg
        print('\n=== func 0x%X..%s (contains cand 0x%X)' % (
            beg, ('0x%X' % end) if end else '?', src), flush=True)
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
            print('  build_tramp rejected', flush=True); continue
        chunks = [tramp[i:i + 64] for i in range(0, len(tramp), 64)]
        n0 = klog_text().count('[wpw] wrote')
        for i, ch in enumerate(chunks):
            d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
        t0 = time.time()
        while time.time() - t0 < 6:
            if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
                break
            time.sleep(0.2)
        orig14 = bytes(code[:14])
        patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
        d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=None)
        time.sleep(0.4)
        hit = False; dead = False
        ts = time.time()
        for i in range(20):
            time.sleep(0.5)
            mb = rd(d, stub_page + 0x800, 4, tries=3)
            a = alive(pid)
            print('  t+%.1fs alive=%s mxcsr=%s' % (time.time() - ts, a, mb.hex() if mb else None), flush=True)
            if mb and mb != b'\x00\x00\x00\x00':
                print('  *** HIT mxcsr=%s' % mb.hex(), flush=True); hit = True
            if not a:
                print('  process gone', flush=True); dead = True; break
            if hit or time.time() - ts > 10:
                break
        if hit:
            logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
            if os.path.exists(logp):
                print('  LOG:', open(logp, 'r', errors='replace').read()[-800:], flush=True)
            return
        if dead:
            return
        d.cmd('wpw %X %s' % (tgt, orig14.hex()), wait=None)
        print('  restored, next...', flush=True)
        time.sleep(0.3)

    print('\nall func starts tried, none hit', flush=True)


if __name__ == '__main__':
    main()
