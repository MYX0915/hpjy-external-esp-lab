# -*- coding: utf-8 -*-
"""code patch POC v6：PeekMessageW 入口 -> trampoline：
一次性的 TLS回调 + DllMainCRTStartup + EspStart（esp_hpjy.dll 完整版），
之后每次只调 EspStart（原子锁保证只初始化一次）。"""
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
from poc_patch2 import find_pid, klog_text, mod_base, export_addr, build_tramp

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'


def build_stage(es, entry, hinst, cb_list, insns, back, flag_addr):
    b = bytearray()
    b += b'\x9C'
    for op in (0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57):
        b.append(op)
    for op in range(0x50, 0x58):
        b += bytes([0x41, op])
    b += b'\x48\x89\xE5'
    b += b'\x48\x83\xE4\xF0'
    b += b'\x48\x81\xEC\x20\x01\x00\x00'
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x11' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    b += b'\x48\xB8' + struct.pack('<Q', flag_addr + 4)  # mov rax, &g_mxcsr
    b += b'\x0F\xAE\x18'                                   # stmxcsr [rax]  (不存栈上)
    b += b'\x48\x83\xEC\x20'

    if entry or cb_list:
        # once flag
        b += b'\x48\xB8' + struct.pack('<Q', flag_addr)
        b += b'\x83\x38\x00'          # cmp dword [rax],0
        b += b'\x0F\x85\x00\x00\x00\x00'  # jne rel32 (patch)
        jne_at = len(b) - 4
        b += b'\xC7\x00\x01\x00\x00\x00'  # mov dword [rax],1
        for cb in cb_list:
            b += b'\x48\xB9' + struct.pack('<Q', hinst)
            b += b'\xBA\x01\x00\x00\x00'
            b += b'\x45\x31\xC0'
            b += b'\x48\xB8' + struct.pack('<Q', cb)
            b += b'\xFF\xD0'
        if entry:
            b += b'\x48\xB9' + struct.pack('<Q', hinst)
            b += b'\xBA\x01\x00\x00\x00'
            b += b'\x45\x31\xC0'
            b += b'\x48\xB8' + struct.pack('<Q', entry)
            b += b'\xFF\xD0'
        skip = len(b)
        struct.pack_into('<i', b, jne_at, skip - (jne_at + 4))

    if es:
        b += b'\x48\xB8' + struct.pack('<Q', es)
        b += b'\xFF\xD0'
    b += b'\x48\x83\xC4\x20'
    b += b'\x48\xB8' + struct.pack('<Q', flag_addr + 4)  # mov rax, &g_mxcsr
    b += b'\x0F\xAE\x10'                                   # ldmxcsr [rax]
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x10' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    b += b'\x48\x89\xEC'
    for op in range(0x5F, 0x57, -1):
        b += bytes([0x41, op])
    for op in (0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58):
        b.append(op)
    b += b'\x9D'
    for ins in insns:
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                return None
            if op.type == capstone.x86.X86_OP_IMM and (ins.mnemonic in ('call', 'jmp') or ins.mnemonic.startswith('j')):
                return None
        b += bytes(ins.bytes)
    b += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', back)
    return bytes(b)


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

    # TLS callbacks
    cb_list = []
    if info['tls_rva']:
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
    tgt = export_addr(d, ub, 'PeekMessageW')
    if not tgt:
        print('no PeekMessageW'); return
    code = d.read(tgt, 48)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, tgt):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('peek 0x%X prologue %d bytes' % (tgt, total))

    flag_addr = stub_page + 0x800
    tramp = build_stage(es, base + info['entry'], base, cb_list, insns, tgt + total, flag_addr)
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
    time.sleep(2)
    print('patched', d.read(tgt, 14).hex())

    time.sleep(2)
    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    print('log exists', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-1000:])


if __name__ == '__main__':
    main()
