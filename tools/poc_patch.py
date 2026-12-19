# -*- coding: utf-8 -*-
"""代码 patch 最小 POC（v3）：mapdll(probe3b.dll) 拿到 stub_page 当 trampoline，
把 HandleHudPostRender 入口改 14 字节绝对 jmp；trampoline 里调 EspStart 后执行
被覆盖的原始指令（LEA rip 相对 -> 换成 mov r64, imm64）再绝对 jmp 回 func+N。"""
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

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\probe3b.dll'
TGT_RVA = 0x87499FC
IMG_BASE = 0x140000000


def find_pid():
    out = subprocess.check_output(['tasklist', '/FI', 'IMAGENAME eq wgprojectm.exe',
                                   '/FO', 'CSV', '/NH'], text=True, errors='ignore')
    for line in out.splitlines():
        if 'wgprojectm' in line.lower():
            try:
                return int(line.split(',')[1].strip('"'))
            except Exception:
                pass
    return 0


def klog_text():
    try:
        return open(r'C:\ProgramData\kmaplog.txt', 'rb').read().decode('utf-8', 'ignore')
    except OSError:
        return ''


def mov_r64_imm64(reg_name, val):
    regs = {'rax': 0, 'rcx': 1, 'rdx': 2, 'rbx': 3, 'rsp': 4, 'rbp': 5, 'rsi': 6, 'rdi': 7,
            'r8': 8, 'r9': 9, 'r10': 10, 'r11': 11, 'r12': 12, 'r13': 13, 'r14': 14, 'r15': 15}
    r = regs.get(reg_name)
    if r is None:
        return None
    if r < 8:
        return b'\x48' + bytes([0xB8 + r]) + struct.pack('<Q', val)
    return b'\x49' + bytes([0xB8 + (r - 8)]) + struct.pack('<Q', val)


def translate(ins):
    rip_op = None
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            rip_op = op
    if rip_op is None:
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_IMM and ins.mnemonic in ('call', 'jmp') :
                return None
            if op.type == capstone.x86.X86_OP_IMM and ins.mnemonic.startswith('j'):
                return None
        return bytes(ins.bytes)
    if ins.mnemonic == 'lea':
        reg = ins.reg_name(ins.operands[0].reg)
        target = ins.address + ins.size + rip_op.mem.disp
        return mov_r64_imm64(reg, target)
    return None


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()
    for _ in range(20):
        if d.read(IMG_BASE, 2) == b'MZ':
            break
        time.sleep(0.5)
    else:
        print('base check fail'); return

    info = H.pe_info(DLL)
    if 'EspStart' not in info['exports']:
        print('no EspStart'); return

    before = klog_text().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in DLL.encode('ascii') + b'\0')
    d.cmd('mapdll ' + hx, wait=None)
    base = stub_page = None
    t0 = time.time()
    while time.time() - t0 < 8:
        time.sleep(0.4)
        txt = klog_text()
        if txt.count('[mmap] mapped at') > before:
            ms = re.findall(r'\[mmap\] mapped at 0x([0-9A-Fa-f]+)', txt)
            ss = re.findall(r'\[mmap\] stub=([0-9A-Fa-f]+) tls=', txt)
            if ms and ss:
                base = int(ms[-1], 16); stub_page = int(ss[-1], 16)
                break
    if not base or not stub_page:
        print('map failed'); return
    es = base + info['exports']['EspStart']
    tgt = IMG_BASE + TGT_RVA
    print('mapped base 0x%X stub_page 0x%X espstart 0x%X' % (base, stub_page, es))

    code = d.read(tgt, 64)
    print('prologue:', code[:32].hex())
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

    tramp = bytearray()
    tramp += b'\x9C'                                  # pushfq
    tramp += b'\x48\xB8' + struct.pack('<Q', es)      # mov rax,es
    tramp += b'\xFF\xD0'                              # call rax
    tramp += b'\x9D'                                  # popfq
    for ins in insns:
        t = translate(ins)
        if t is None:
            print('unsupported insn:', ins.mnemonic, ins.op_str); return
        tramp += t
    tramp += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', tgt + total)

    if not d.write(stub_page, bytes(tramp)):
        print('write tramp fail'); return
    print('tramp len', len(tramp))

    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
    ok = d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=r'\[wpw\] wrote', timeout=4)
    print('patch cmd', ok)
    time.sleep(2)
    back = d.read(tgt, 14)
    print('patched bytes:', back.hex() if back else None)

    time.sleep(2)
    logp = r'C:\ProgramData\esp_poc_%d.log' % pid
    print('poc log exists:', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-500:])


if __name__ == '__main__':
    main()
