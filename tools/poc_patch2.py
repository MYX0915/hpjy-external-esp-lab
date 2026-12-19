# -*- coding: utf-8 -*-
"""代码 patch POC v4：patch user32!PeekMessageW（游戏消息循环每帧必调）。
trampoline: 完整保存 GPR+XMM+MXCSR -> call EspStart -> 恢复 -> 执行被覆盖原指令 -> 绝对 jmp 回 func+N"""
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


def mod_base(d, name):
    n0 = klog_text().count('[inject] peb=')
    d.cmd('peb', wait=None)
    for _ in range(30):
        time.sleep(0.1)
        if klog_text().count('[inject] peb=') > n0:
            break
    t = klog_text()
    m = re.findall(r'\[inject\] peb=0x([0-9A-Fa-f]+)', t)
    peb = int(m[-1], 16)
    for attempt in range(6):
        try:
            ldr_b = d.read(peb + 0x18, 8)
            if not ldr_b:
                time.sleep(0.3); continue
            ldr = struct.unpack('<Q', ldr_b)[0]
            head = ldr + 0x10
            cur_b = d.read(head, 8)
            if not cur_b:
                time.sleep(0.3); continue
            cur = struct.unpack('<Q', cur_b)[0]
            ok = True
            for i in range(600):
                if cur == 0 or cur == head:
                    break
                nb, nl = d.read(cur + 0x60, 8), d.read(cur + 0x58, 2)
                if not nb or not nl:
                    ok = False; break
                nm_b = d.read(struct.unpack('<Q', nb)[0], struct.unpack('<H', nl)[0])
                if nm_b is None:
                    ok = False; break
                nm = nm_b.decode('utf-16', 'ignore')
                if nm.lower() == name.lower():
                    b = d.read(cur + 0x30, 8)
                    if b:
                        return struct.unpack('<Q', b)[0]
                    ok = False; break
                cb = d.read(cur, 8)
                if not cb:
                    ok = False; break
                cur = struct.unpack('<Q', cb)[0]
            if ok:
                return 0
        except Exception:
            pass
        time.sleep(0.3)
    return 0


def export_addr(d, base, name):
    def rd(addr, n):
        for _ in range(6):
            b = d.read(addr, n)
            if b is not None and len(b) >= n:
                return b
            time.sleep(0.1)
        return None
    e_b = rd(base + 0x3C, 4)
    if e_b is None:
        return 0
    e = struct.unpack('<I', e_b)[0]
    opt = base + e + 24
    er = rd(opt + 112, 4)
    if er is None:
        return 0
    expRva = struct.unpack('<I', er)[0]
    exp = base + expRva
    nb0 = rd(exp + 0x18, 4)
    fb0 = rd(exp + 0x1C, 4)
    ns0 = rd(exp + 0x20, 4)
    od0 = rd(exp + 0x24, 4)
    if nb0 is None or fb0 is None or ns0 is None or od0 is None:
        return 0
    num = struct.unpack('<I', nb0)[0]
    funcs = struct.unpack('<I', fb0)[0]
    names = struct.unpack('<I', ns0)[0]
    ords = struct.unpack('<I', od0)[0]
    data = rd(base + names, num * 4)
    if data is None:
        return 0
    for i in range(num):
        nr = struct.unpack_from('<I', data, i * 4)[0]
        nb = rd(base + nr, 48)
        if nb is None:
            continue
        nm = nb.split(b'\0')[0].decode('ascii', 'ignore')
        if nm == name:
            ob = rd(base + ords + i * 2, 2)
            if ob is None:
                continue
            o = struct.unpack('<H', ob)[0]
            fb = rd(base + funcs + o * 4, 4)
            if fb is None:
                continue
            fr = struct.unpack('<I', fb)[0]
            return base + fr
    return 0


def build_tramp(es, insns, back_addr, mxcsr_addr=0):
    b = bytearray()
    b += b'\x9C'                       # pushfq
    for op in (0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57):
        b.append(op)                   # push rax rcx rdx rbx rbp rsi rdi
    for op in range(0x50, 0x58):
        b += bytes([0x41, op])         # push r8..r15
    b += b'\x48\x89\xE5'               # mov rbp,rsp
    b += b'\x48\x83\xE4\xF0'           # and rsp,-16
    b += b'\x48\x81\xEC\x20\x01\x00\x00'  # sub rsp,0x120
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x11' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    if mxcsr_addr:
        b += b'\x48\xB8' + struct.pack('<Q', mxcsr_addr)   # mov rax,&mxcsr
        b += b'\x0F\xAE\x18'                               # stmxcsr [rax]
    else:
        b += b'\x0F\xAE\x9C\x24' + struct.pack('<i', 0x100)   # stmxcsr [rsp+0x100]
    b += b'\x48\x83\xEC\x20'           # shadow
    b += b'\x48\xB8' + struct.pack('<Q', es)  # mov rax,es
    b += b'\xFF\xD0'                   # call rax
    b += b'\x48\x83\xC4\x20'
    if mxcsr_addr:
        b += b'\x48\xB8' + struct.pack('<Q', mxcsr_addr)
        b += b'\x0F\xAE\x10'                               # ldmxcsr [rax]
    else:
        b += b'\x0F\xAE\x94\x24' + struct.pack('<i', 0x100)   # ldmxcsr
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x10' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    b += b'\x48\x89\xEC'               # mov rsp,rbp
    for op in range(0x5F, 0x57, -1):
        b += bytes([0x41, op])
    for op in (0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58):
        b.append(op)
    b += b'\x9D'                       # popfq
    for ins in insns:
        # 原指令：仅支持非 RIP 相对、非相对跳转的指令
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                return None
            if op.type == capstone.x86.X86_OP_IMM and (ins.mnemonic in ('call', 'jmp') or ins.mnemonic.startswith('j')):
                return None
        b += bytes(ins.bytes)
    b += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', back_addr)
    return bytes(b)


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()

    info = H.pe_info(DLL)
    es0 = info['exports'].get('EspStart')
    if not es0:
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
    es = base + es0
    print('mapped 0x%X stub_page 0x%X es 0x%X' % (base, stub_page, es))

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
    if not d.write(stub_page, tramp):
        print('write tramp fail'); return
    print('tramp len', len(tramp))

    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
    ok = d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=r'\[wpw\] wrote', timeout=4)
    print('patch cmd', ok)
    time.sleep(1.5)
    back = d.read(tgt, 14)
    print('patched bytes:', back.hex() if back else None)

    time.sleep(2)
    logp = r'C:\ProgramData\esp_poc_%d.log' % pid
    print('poc log exists:', os.path.exists(logp))
    if os.path.exists(logp):
        print(open(logp, 'r', errors='replace').read()[-500:])


if __name__ == '__main__':
    main()
