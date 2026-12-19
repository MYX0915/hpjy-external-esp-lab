# -*- coding: utf-8 -*-
"""给 user32!PeekMessageW 入口 patch 一个"只写内存标记"的 trampoline，
不调用任何东西（不需要 DLL），验证该函数是否真的会被游戏调用、patch 是否还在。"""
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
import capstone
from poc_patch2 import find_pid, klog_text, mod_base, export_addr


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()

    ub = mod_base(d, 'user32.dll')
    tgt = export_addr(d, ub, 'PeekMessageW') if ub else 0
    print('user32', hex(ub) if ub else ub, 'peek', hex(tgt) if tgt else tgt)
    if not tgt:
        print('no PeekMessageW'); return
    code = d.read(tgt, 48)
    print('prologue', code[:16].hex())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, tgt):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    print('overwrite', total, 'bytes')
    if total < 14:
        return

    # 找一块可写的私有内存做标记：用 0x200000 附近容易撞? 改用 driver 的 valloc 在低地址申请
    # 简化：直接用对 user32 .data 不现实，改用 valloc
    t0 = klog_text()
    n0 = t0.count('[valloc] base=')
    d.cmd('valloc 10000000 1000', wait=None)
    mark = 0
    for _ in range(30):
        time.sleep(0.2)
        txt = klog_text()
        if txt.count('[valloc] base=') > n0:
            import re
            mark = int(re.findall(r'\[valloc\] base=([0-9A-Fa-f]+)', txt)[-1], 16)
            break
    if not mark:
        print('valloc fail'); return
    print('marker page 0x%X' % mark)
    # 初始化 marker 为 0（valloc 返回零页）
    code_page = mark + 0x1000
    # 用 valloc 再申请一页放 trampoline
    n0 = klog_text().count('[valloc] base=')
    d.cmd('valloc 10100000 1000', wait=None)
    tr = 0
    for _ in range(30):
        time.sleep(0.2)
        txt = klog_text()
        if txt.count('[valloc] base=') > n0:
            import re
            tr = int(re.findall(r'\[valloc\] base=([0-9A-Fa-f]+)', txt)[-1], 16)
            break
    print('tramp page 0x%X' % tr)

    # 极简 trampoline: 全部寄存器保存/恢复 + 写标记 + 原指令 + 跳回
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
    b += b'\x48\xB8' + struct.pack('<Q', mark + 0x800)
    b += b'\x0F\xAE\x18'
    b += b'\x48\x83\xEC\x20'
    b += b'\x48\xB8' + struct.pack('<Q', mark)
    b += b'\xFF\x00'                       # inc dword [rax]
    b += b'\x48\x83\xC4\x20'
    b += b'\x48\xB8' + struct.pack('<Q', mark + 0x800)
    b += b'\x0F\xAE\x10'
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
        b += bytes(ins.bytes)
    b += b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', tgt + total)

    chunks = [b[i:i + 64] for i in range(0, len(b), 64)]
    n0 = klog_text().count('[wpw] wrote')
    for i, ch in enumerate(chunks):
        d.cmd('wpw %X %s' % (tr + i * 64, ch.hex()), wait=None)
    for _ in range(40):
        if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
            break
        time.sleep(0.1)
    print('tramp len', len(b), 'chunks', len(chunks))

    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', tr)
    d.cmd('wpw %X %s' % (tgt, patch.hex()), wait=None)
    time.sleep(3)
    cnt = d.read(mark, 4)
    print('marker count', struct.unpack('<i', cnt)[0] if cnt else None)
    print('peek bytes', (d.read(tgt, 14) or b'').hex())


if __name__ == '__main__':
    main()
