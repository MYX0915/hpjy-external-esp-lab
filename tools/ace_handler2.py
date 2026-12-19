# -*- coding: utf-8 -*-
"""反汇编 EPT 监控页处理 0x231C0、默认分支 0x1F288，并找监控表全局指针的交叉引用。"""
import struct
import sys

import capstone

PATH = r'C:\Windows\System32\drivers\ace-game.sys'
b = open(PATH, 'rb').read()
pe = struct.unpack_from('<I', b, 0x3C)[0]
nsec = struct.unpack_from('<H', b, pe + 6)[0]
opt = pe + 24
sc = opt + struct.unpack_from('<H', b, pe + 20)[0]
secs = []
for i in range(nsec):
    o = sc + i * 40
    nm = b[o:o + 8].rstrip(b'\0').decode('ascii', 'ignore')
    vs, va, rs, pr = struct.unpack_from('<IIII', b, o + 8)
    secs.append((nm, va, vs, pr, rs))


def r2o(rva):
    for nm, va, vs, pr, rs in secs:
        if va <= rva < va + max(vs, 1):
            return pr + (rva - va)
    return None


er, esz = struct.unpack_from('<II', b, opt + 112 + 3 * 8)
pd = None
for nm, va, vs, pr, rs in secs:
    if va <= er < va + max(vs, 1):
        pd = b[pr + er - va:pr + er - va + esz]
funcs = []
for i in range(0, len(pd) - 11, 12):
    beg, end, unw = struct.unpack_from('<III', pd, i)
    if beg:
        funcs.append((beg, end))
funcs.sort()


def fend(rva):
    for be, en in funcs:
        if be <= rva < en:
            return be, en
    return None


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

for t in (0x231C0, 0x1F288):
    fe = fend(t)
    print('FUNC 0x%X -> %s' % (t, ('0x%X-0x%X' % fe) if fe else None))
    if fe:
        code = b[r2o(fe[0]):r2o(fe[1])]
        for ins in md.disasm(code, fe[0]):
            print('%X %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))

print('\n== xrefs to 0x3BA20 / 0x3BA28 ==')
for nm, va, vs, pr, rs in secs:
    if nm != '.text':
        continue
    for ins in md.disasm(b[pr:pr + vs], va):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                target = ins.address + ins.size + op.mem.disp
                if target in (0x3BA20, 0x3BA28):
                    print('  xref', hex(ins.address), ins.mnemonic, ins.op_str, '->', hex(target))
