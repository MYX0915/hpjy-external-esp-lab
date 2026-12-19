# -*- coding: utf-8 -*-
"""导出 ace-game.sys 的 VMX 指令 RVA + 按 .pdata 归组 + VMCS 关键常量引用。
用法: python ace_vmx_export.py <sys> <out.txt>"""
import bisect
import struct
import sys

import capstone

VMX_MN = {'vmread', 'vmwrite', 'vmxon', 'vmclear', 'vmptrld', 'vmptrst',
          'vmlaunch', 'vmresume', 'vmcall', 'vmfunc', 'invept', 'invvpid'}
KEY_IMM = {0x4020: 'ExitReason', 0x2011: 'EPTP', 0x201C: 'GuestCR3', 0x201D: 'HostCR3',
           0x201A: 'EPTP-full', 0x4002: 'CPU0-BASED', 0x8000: 'CR0', 0x6800: 'CR4',
           0x2800: 'CR0', 0x2802: 'CR4'}


def pe_info(b):
    pe = struct.unpack_from('<I', b, 0x3C)[0]
    nsec = struct.unpack_from('<H', b, pe + 6)[0]
    opt = pe + 24
    optsz = struct.unpack_from('<H', b, pe + 20)[0]
    sc = opt + optsz
    secs = []
    for i in range(nsec):
        o = sc + i * 40
        nm = b[o:o + 8].rstrip(b'\0').decode('ascii', 'ignore')
        vs, va, rs, pr = struct.unpack_from('<IIII', b, o + 8)
        ch = struct.unpack_from('<I', b, o + 36)[0]
        secs.append((nm, va, vs, pr, rs, ch))
    return opt, secs


def pdata(b, opt, secs):
    er, esz = struct.unpack_from('<II', b, opt + 112 + 3 * 8)
    if not er or not esz:
        return []
    for nm, va, vs, pr, rs, ch in secs:
        if va <= er < va + max(vs, 1):
            raw = b[pr + er - va: pr + er - va + esz]
            break
    else:
        return []
    out = []
    for i in range(0, len(raw) - 11, 12):
        beg, end, unw = struct.unpack_from('<III', raw, i)
        if beg and end > beg:
            out.append((beg, end))
    out.sort()
    return out


def main():
    path, outp = sys.argv[1], sys.argv[2]
    b = open(path, 'rb').read()
    opt, secs = pe_info(b)
    funcs = pdata(b, opt, secs)
    fbeg = [f[0] for f in funcs]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    hits = []       # (rva, mnem, opstr)
    keyhits = []    # (rva, imm, name, mnem)
    consumed = {}
    for nm, va, vs, pr, rs, ch in secs:
        if not (ch & 0x20000000):
            continue
        size = vs
        code = b[pr:pr + size]
        n = 0
        for ins in md.disasm(code, va):
            n += ins.size
            if ins.mnemonic in VMX_MN or ins.mnemonic.startswith(('invept', 'invvpid')):
                hits.append((ins.address, ins.mnemonic, ins.op_str))
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_IMM and op.imm in KEY_IMM:
                    keyhits.append((ins.address, op.imm, KEY_IMM[op.imm], ins.mnemonic + ' ' + ins.op_str))
        consumed[nm] = (n, size)

    def func_of(rva):
        i = bisect.bisect_right(fbeg, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            return funcs[i]
        return None

    groups = {}
    for rva, m, op in hits:
        f = func_of(rva)
        groups.setdefault(f, []).append((rva, m, op))

    lines = []
    lines.append('== consumed per exec section ==')
    for k, v in consumed.items():
        lines.append(' %s %s / %s' % (k, hex(v[0]), hex(v[1])))
    lines.append('\n== VMX hits total %d in %d functions ==' % (len(hits), len(groups)))
    for f, hs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        cnt = {}
        for _, m, _ in hs:
            cnt[m] = cnt.get(m, 0) + 1
        fn = ('0x%X-0x%X' % f) if f else 'orphan'
        lines.append('\nFUNC %s hits %d %s' % (fn, len(hs), cnt))
        for rva, m, op in hs[:200]:
            lines.append('  0x%X %-10s %s' % (rva, m, op))
    lines.append('\n== key immediate hits (%d) ==' % len(keyhits))
    for rva, imm, nm, s in keyhits[:400]:
        f = func_of(rva)
        lines.append('  0x%X in %s  imm=0x%X (%s)  %s' % (
            rva, ('0x%X-0x%X' % f) if f else 'orphan', imm, nm, s))
    open(outp, 'w', encoding='utf-8').write('\n'.join(lines))
    print('written', outp, 'lines', len(lines), 'hits', len(hits), 'keyhits', len(keyhits))
    print('consumed', consumed)


if __name__ == '__main__':
    main()
