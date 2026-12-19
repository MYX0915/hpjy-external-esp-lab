# -*- coding: utf-8 -*-
"""静态扫描 ACE 内核驱动的 VMX 指令，按 .pdata 函数归组。
用法: python ace_vmx_scan.py <sys路径> [out.txt]
"""
import bisect
import struct
import sys

import capstone

VMX_MN = {
    'vmread', 'vmwrite', 'vmxon', 'vmclear', 'vmptrld', 'vmptrst',
    'vmlaunch', 'vmresume', 'vmcall', 'vmfunc', 'invept', 'invvpid',
    'vmfunc',
}


def parse_sections(b):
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
        secs.append((nm, va, vs, pr, rs))
    return pe, opt, secs


def parse_pdata(b, opt, secs):
    """返回排序后的 (begin,end) 列表（RVA）。"""
    # Exception directory = data dir index 3
    er, esz = struct.unpack_from('<II', b, opt + 112 + 3 * 8)
    if not er or not esz:
        return []
    for nm, va, vs, pr, rs in secs:
        if va <= er < va + max(vs, 1):
            off = pr + (er - va)
            raw = b[off:off + esz]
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
    path = sys.argv[1]
    b = open(path, 'rb').read()
    pe, opt, secs = parse_sections(b)
    print('file', path, 'size', len(b))
    for nm, va, vs, pr, rs in secs:
        print('  sec %-8s va=0x%X vs=0x%X raw=0x%X' % (nm, va, vs, pr))
    funcs = parse_pdata(b, opt, secs)
    print('pdata funcs', len(funcs))
    fbeg = [f[0] for f in funcs]

    # VMX 指令
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    hits = []  # (rva, mnemonic, opstr, bytes)
    bad = 0
    for nm, va, vs, pr, rs in secs:
        if nm != '.text' and not nm.startswith('.text'):
            continue
        size = min(vs, rs) if rs else vs
        code = b[pr:pr + size]
        n = 0
        for ins in md.disasm(code, va):
            n += ins.size
            m = ins.mnemonic
            if m in VMX_MN or (m.startswith('invept')) or (m.startswith('invvpid')):
                hits.append((ins.address, m, ins.op_str, bytes(ins.bytes)))
            # also cr access
            if m == 'mov' and ins.op_str.startswith(('cr', 'dr')):
                hits.append((ins.address, 'mov-' + ins.op_str.split(',')[0].strip(), ins.op_str, bytes(ins.bytes)))
        print('  disasm %s: consumed 0x%X / 0x%X, hits so far %d' % (nm, n, size, len(hits)))

    print('total hits', len(hits))
    # 按函数分组
    groups = {}
    orphan = []
    for rva, m, op, by in hits:
        i = bisect.bisect_right(fbeg, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            groups.setdefault(funcs[i], []).append((rva, m, op, by))
        else:
            orphan.append((rva, m, op, by))

    print('\n== functions with VMX/CR hits ==')
    for (beg, end), hs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        cnt = {}
        for _, m, op, _ in hs:
            cnt[m] = cnt.get(m, 0) + 1
        print('\nfunc 0x%X-0x%X size 0x%X hits %d %s' % (beg, end, end - beg, len(hs), cnt))
        for rva, m, op, by in hs[:40]:
            print('   +0x%X  %-10s %s' % (rva - beg, m, op))
        if len(hs) > 40:
            print('   ... %d more' % (len(hs) - 40))
    if orphan:
        print('\norphan hits', len(orphan))
        for rva, m, op, by in orphan[:30]:
            print('   0x%X %-10s %s' % (rva, m, op))
    print('\nVMX-only functions (no CR hits) done')


if __name__ == '__main__':
    main()
