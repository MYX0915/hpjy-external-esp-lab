# -*- coding: utf-8 -*-
"""用栈采样候选返回地址，找 wgprojectm.exe 里直接 call 到 dxgi 区间的调用点。
校验：
  - addr-5 是 E8 rel32 且 target 落在 dxgi 区间
  - addr-6 是 FF 15 [rip+disp32] 且 [rip+disp] 解引用落在 dxgi 区间
  - addr-2/3 是 call rax / call [rax+xx]，打印以便人工核对
输入：logs/stack_scan4.out（或命令行传入地址列表）"""
import re
import struct
import sys

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
from poc_patch2 import find_pid

BASE = 0x140000000
DXGI = (0x7FFC8DB10000, 0x7FFC8DB10000 + 0x300000)


def in_dxgi(a):
    return DXGI[0] <= a < DXGI[1]


def main():
    pid = find_pid()
    print('pid', pid)
    if not pid:
        print('game not running'); return
    d = Driver()
    offs = []
    raw = open(r'E:\Users\MYX\Desktop\hpjy\logs\stack_scan4.out', 'rb').read()
    txt = raw.decode('utf-16') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8', 'replace')
    for m in re.finditer(r'game\+0x([0-9A-Fa-f]+)', txt):
        v = int(m.group(1), 16)
        if v not in offs:
            offs.append(v)
    print('candidates', len(offs))
    for off in offs:
        a = BASE + off
        b5 = d.read(a - 5, 5)
        b6 = d.read(a - 6, 6)
        b2 = d.read(a - 2, 2)
        b3 = d.read(a - 3, 3)
        hit = None
        if b5 and b5[0] == 0xE8:
            t = a + struct.unpack('<i', b5[1:5])[0]
            if in_dxgi(t):
                hit = 'E8->0x%X' % t
        if not hit and b6 and b6[:2] == b'\xFF\x15':
            ptr = a + struct.unpack('<i', b6[2:6])[0]
            p = d.read(ptr, 8)
            if p:
                t = struct.unpack('<Q', p)[0]
                hit = 'FF15 ptr slot 0x%X -> 0x%X %s' % (ptr, t, 'DXGI' if in_dxgi(t) else '')
        if hit:
            print('HIT game+0x%X  %s' % (off, hit))
        else:
            print('  game+0x%X prev5=%s prev6=%s prev2=%s' % (
                off, b5.hex() if b5 else None, b6.hex() if b6 else None, b2.hex() if b2 else None))


if __name__ == '__main__':
    main()
