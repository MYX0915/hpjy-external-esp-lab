# -*- coding: utf-8 -*-
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
from poc_patch2 import find_pid, klog_text


def rd(d, addr, n, tries=20):
    for _ in range(tries):
        b = d.read(addr, n)
        if b is not None and len(b) == n:
            return b
        time.sleep(0.05)
    return None


def main():
    pid = find_pid()
    d = Driver()
    n0 = klog_text().count('[inject] peb=')
    d.cmd('peb', wait=None)
    for _ in range(40):
        time.sleep(0.1)
        if klog_text().count('[inject] peb=') > n0:
            break
    t = klog_text()
    m = re.findall(r'\[inject\] peb=0x([0-9A-Fa-f]+)', t)
    peb = int(m[-1], 16)
    ldr = struct.unpack('<Q', rd(d, peb + 0x18, 8))[0]
    head = ldr + 0x10
    cur = struct.unpack('<Q', rd(d, head, 8))[0]
    out = []
    for i in range(600):
        if cur == 0 or cur == head:
            break
        nb, nl = rd(d, cur + 0x60, 8), rd(d, cur + 0x58, 2)
        if not nb or not nl:
            print('stop', i); break
        nm = rd(d, struct.unpack('<Q', nb)[0], struct.unpack('<H', nl)[0])
        b = rd(d, cur + 0x30, 8)
        if nm is None or b is None or len(b) < 8:
            print('stop b', i); break
        out.append((struct.unpack('<Q', b)[0], nm.decode('utf-16', 'ignore')))
        cur = struct.unpack('<Q', rd(d, cur, 8))[0]
    out.sort()
    with open(r'E:\Users\MYX\Desktop\hpjy\logs\game_modules.txt', 'w', encoding='utf-8') as f:
        for b, n in out:
            f.write('%016X %s\n' % (b, n))
    print('modules', len(out))


if __name__ == '__main__':
    main()
