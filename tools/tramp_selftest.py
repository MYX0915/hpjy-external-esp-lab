# -*- coding: utf-8 -*-
"""本地无 ACE 的 code-patch trampoline 自测：
patch 自己的 test_tramp.dll!hot 入口 -> trampoline(全保存 + call target_fn + 恢复 + 原指令 + 跳回)
验证热路径调用结果仍正确、target_fn 被调用、进程存活。"""
import ctypes
import ctypes.wintypes as wt
import struct
import sys
import threading
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
import capstone
from poc_patch2 import build_tramp

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]

DLLP = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\test_tramp.dll'
dll = ctypes.WinDLL(DLLP)
hot = dll.hot
hot.restype = ctypes.c_int
hot.argtypes = [ctypes.c_int] * 5
dll.get_hit.restype = ctypes.c_int

hot_addr = ctypes.cast(hot, ctypes.c_void_p).value
tgt_addr = ctypes.cast(dll.target_fn, ctypes.c_void_p).value
print('hot 0x%X target 0x%X' % (hot_addr, tgt_addr))
print('hot(1..5)=', hot(1, 2, 3, 4, 5), 'hit', dll.get_hit())

code = ctypes.string_at(hot_addr, 48)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
insns = []; total = 0
for ins in md.disasm(code, hot_addr):
    if total >= 14:
        break
    insns.append(ins); total += ins.size
print('overwrite %d bytes' % total)
for ins in insns:
    print('  %X %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))

page = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
tramp = build_tramp(tgt_addr, insns, hot_addr + total)
print('tramp len', len(tramp), 'page 0x%X' % page)
ctypes.memmove(page, tramp, len(tramp))

old = wt.DWORD(0)
ok = k32.VirtualProtect(hot_addr, total, 0x40, ctypes.byref(old))
patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', page)
ctypes.memmove(hot_addr, patch, 14)
print('VirtualProtect', bool(ok), 'old 0x%X' % old.value)

res = []
stop = [False]


def worker():
    while not stop[0]:
        res.append(hot(1, 2, 3, 4, 5))


th = threading.Thread(target=worker, daemon=True)
th.start()
time.sleep(1.0)
stop[0] = True
time.sleep(0.2)

bad = [r for r in res if r != 25]
print('calls', len(res), 'bad', len(bad), 'target hit', dll.get_hit())
print('sample', res[:5], 'last', res[-3:])
print('thread alive', th.is_alive(), 'process alive yes')
