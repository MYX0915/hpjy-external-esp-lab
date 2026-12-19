# -*- coding: utf-8 -*-
"""本地自测：通过"函数指针调用"进入转发桩（模拟 vtable 槽被改），
桩: 保存全部 GPR/XMM/MXCSR -> call target -> 恢复 -> 尾跳到 back_addr。
预期：target 被调用 N 次，back_addr 的返回值正确透传，进程存活。"""
import ctypes
import ctypes.wintypes as wt
import sys

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from poc_patch2 import build_tramp

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]

calls = [0]


def target_fn():
    calls[0] += 1


def back_fn():
    return 42


TARGET = ctypes.CFUNCTYPE(None)(target_fn)
BACK = ctypes.CFUNCTYPE(ctypes.c_int)(back_fn)
tptr = ctypes.cast(TARGET, ctypes.c_void_p).value
bptr = ctypes.cast(BACK, ctypes.c_void_p).value
print('target 0x%X back 0x%X' % (tptr, bptr))

page = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
stub = build_tramp(tptr, [], bptr, page + 0x800)
print('stub len', len(stub))
ctypes.memmove(page, stub, len(stub))

fn = ctypes.CFUNCTYPE(ctypes.c_int)(page)
r = fn()
print('ret', r, 'calls', calls[0])
for i in range(1000):
    r = fn()
print('after 1001 calls: ret', r, 'calls', calls[0], 'process alive: yes')
