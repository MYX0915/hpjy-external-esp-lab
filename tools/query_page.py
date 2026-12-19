# -*- coding: utf-8 -*-
import ctypes
import ctypes.wintypes as wt
import sys

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from poc_patch2 import find_pid

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.CloseHandle.argtypes = [wt.HANDLE]


class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD), ('align1', wt.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD), ('align2', wt.DWORD)]


pid = find_pid()
print('pid', pid)
h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
print('handle', h)
for addr in (0x7FFC8DB1B3E0, 0x7FFC8DB181F0):
    m = MBI()
    r = k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(m), ctypes.sizeof(m))
    print(hex(addr), 'ret', r, 'base', hex(m.BaseAddress or 0), 'size', hex(m.RegionSize),
          'state', hex(m.State), 'protect', hex(m.Protect), 'type', hex(m.Type))
k32.CloseHandle(h)
