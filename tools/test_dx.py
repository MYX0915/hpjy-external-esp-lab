# -*- coding: utf-8 -*-
"""独立测试 D3D11 + DirectComposition 窗口（不碰驱动）"""
import ctypes
import ctypes.wintypes as wt
import sys
import time
from ctypes import byref, sizeof, c_void_p

sys.path.insert(0, r"E:\Users\MYX\Desktop\hpjy\tools")
import overlay_dx as O

u32 = O.user32
k32 = O.kernel32
u32.CreateWindowExW.restype = wt.HWND
u32.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                c_void_p, c_void_p, c_void_p, c_void_p]
u32.DefWindowProcW.restype = O.LRESULT
u32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
k32.GetModuleHandleW.restype = c_void_p
k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
u32.RegisterClassExW.argtypes = [c_void_p]
u32.ShowWindow.argtypes = [c_void_p, ctypes.c_int]

wc = O.WNDCLASSEXW()
wc.cbSize = sizeof(wc)
wc.style = 3
wproc = O.WNDPROC(lambda h, m, w, l: u32.DefWindowProcW(h, m, w, l))
wc.lpfnWndProc = wproc
wc.hInstance = k32.GetModuleHandleW(None)
wc.lpszClassName = "DxEspOverlayTest"
u32.RegisterClassExW(byref(wc))
ex = 0x00200000 | 0x8 | 0x20 | 0x80 | 0x08000000
hwnd = u32.CreateWindowExW(ex, "DxEspOverlayTest", "esp", 0x10000000, 100, 100, 800, 600,
                           None, None, wc.hInstance, None)
print("hwnd", hwnd, "err", ctypes.get_last_error())
if not hwnd:
    sys.exit(1)
u32.ShowWindow(hwnd, 4)
dx = O.DxOverlay(hwnd, 800, 600)
print("DxOverlay created, size", dx.size)
R = O.Renderer()
R.ensure(800, 600)
R.clear()
R.circle(400, 300, 150, O.GRAY)
R.fillrect(60, 60, 220, 120, O.RED)
R.framerect(300, 200, 500, 320, O.WHITE)
R.text(400, 400, "测试ABC 123", O.WHITE, 24)
dx.present(R.img)
print("present ok")
time.sleep(3)
print("done")
