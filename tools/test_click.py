# -*- coding: utf-8 -*-
"""测试 DComp 窗口点击穿透: WindowFromPoint 对比 当前 / 加 LAYERED+TRANSPARENT"""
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
u32.WindowFromPoint.restype = wt.HWND
u32.WindowFromPoint.argtypes = [wt.POINT]
u32.GetWindowLongW.restype = ctypes.c_long
u32.GetWindowLongW.argtypes = [c_void_p, ctypes.c_int]

wc = O.WNDCLASSEXW()
wc.cbSize = sizeof(wc)
wc.style = 3
wproc = O.WNDPROC(lambda h, m, w, l: (-1 if m == 0x84 else u32.DefWindowProcW(h, m, w, l)))
wc.lpfnWndProc = wproc
wc.hInstance = k32.GetModuleHandleW(None)
wc.lpszClassName = "DxClickTest"
u32.RegisterClassExW(byref(wc))
ex = 0x00200000 | 0x8 | 0x20 | 0x80 | 0x08000000
hwnd = u32.CreateWindowExW(ex, "DxClickTest", "esp", 0x90000000, 100, 100, 800, 600,
                           None, None, wc.hInstance, None)
u32.ShowWindow(hwnd, 4)
dx = O.DxOverlay(hwnd, 800, 600)
R = O.Renderer(); R.ensure(800, 600)
R.clear(); R.fillrect(60, 60, 220, 120, O.RED)
dx.present(R.img)
time.sleep(0.5)

pt = wt.POINT(400, 300)
print("hwnd", hwnd)
print("exstyle before", hex(u32.GetWindowLongW(hwnd, -20)))
print("WindowFromPoint before", u32.WindowFromPoint(pt))

# 尝试加 LAYERED + TRANSPARENT
EXSTYLE = -20
GWL = u32.GetWindowLongW(hwnd, EXSTYLE)
u32.SetWindowLongW.argtypes = [c_void_p, ctypes.c_int, ctypes.c_long]
u32.SetWindowLongW.restype = ctypes.c_long
u32.SetWindowLongW(hwnd, EXSTYLE, GWL | 0x80000 | 0x20)
u32.SetLayeredWindowAttributes.argtypes = [c_void_p, wt.DWORD, ctypes.c_ubyte, wt.DWORD]
u32.SetLayeredWindowAttributes(hwnd, 0, 255, 2)
time.sleep(0.5)
print("exstyle after", hex(u32.GetWindowLongW(hwnd, EXSTYLE)))
print("WindowFromPoint after", u32.WindowFromPoint(pt))
try:
    dx.present(R.img)
    print("present after style ok")
except Exception as e:
    print("present after style err", e)
time.sleep(0.5)
from PIL import ImageGrab
im = ImageGrab.grab()
im.save(r"logs\dx_click_test.png")
print("red at 200,150:", im.getpixel((200, 150)))
time.sleep(2)
