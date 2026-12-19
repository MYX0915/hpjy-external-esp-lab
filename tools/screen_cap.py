# -*- coding: utf-8 -*-
r"""
屏幕截图（GDI BitBlt）—— 让调试可以"看见"画面

用途：
  · 判断角色是否被挡住、是否在结算界面
  · 之后验证 W2S：把算出来的屏幕坐标和实际画面比对
  · 全程只读屏幕，不碰游戏进程

实现要点：
  · 游戏是 D3D 渲染，GetDC(hwnd)+BitBlt 常常全黑 → 改为抓"桌面整屏"
  · 用 PrintWindow 作为备选（带 PW_RENDERFULLCONTENT）
  · 输出 PNG（用 Pillow；没有则退化为 BMP）

用法：
    python tools\screen_cap.py                    # 整屏 → logs\screen.png
    python tools\screen_cap.py --out logs\s1.png
    python tools\screen_cap.py --window 和平精英模拟器高清版   # 只抓该窗口区域
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")

user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

try:
    user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))  # PER_MONITOR_AWARE_V2
except Exception:
    pass

SRCCOPY = 0x00CC0020
DIB_RGB_COLORS = 0


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG),
                ("biPlanes", wt.WORD), ("biBitCount", wt.WORD), ("biCompression", wt.DWORD),
                ("biSizeImage", wt.DWORD), ("biXPelsPerMeter", wt.LONG),
                ("biYPelsPerMeter", wt.LONG), ("biClrUsed", wt.DWORD), ("biClrImportant", wt.DWORD)]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


def grab(x, y, w, h):
    hdc = user32.GetDC(0)
    memdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(memdc, bmp)
    gdi32.BitBlt(memdc, 0, 0, w, h, hdc, x, y, SRCCOPY)

    bi = BITMAPINFO()
    bi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bi.bmiHeader.biWidth = w
    bi.bmiHeader.biHeight = -h            # top-down
    bi.bmiHeader.biPlanes = 1
    bi.bmiHeader.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(memdc, bmp, 0, h, buf, ctypes.byref(bi), DIB_RGB_COLORS)

    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(memdc)
    user32.ReleaseDC(0, hdc)
    return buf.raw, w, h


def window_rect(title):
    hwnds = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def cb(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        n = user32.GetWindowTextLengthW(hwnd)
        if n:
            b = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, b, n + 1)
            if title.lower() in b.value.lower():
                hwnds.append(hwnd)
        return True

    user32.EnumWindows(cb, 0)
    if not hwnds:
        return None
    r = wt.RECT()
    user32.GetWindowRect(hwnds[0], ctypes.byref(r))
    return (r.left, r.top, r.right - r.left, r.bottom - r.top)


def save(raw, w, h, path):
    try:
        from PIL import Image
        img = Image.frombuffer("RGBA", (w, h), raw, "raw", "BGRA", 0, 1).convert("RGB")
        img.save(path)
        return True
    except Exception as e:
        print("[cap] Pillow 不可用（%s），退化保存 BMP" % e)
        hdr = struct.pack("<2sIHHI", b"BM", 54 + len(raw), 0, 0, 54)
        ih = struct.pack("<IiiHHIIiiII", 40, w, -h, 1, 32, 0, len(raw), 0, 0, 0, 0)
        with open(path.replace(".png", ".bmp"), "wb") as f:
            f.write(hdr + ih + raw)
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(LOGS, "screen.png"))
    ap.add_argument("--window", default=None)
    ap.add_argument("--focus", action="store_true", help="capture: focus window first")
    ap.add_argument("--printwindow", action="store_true", help="use PrintWindow (works when occluded)")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    if args.printwindow:
        sys.exit(0 if grab_window(args.window or "和平精英模拟器高清版", args.out) else 1)
    if args.window:
        r = window_rect(args.window)
        if not r:
            sys.exit("找不到窗口：%s" % args.window)
        x, y, w, h = r
    else:
        x, y = 0, 0
        w = user32.GetSystemMetrics(0)
        h = user32.GetSystemMetrics(1)

    raw, w, h = grab(x, y, w, h)
    ok = save(raw, w, h, args.out)
    print("[cap] %dx%d → %s" % (w, h, args.out if ok else args.out.replace(".png", ".bmp")))
    return 0


if __name__ == "__main__":
    sys.exit(main())

def grab_window(title, out):
    """PrintWindow 抓指定窗口（被遮挡也可）"""
    hw = find_window(title)
    if not hw:
        return False
    hwnd = hw[0][0]
    r = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    if w <= 0 or h <= 0:
        return False
    hdc = user32.GetDC(hwnd)
    memdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(memdc, bmp)
    ok = user32.PrintWindow(hwnd, memdc, 2)      # PW_RENDERFULLCONTENT
    bi = BITMAPINFO()
    bi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bi.bmiHeader.biWidth = w
    bi.bmiHeader.biHeight = -h
    bi.bmiHeader.biPlanes = 1
    bi.bmiHeader.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(memdc, bmp, 0, h, buf, ctypes.byref(bi), DIB_RGB_COLORS)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(memdc)
    user32.ReleaseDC(hwnd, hdc)
    if not ok:
        print("[cap] PrintWindow 返回失败，内容可能是黑的")
    save(buf.raw, w, h, out)
    print("[cap] PrintWindow %dx%d → %s" % (w, h, out))
    return True

if __name__ == "__main__":
    sys.exit(main())
