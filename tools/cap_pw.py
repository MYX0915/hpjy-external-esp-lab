# -*- coding: utf-8 -*-
r"""
PrintWindow 截图（窗口被遮挡也能抓）——独立脚本，避免与 screen_cap 的入口冲突

用法：
    python tools\cap_pw.py                     # 抓游戏窗口 → logs\game_pw.png
    python tools\cap_pw.py --out logs\x.png
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")

user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
DIB_RGB_COLORS = 0


class BIH(ctypes.Structure):
    _fields_ = [("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG),
                ("biPlanes", wt.WORD), ("biBitCount", wt.WORD), ("biCompression", wt.DWORD),
                ("biSizeImage", wt.DWORD), ("biXPelsPerMeter", wt.LONG),
                ("biYPelsPerMeter", wt.LONG), ("biClrUsed", wt.DWORD), ("biClrImportant", wt.DWORD)]


class BI(ctypes.Structure):
    _fields_ = [("bmiHeader", BIH), ("bmiColors", wt.DWORD * 3)]


def find(title):
    hits = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def cb(hwnd, _):
        n = user32.GetWindowTextLengthW(hwnd)
        if n:
            b = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, b, n + 1)
            if title.lower() in b.value.lower():
                hits.append((hwnd, b.value))
        return True

    user32.EnumWindows(cb, 0)
    return hits


def cap(hwnd, out):
    r = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    if w <= 0 or h <= 0:
        return False
    hdc = user32.GetDC(hwnd)
    mem = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
    gdi32.SelectObject(mem, bmp)
    ok = user32.PrintWindow(hwnd, mem, 2)
    bi = BI()
    bi.bmiHeader.biSize = ctypes.sizeof(BIH)
    bi.bmiHeader.biWidth = w
    bi.bmiHeader.biHeight = -h
    bi.bmiHeader.biPlanes = 1
    bi.bmiHeader.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(bi), DIB_RGB_COLORS)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem)
    user32.ReleaseDC(hwnd, hdc)
    try:
        from PIL import Image
        img = Image.frombuffer("RGBA", (w, h), buf.raw, "raw", "BGRA", 0, 1).convert("RGB")
        img.save(out)
    except Exception as e:
        print("[pw] Pillow 失败 %s" % e)
        return False
    # 判断是否全黑（PrintWindow 对某些 D3D 窗口会返回黑屏）
    try:
        from PIL import Image
        im = Image.open(out)
        px = im.resize((32, 18)).getdata()
        lum = sum(sum(p) for p in px) / (len(px) * 3)
    except Exception:
        lum = -1
    print("[pw] %dx%d → %s  ok=%s  平均亮度=%.1f" % (w, h, out, ok, lum))
    return ok and lum > 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", default="和平精英模拟器高清版")
    ap.add_argument("--out", default=os.path.join(LOGS, "game_pw.png"))
    args = ap.parse_args()
    hits = find(args.title)
    if not hits:
        print("[pw] 找不到窗口：%s" % args.title)
        return 1
    print("[pw] 窗口 0x%X %s" % (hits[0][0], hits[0][1]))
    for _ in range(3):
        if cap(hits[0][0], args.out):
            return 0
        time.sleep(0.3)
    return 1


if __name__ == "__main__":
    sys.exit(main())
