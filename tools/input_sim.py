# -*- coding: utf-8 -*-
r"""
输入合成：让调试流程可以全自动（不需要人工按键/转视角）

做三件事：
  1) 把游戏窗口切到前台（SendInput 只对前台窗口生效）
  2) 按/放一个键（如 W 前进）若干毫秒
  3) 相对移动鼠标若干像素（用来上下摆视角）

只用 Win32 SendInput（用户态），不写游戏内存、不做注入。

用法：
    python tools\input_sim.py focus
    python tools\input_sim.py walk --ms 1500          # 按住 W 1.5 秒
    python tools\input_sim.py look --dy -400          # 鼠标上移（抬头）
    python tools\input_sim.py look --dy 400
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import sys
import time

user32 = ctypes.WinDLL("user32", use_last_error=True)

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wt.LONG), ("dy", wt.LONG), ("mouseData", wt.DWORD),
                ("dwFlags", wt.DWORD), ("time", wt.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wt.ULONG))]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wt.WORD), ("wScan", wt.WORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(wt.ULONG))]


class INPUT(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]
    _anonymous_ = ("u",)
    _fields_ = [("type", wt.DWORD), ("u", _U)]


def find_window(keyword="UnrealWindow"):
    hwnds = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def cb(hwnd, _):
        if not user32.IsWindowVisible(hwnd):
            return True
        n = user32.GetWindowTextLengthW(hwnd)
        if n:
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            if keyword.lower() in buf.value.lower():
                hwnds.append((hwnd, buf.value))
        return True

    user32.EnumWindows(cb, 0)
    return hwnds


def focus(keyword):
    hw = find_window(keyword)
    if not hw:
        print("[input] 没找到窗口：%s" % keyword)
        return None
    hwnd, title = hw[0]
    user32.ShowWindow(hwnd, 9)          # SW_RESTORE
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.3)
    print("[input] 前台窗口：0x%X  %s" % (hwnd, title))
    return hwnd


def key(vk, up=False):
    inp = INPUT(type=INPUT_KEYBOARD)
    inp.ki = KEYBDINPUT(wVk=vk, wScan=0,
                        dwFlags=KEYEVENTF_KEYUP if up else 0,
                        time=0, dwExtraInfo=None)
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))


def mouse_move(dx, dy):
    inp = INPUT(type=INPUT_MOUSE)
    inp.mi = MOUSEINPUT(dx=dx, dy=dy, mouseData=0, dwFlags=MOUSEEVENTF_MOVE,
                        time=0, dwExtraInfo=None)
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))


def click(x, y, screen_w=None, screen_h=None):
    """绝对坐标点击（像素）"""
    sw = screen_w or user32.GetSystemMetrics(0)
    sh = screen_h or user32.GetSystemMetrics(1)
    ax = int(x * 65535 / max(1, sw - 1))
    ay = int(y * 65535 / max(1, sh - 1))
    for flags in (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                  MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTDOWN,
                  MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTUP):
        inp = INPUT(type=INPUT_MOUSE)
        inp.mi = MOUSEINPUT(dx=ax, dy=ay, mouseData=0, dwFlags=flags, time=0, dwExtraInfo=None)
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.03)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["focus", "walk", "look", "list", "click"])
    ap.add_argument("--x", type=int, default=0)
    ap.add_argument("--y", type=int, default=0)
    ap.add_argument("--ms", type=int, default=1500)
    ap.add_argument("--dy", type=int, default=0)
    ap.add_argument("--steps", type=int, default=10)
    ap.add_argument("--title", default="和平精英模拟器高清版")
    args = ap.parse_args()

    if args.cmd == "list":
        for h, t in find_window(""):
            print("0x%X  %s" % (h, t))
        return 0

    hwnd = focus(args.title)
    if not hwnd:
        return 1

    if args.cmd == "walk":
        VK_W = 0x57
        key(VK_W, up=False)
        time.sleep(args.ms / 1000.0)
        key(VK_W, up=True)
        print("[input] W 按住 %d ms" % args.ms)
        return 0

    if args.cmd == "look":
        step = args.dy // args.steps if args.steps else args.dy
        for _ in range(args.steps):
            mouse_move(0, step)
            time.sleep(0.02)
        print("[input] 鼠标竖直移动 %d 像素" % (step * args.steps))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
