# -*- coding: utf-8 -*-
"""方案2 overlay: D3D11 flip-model swapchain + DirectComposition 透明窗口 + PIL 2D 绘制

数据采集与 GDI 版一致（overlay_esp.Esp + relocate），只把绘制/呈现换成
DXGI + DComp，避开 GDI UpdateLayeredWindow 每帧整屏 DIB 合成。
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import math
import os
import queue
import sys
import threading
import time
import uuid
from ctypes import (c_void_p, c_uint, c_int, c_long, c_uint32, c_uint16, c_ubyte,
                    c_float, POINTER, byref, Structure, sizeof, c_char_p)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))

from overlay_esp import Esp, project, SKEL_LINKS, game_client_origin, ASPECT, GAME_TITLE  # noqa: E402
from PIL import Image, ImageDraw, ImageFont  # noqa: E402

d3d11 = ctypes.WinDLL("d3d11")
dcomp = ctypes.WinDLL("dcomp")
user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class WNDCLASSEXW(Structure):
    _fields_ = [("cbSize", wt.UINT), ("style", wt.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", c_void_p), ("hIcon", c_void_p),
                ("hCursor", c_void_p), ("hbrBackground", c_void_p),
                ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
                ("hIconSm", c_void_p)]


class GUID(Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16),
                ("Data4", c_ubyte * 8)]


def _guid(s):
    u = uuid.UUID(s)
    return GUID(u.time_low, u.time_mid, u.time_hi_version, (c_ubyte * 8)(*u.bytes[8:]))


IID_ID3D11Texture2D = _guid("6f15aaf2-d208-4e89-9ab4-489535d34f9c")
IID_IDXGIDevice = _guid("54ec77fa-1377-44e6-8c32-88fd5f44c84c")
IID_IDXGIFactory2 = _guid("50c83a1c-e072-4c48-87b0-3630fa36a6d0")
IID_IDCompositionDevice = _guid("c37ea93a-e7aa-450d-b16f-9746cb0407f3")


def _com(ptr, idx, restype, *argtypes):
    vtbl = ctypes.cast(ptr, POINTER(POINTER(c_void_p))).contents
    addr = ctypes.cast(vtbl[idx], c_void_p).value
    proto = ctypes.WINFUNCTYPE(restype, c_void_p, *argtypes)
    return proto(addr)


def _qi(ptr, g):
    out = c_void_p()
    hr = _com(ptr, 0, c_long, POINTER(GUID), POINTER(c_void_p))(ptr, byref(g), byref(out))
    return hr, out


class DXGI_SAMPLE_DESC(Structure):
    _fields_ = [("Count", c_uint), ("Quality", c_uint)]


class DXGI_SWAP_CHAIN_DESC1(Structure):
    _fields_ = [("Width", c_uint), ("Height", c_uint), ("Format", c_uint), ("Stereo", c_int),
                ("SampleDesc", DXGI_SAMPLE_DESC), ("BufferUsage", c_uint),
                ("BufferCount", c_uint), ("Scaling", c_uint), ("SwapEffect", c_uint),
                ("AlphaMode", c_uint), ("Flags", c_uint)]


class DxOverlay:
    def __init__(self, hwnd, w=640, h=480):
        self.hwnd = hwnd
        self.device = c_void_p()
        self.ctx = c_void_p()
        self.fl = c_uint()
        hr = d3d11.D3D11CreateDevice(None, 1, None, 0, None, 0, 7,
                                     byref(self.device), byref(self.fl), byref(self.ctx))
        if hr != 0:
            raise RuntimeError("D3D11CreateDevice hr=0x%08X" % (hr & 0xFFFFFFFF))
        hr, self.dxgidev = _qi(self.device, IID_IDXGIDevice)
        if hr != 0:
            raise RuntimeError("QI IDXGIDevice hr=0x%08X" % (hr & 0xFFFFFFFF))
        adapter = c_void_p()
        hr = _com(self.dxgidev, 7, c_long, POINTER(c_void_p))(self.dxgidev, byref(adapter))
        factory = c_void_p()
        hr = _com(adapter, 6, c_long, POINTER(GUID), POINTER(c_void_p))(
            adapter, byref(IID_IDXGIFactory2), byref(factory))
        if hr != 0:
            raise RuntimeError("QI IDXGIFactory2 hr=0x%08X" % (hr & 0xFFFFFFFF))
        self.factory = factory
        self.comp = c_void_p()
        dcomp.DCompositionCreateDevice.argtypes = [c_void_p, POINTER(GUID), POINTER(c_void_p)]
        hr = dcomp.DCompositionCreateDevice(self.dxgidev, byref(IID_IDCompositionDevice), byref(self.comp))
        if hr != 0:
            raise RuntimeError("DCompositionCreateDevice hr=0x%08X" % (hr & 0xFFFFFFFF))
        self.target = c_void_p()
        hr = _com(self.comp, 6, c_long, c_void_p, c_int, POINTER(c_void_p))(
            self.comp, hwnd, 1, byref(self.target))
        if hr != 0:
            raise RuntimeError("CreateTargetForHwnd hr=0x%08X" % (hr & 0xFFFFFFFF))
        self.visual = c_void_p()
        hr = _com(self.comp, 7, c_long, POINTER(c_void_p))(self.comp, byref(self.visual))
        if hr != 0:
            raise RuntimeError("CreateVisual hr=0x%08X" % (hr & 0xFFFFFFFF))
        hr = _com(self.target, 3, c_long, c_void_p)(self.target, self.visual)
        if hr != 0:
            raise RuntimeError("SetRoot hr=0x%08X" % (hr & 0xFFFFFFFF))
        self.sc = None
        self.size = (0, 0)
        self.ensure(w, h)

    def ensure(self, w, h):
        w = int(w)
        h = int(h)
        if self.sc and self.size == (w, h):
            return
        desc = DXGI_SWAP_CHAIN_DESC1()
        desc.Width = w
        desc.Height = h
        desc.Format = 28          # DXGI_FORMAT_R8G8B8A8_UNORM
        desc.Stereo = 0
        desc.SampleDesc.Count = 1
        desc.SampleDesc.Quality = 0
        desc.BufferUsage = 0x20   # DXGI_USAGE_RENDER_TARGET_OUTPUT
        desc.BufferCount = 2
        desc.Scaling = 0
        desc.SwapEffect = 4       # DXGI_SWAP_EFFECT_FLIP_DISCARD
        desc.AlphaMode = 1        # PREMULTIPLIED
        desc.Flags = 0
        sc = c_void_p()
        hr = _com(self.factory, 24, c_long, c_void_p, POINTER(DXGI_SWAP_CHAIN_DESC1),
                  c_void_p, POINTER(c_void_p))(self.factory, self.device, byref(desc), None, byref(sc))
        if hr != 0:
            raise RuntimeError("CreateSwapChainForComposition hr=0x%08X" % (hr & 0xFFFFFFFF))
        self.sc = sc
        hr = _com(self.visual, 15, c_long, c_void_p)(self.visual, sc)
        if hr != 0:
            print("SetContent hr=0x%08X" % (hr & 0xFFFFFFFF), flush=True)
        hr = _com(self.comp, 3, c_long)(self.comp)
        self.size = (w, h)

    def present(self, img):
        data = img.convert("RGBa").tobytes()
        w, h = img.size
        buf = c_void_p()
        hr = _com(self.sc, 9, c_long, c_uint, POINTER(GUID), POINTER(c_void_p))(
            self.sc, 0, byref(IID_ID3D11Texture2D), byref(buf))
        if hr == 0 and buf:
            _com(self.ctx, 48, c_long, c_void_p, c_uint, c_void_p, c_char_p, c_uint, c_uint)(
                self.ctx, buf, 0, None, data, w * 4, 0)
            _com(buf, 2, c_uint)(buf)
        _com(self.sc, 8, c_long, c_uint, c_uint)(self.sc, 0, 0)


def _col(c):
    return (c & 0xFF, (c >> 8) & 0xFF, (c >> 16) & 0xFF, 255)


class Renderer:
    def __init__(self):
        self.img = Image.new("RGBA", (1, 1), (0, 0, 0, 0))
        self.dr = ImageDraw.Draw(self.img)
        self.size = (1, 1)
        self._fonts = {}
        self._col = (255, 255, 255, 255)
        self._w = 1

    def ensure(self, w, h):
        if self.size != (w, h):
            self.img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
            self.dr = ImageDraw.Draw(self.img)
            self.size = (w, h)

    def clear(self):
        self.dr.rectangle([0, 0, self.size[0], self.size[1]], fill=(0, 0, 0, 0))

    def font(self, size):
        f = self._fonts.get(size)
        if f is None:
            f = ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", size)
            self._fonts[size] = f
        return f

    def pset(self, col, width=1):
        self._col = _col(col)
        self._w = width

    def ln(self, x1, y1, x2, y2):
        self.dr.line([(x1, y1), (x2, y2)], fill=self._col, width=max(1, int(self._w)))

    def circle(self, cx, cy, r, col):
        self.dr.ellipse([cx - r, cy - r, cx + r, cy + r], outline=_col(col), width=1)

    def fillrect(self, l, t, r, b, col):
        self.dr.rectangle([l, t, r, b], fill=_col(col))

    def framerect(self, l, t, r, b, col):
        self.dr.rectangle([l, t, r, b], outline=_col(col), width=1)

    def text(self, x, y, s, col, size=13, anchor="c"):
        f = self.font(int(size))
        a = "mm" if anchor == "c" else "lm"
        self.dr.text((x, y), s, font=f, fill=_col(col), anchor=a)

    def polyline(self, pts, col, width=1):
        pp = [(float(x), float(y)) for x, y in pts if math.isfinite(x) and math.isfinite(y)]
        if len(pp) >= 2:
            self.dr.line(pp, fill=_col(col), width=max(1, int(width)))

    def polygon(self, pts, col):
        pp = [(float(x), float(y)) for x, y in pts if math.isfinite(x) and math.isfinite(y)]
        if len(pp) >= 3:
            self.dr.polygon(pp, fill=_col(col))


# 颜色（与 GDI 版一致，COLORREF: r | g<<8 | b<<16）
RED = 255 | (48 << 8) | (48 << 16)
ORANGE = 255 | (140 << 8) | (0 << 16)
WHITE = 0xFFFFFF
GRAY = 180 | (180 << 8) | (180 << 16)
HPGREEN = 0 | (255 << 8)
HPYEL = 255 | (212 << 8)
HPRED = 255 | (48 << 8) | (48 << 16)
DARK = 40 | (40 << 8) | (40 << 16)
BORDGRAY = 154 | (154 << 8) | (154 << 16)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lp", type=lambda x: int(x, 0), default=0x57B1A280)
    ap.add_argument("--auto", action="store_true")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--fps", type=float, default=20.0)
    ap.add_argument("--aim", action="store_true", help="启用外部自瞄(SendInput/mouse_event)")
    ap.add_argument("--aim-key", type=lambda x: int(x, 0), default=0x02, help="触发键 VK(默认右键 0x02)")
    ap.add_argument("--aim-scale", type=float, default=0.35, help="鼠标位移比例")
    ap.add_argument("--aim-fov", type=float, default=8.0, help="锁定角度范围(度)")
    ap.add_argument("--aim-maxstep", type=float, default=25.0, help="单次最大位移(px)")
    args = ap.parse_args()
    try:
        kernel32.GetCurrentProcess.restype = c_void_p
        kernel32.SetPriorityClass.argtypes = [c_void_p, wt.DWORD]
        kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x4000)
    except Exception:
        pass

    esp = Esp(args.lp)
    if args.auto:
        from relocate import relocate
        while not relocate(esp, log=print):
            time.sleep(2.0)

    # 窗口
    user32.CreateWindowExW.restype = wt.HWND
    user32.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       c_void_p, c_void_p, c_void_p, c_void_p]
    user32.DefWindowProcW.restype = LRESULT
    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    kernel32.GetModuleHandleW.restype = c_void_p
    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    user32.RegisterClassExW.argtypes = [c_void_p]
    user32.ShowWindow.argtypes = [c_void_p, ctypes.c_int]
    user32.SetWindowPos.argtypes = [c_void_p, c_void_p, ctypes.c_int, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, wt.UINT]
    user32.PeekMessageW.argtypes = [c_void_p, c_void_p, c_uint, c_uint, c_uint]
    user32.TranslateMessage.argtypes = [c_void_p]
    user32.DispatchMessageW.argtypes = [c_void_p]

    wc = WNDCLASSEXW()
    wc.cbSize = sizeof(wc)
    wc.style = 3
    def _wproc(h, m, w, l):
        if m == 0x0084:      # WM_NCHITTEST -> 让鼠标穿透
            return -1
        if m == 0x0014:      # WM_ERASEBKGND -> 不擦背景
            return 1
        return user32.DefWindowProcW(h, m, w, l)
    wproc = WNDPROC(_wproc)
    wc.lpfnWndProc = wproc
    wc.hInstance = kernel32.GetModuleHandleW(None)
    wc.lpszClassName = "DxEspOverlay"
    user32.RegisterClassExW(byref(wc))
    ex = 0x00200000 | 0x80000 | 0x8 | 0x20 | 0x80 | 0x08000000  # NOREDIRECTIONBITMAP|LAYERED|TOPMOST|TRANSPARENT|TOOLWINDOW|NOACTIVATE
    # 说明: WS_EX_LAYERED 只设样式不设 SetLayeredWindowAttributes 时，DComp 画面仍正常显示，
    #       同时 LAYERED+TRANSPARENT 让跨进程点击也能穿透到游戏。
    hwnd = user32.CreateWindowExW(ex, "DxEspOverlay", "esp", 0x90000000, 0, 0, 640, 480,
                                  None, None, wc.hInstance, None)
    if not hwnd:
        raise SystemExit("CreateWindowExW failed %d" % ctypes.get_last_error())
    user32.ShowWindow(hwnd, 4)

    dx = DxOverlay(hwnd)
    RND = Renderer()
    state = {"geom": None, "ok": 0, "fail": 0, "n": 0, "nvis": 0, "blank": False}

    q = queue.Queue(maxsize=1)

    def reader():
        last_reloc = [0.0]
        period = 1.0 / max(1.0, float(args.fps))
        while True:
            t0 = time.time()
            try:
                fr = esp.frame()
            except Exception as e:
                fr = None
                print("reader error:", e, flush=True)
            if fr is None and args.auto and time.time() - last_reloc[0] > 3.0:
                last_reloc[0] = time.time()
                try:
                    from relocate import relocate
                    relocate(esp, log=print)
                except Exception as e:
                    print("relocate error:", e, flush=True)
            rd = time.time() - t0
            snap = (fr, rd, time.time())
            try:
                q.put_nowait(snap)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(snap)
                except queue.Full:
                    pass
            dt = time.time() - t0
            if dt < period:
                time.sleep(period - dt)
            else:
                time.sleep(0.001)

    threading.Thread(target=reader, daemon=True).start()

    def _any_drawable(fr):
        view, fov, ents = fr
        my_team = None
        for e in ents:
            if e[2]:
                my_team = e[8]
                break
        camx = -(view[0][0] * view[0][3] + view[1][0] * view[1][3] + view[2][0] * view[2][3])
        camy = -(view[0][1] * view[0][3] + view[1][1] * view[1][3] + view[2][1] * view[2][3])
        camz = -(view[0][2] * view[0][3] + view[1][2] * view[1][3] + view[2][2] * view[2][3])
        for e in ents:
            if e[2]:
                continue
            if e[8] is not None and my_team is not None and e[8] == my_team:
                continue
            p = e[1]
            dx_, dy_, dz_ = p[0] - camx, p[1] - camy, p[2] - camz
            if (dx_ * dx_ + dy_ * dy_ + dz_ * dz_) <= 300.0 * 300.0 * 10000.0:
                return True
        return False


    user32.mouse_event.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, c_void_p]
    user32.GetAsyncKeyState.restype = ctypes.c_short
    user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    user32.GetForegroundWindow.restype = wt.HWND
    user32.FindWindowW.restype = wt.HWND
    user32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
    user32.GetWindowTextW.argtypes = [c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    _aim_hwnd = [None]
    _aim_dbg = [0.0]

    def _aim_step(fr, g):
        view, fov, ents = fr
        cw, ch = g[2], g[3]
        vh = float(ch)
        vw = vh * ASPECT
        ox = (cw - vw) / 2.0
        fgw = user32.GetForegroundWindow()
        if not _aim_hwnd[0]:
            _aim_hwnd[0] = user32.FindWindowW(None, GAME_TITLE)
        keydown = (args.aim_key == 0) or bool(user32.GetAsyncKeyState(args.aim_key) & 0x8000)
        ncand = 0
        best = None
        infront = True if (fgw and _aim_hwnd[0] and fgw == _aim_hwnd[0]) else False
        if infront:
            my_team = None
            for e in ents:
                if e[2]:
                    my_team = e[8]
                    break
            cxc, cyc = cw / 2.0, ch / 2.0
            focal = (vw / 2.0) / max(1e-6, math.tan(math.radians(fov) / 2.0))
            for e in ents:
                o, p, is_self, bones, hp, hp_max, body, head, team, dying = e
                if is_self:
                    continue
                if team is not None and my_team is not None and team == my_team:
                    continue
                if dying:
                    continue
                tp = None
                if bones:
                    for bi, w in bones:
                        if bi == 6:
                            tp = w
                            break
                if tp is None:
                    tp = (p[0], p[1], p[2] + 75.0)
                q = project(tp, view, fov, vw, vh)
                if not q:
                    continue
                sx = q[0] + ox
                sy = q[1]
                if not (0 <= sx < cw and 0 <= sy < ch):
                    continue
                dx_ = sx - cxc
                dy_ = sy - cyc
                dist = math.hypot(dx_, dy_)
                ang = math.degrees(math.atan2(dist, focal))
                if ang > args.aim_fov:
                    continue
                ncand += 1
                if best is None or dist < best[0]:
                    best = (dist, dx_, dy_)
        if args.debug and time.time() - _aim_dbg[0] > 1.0:
            _aim_dbg[0] = time.time()
            ttl = ""
            try:
                buf = ctypes.create_unicode_buffer(128)
                user32.GetWindowTextW(fgw, buf, 128)
                ttl = buf.value
            except Exception:
                pass
            print("aim: fg=%s('%s') game=%s key=%s cand=%d best=%s" %
                  (hex(fgw or 0), ttl, hex(_aim_hwnd[0] or 0), keydown, ncand,
                   None if not best else (round(best[1], 1), round(best[2], 1))), flush=True)
        if not (keydown and best):
            return
        _, dx_, dy_ = best
        mx = dx_ * args.aim_scale
        my = dy_ * args.aim_scale
        l = math.hypot(mx, my)
        mstep = args.aim_maxstep
        if l > mstep:
            mx *= mstep / l
            my *= mstep / l
        if abs(mx) + abs(my) < 0.5:
            return
        user32.mouse_event(0x0001, int(round(mx)) & 0xFFFFFFFF, int(round(my)) & 0xFFFFFFFF, 0, None)

    def render(fr, g):
        view, fov, ents = fr
        cw, ch = g[2], g[3]
        vh = float(ch)
        vw = vh * ASPECT
        ox = (cw - vw) / 2.0
        oy = 0.0
        my_team = None
        for e in ents:
            if e[2]:
                my_team = e[8]
                break
        gd = RND
        t_c0 = time.time()
        gd.clear()
        t_c1 = time.time()

        rcx, rcy, rring = cw / 2.0, ch / 2.0, 180.0
        gd.circle(rcx, rcy, rring, GRAY)

        camx = -(view[0][0] * view[0][3] + view[1][0] * view[1][3] + view[2][0] * view[2][3])
        camy = -(view[0][1] * view[0][3] + view[1][1] * view[1][3] + view[2][1] * view[2][3])
        camz = -(view[0][2] * view[0][3] + view[1][2] * view[1][3] + view[2][2] * view[2][3])
        fwx, fwy = view[0][0], view[0][1]
        rtx, rty = view[1][0], view[1][1]
        fl = math.hypot(fwx, fwy) or 1.0
        fwx, fwy = fwx / fl, fwy / fl
        rl = math.hypot(rtx, rty) or 1.0
        rtx, rty = rtx / rl, rty / rl

        nvis = 0
        for o, p, is_self, bones, hp, hp_max, body, head, team, dying in ents:
            if is_self:
                continue
            if team is not None and my_team is not None and team == my_team:
                continue
            ddx, ddy, ddz = p[0] - camx, p[1] - camy, p[2] - camz
            dist_m = math.sqrt(ddx * ddx + ddy * ddy + ddz * ddz) / 100.0
            if dist_m > 300.0:
                continue
            col = ORANGE if dying else RED

            bp = {}
            hw_pt = None
            if bones:
                for bi, w in bones:
                    qb = project(w, view, fov, vw, vh)
                    if qb:
                        bp[bi] = (qb[0] + ox, qb[1] + oy)
                    if bi == 6:
                        hw_pt = w
            if hw_pt is None:
                hw_pt = (p[0], p[1], p[2] + 90.0)
            hq = project(hw_pt, view, fov, vw, vh)
            hhx = hq[0] + ox if hq else None
            hhy = hq[1] + oy if hq else None
            in_screen = hq is not None and 0 <= hhx < cw and 0 <= hhy < ch

            if not in_screen:
                Lh = math.hypot(ddx, ddy)
                if Lh < 1e-3:
                    continue
                nx = (ddx * rtx + ddy * rty) / Lh
                ny = -(ddx * fwx + ddy * fwy) / Lh
                px, py = rcx + nx * rring, rcy + ny * rring
                ax, ay = px + nx * 13, py + ny * 13
                wx, wy = -ny * 7, nx * 7
                gd.polygon([(ax, ay), (px + wx, py + wy), (px - wx, py - wy)], col)
                gd.text(px + nx * 26, py + ny * 26, "%d米" % int(dist_m), col, 20)
                continue

            qf = project((p[0], p[1], p[2] - 90.0), view, fov, vw, vh)
            if not qf:
                continue
            fx, fy = qf[0] + ox, qf[1] + oy
            hx, hy = hhx, hhy
            cx = (fx + hx) * 0.5
            h = fy - hy
            hw = max(8.0, abs(h) * 0.16)
            x0, x1 = cx - hw, cx + hw
            y0, y1 = min(hy, fy), max(hy, fy)
            if x1 < 0 or x0 > cw or y1 < 0 or y0 > ch:
                continue
            nvis += 1

            hd = bp.get(6, (cx, y0))
            gd.pset(col, 1)
            gd.ln(cw / 2.0, 0.0, hd[0], hd[1])

            cc = max(6.0, min(18.0, (x1 - x0) * 0.30, (y1 - y0) * 0.12))
            for ax0, ay0, dx_, dy_ in ((x0, y0, 1, 1), (x1, y0, -1, 1),
                                       (x0, y1, 1, -1), (x1, y1, -1, -1)):
                gd.polyline([(ax0 + dx_ * cc, ay0), (ax0, ay0), (ax0, ay0 + dy_ * cc)], col, 2)
            mx_, my_ = (x0 + x1) / 2.0, (y0 + y1) / 2.0
            tt = 5.0
            gd.pset(col, 2)
            gd.ln(mx_ - tt, y0, mx_ + tt, y0)
            gd.ln(mx_ - tt, y1, mx_ + tt, y1)
            gd.ln(x0, my_ - tt, x0, my_ + tt)
            gd.ln(x1, my_ - tt, x1, my_ + tt)

            gd.text(cx, y0 - 47, "%dm" % int(dist_m), col, 20)

            if hp is not None and hp_max:
                ratio = max(0.0, min(1.0, hp / hp_max))
                hc = HPGREEN if ratio >= 0.7 else (HPYEL if ratio >= 0.3 else HPRED)
                bw = 80.0
                bx = cx - bw / 2.0
                by = y0 - 38.0
                gd.fillrect(bx, by, bx + bw, by + 6, DARK)
                gd.framerect(bx, by, bx + bw, by + 6, BORDGRAY)
                if ratio > 0:
                    gd.fillrect(bx, by, bx + bw * ratio, by + 6, hc)
                gd.text(bx + bw + 4, by + 3, "HP-%d" % round(hp), hc, 16, "w")

            if bp:
                adj = {}
                for a, b_ in SKEL_LINKS:
                    if a in bp and b_ in bp:
                        adj.setdefault(a, []).append(b_)
                        adj.setdefault(b_, []).append(a)
                if adj:
                    pts = []

                    def _walk(u, parent):
                        pts.append(bp[u])
                        for v in adj.get(u, []):
                            if v != parent:
                                _walk(v, u)
                                pts.append(bp[u])

                    start = 6 if 6 in adj else next(iter(adj))
                    _walk(start, None)
                    if len(pts) >= 2:
                        gd.polyline(pts, WHITE)
        state["n"], state["nvis"] = len(ents), nvis
        state["tclr"] = state.get("tclr", 0.0) + (t_c1 - t_c0)
        state["tren"] = state.get("tren", 0.0) + (time.time() - t_c1)
        state["tnc"] = state.get("tnc", 0) + 1

    t_log = time.time()
    last_ok = 0
    acc = {"r": 0.0, "p": 0.0, "c": 0, "miss": 0, "rd": 0.0}
    msg = wt.MSG()
    while True:
        while user32.PeekMessageW(byref(msg), None, 0, 0, 1):
            user32.TranslateMessage(byref(msg))
            user32.DispatchMessageW(byref(msg))
        g = game_client_origin()
        if g:
            state["geom"] = g
            if state.get("last_geom") != g:
                state["last_geom"] = g
                if g[2] > 0 and g[3] > 0:
                    try:
                        dx.ensure(g[2], g[3])
                        RND.ensure(g[2], g[3])
                        user32.SetWindowPos(hwnd, None, g[0], g[1], g[2], g[3], 0x0014)
                    except Exception as e:
                        print("ensure error:", e, flush=True)
        snap = None
        while True:
            try:
                snap = q.get_nowait()
            except queue.Empty:
                break
        if snap is not None:
            fr, rd, ts = snap
            acc["rd"] = rd
            if fr is not None and state["geom"] is not None:
                state["ok"] += 1
                if args.aim:
                    try:
                        _aim_step(fr, state["geom"])
                    except Exception as e:
                        print("aim error:", e, flush=True)
                has = _any_drawable(fr)
                if not has and state.get("blank"):
                    acc["miss"] += 1
                    continue
                t0 = time.time()
                try:
                    render(fr, state["geom"])
                except Exception as e:
                    state["fail"] += 1
                    print("render error:", e, flush=True)
                    continue
                t1 = time.time()
                dx.present(RND.img)
                t2 = time.time()
                state["blank"] = not has
                acc["r"] += t1 - t0
                acc["p"] += t2 - t1
                acc["c"] += 1
            else:
                state["fail"] += 1
        else:
            acc["miss"] += 1
        if args.debug and time.time() - t_log > 1.0:
            now = time.time()
            fps = (state["ok"] - last_ok) / (now - t_log)
            last_ok = state["ok"]
            t_log = now
            c = max(1, acc["c"])
            print("fps=%.1f ren=%.2fms pre=%.2fms rd=%.2fms miss=%d ok=%d fail=%d n=%d vis=%d" %
                  (fps, acc["r"] / c * 1000, acc["p"] / c * 1000, acc["rd"] * 1000,
                   acc["miss"], state["ok"], state["fail"], state["n"], state["nvis"]),
                  flush=True)
            acc["r"] = acc["p"] = 0.0
            acc["c"] = 0
            acc["miss"] = 0
        time.sleep(0.001)


if __name__ == "__main__":
    main()
