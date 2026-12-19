# -*- coding: utf-8 -*-
"""
原生 GDI overlay：CreateDIBSection + UpdateLayeredWindow(ULW_COLORKEY)，
绕开 Tk Canvas 的绘制/重绘瓶颈。

读取逻辑复用 overlay_esp.Esp（后台线程），本文件只负责绘制。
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

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))

from overlay_esp import Esp, project, SKEL_LINKS, game_client_origin, ASPECT  # noqa: E402

user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", wt.UINT), ("style", wt.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", ctypes.c_void_p), ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", wt.LPCWSTR), ("lpszClassName", wt.LPCWSTR),
                ("hIconSm", ctypes.c_void_p)]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG),
                ("biPlanes", wt.WORD), ("biBitCount", wt.WORD), ("biCompression", wt.DWORD),
                ("biSizeImage", wt.DWORD), ("biXPelsPerMeter", wt.LONG),
                ("biYPelsPerMeter", wt.LONG), ("biClrUsed", wt.DWORD),
                ("biClrImportant", wt.DWORD)]


# 参数类型（64 位指针必须显式声明）
user32.CreateWindowExW.restype = wt.HWND
user32.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_void_p]
user32.DefWindowProcW.restype = LRESULT
user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.GetDC.restype = ctypes.c_void_p
user32.GetDC.argtypes = [ctypes.c_void_p]
kernel32.GetModuleHandleW.restype = ctypes.c_void_p
kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
user32.RegisterClassExW.argtypes = [ctypes.c_void_p]
user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
user32.UpdateLayeredWindow.restype = wt.BOOL
user32.UpdateLayeredWindow.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                       wt.DWORD, ctypes.c_void_p, wt.DWORD]

gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
gdi32.CreateDIBSection.restype = ctypes.c_void_p
gdi32.CreateDIBSection.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.UINT,
                                   ctypes.c_void_p, ctypes.c_void_p, wt.DWORD]
gdi32.SelectObject.restype = ctypes.c_void_p
gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
gdi32.CreatePen.restype = ctypes.c_void_p
gdi32.CreatePen.argtypes = [ctypes.c_int, ctypes.c_int, wt.DWORD]
gdi32.CreateSolidBrush.restype = ctypes.c_void_p
gdi32.CreateSolidBrush.argtypes = [wt.DWORD]
gdi32.CreateFontW.restype = ctypes.c_void_p
gdi32.CreateFontW.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                              ctypes.c_int, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD,
                              wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.LPCWSTR]
gdi32.GetStockObject.restype = ctypes.c_void_p
gdi32.GetStockObject.argtypes = [ctypes.c_int]
gdi32.SetTextColor.restype = wt.DWORD
gdi32.SetTextColor.argtypes = [ctypes.c_void_p, wt.DWORD]
gdi32.SetBkMode.argtypes = [ctypes.c_void_p, ctypes.c_int]
user32.FillRect.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
user32.FrameRect.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
gdi32.MoveToEx.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
gdi32.LineTo.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
gdi32.Ellipse.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
gdi32.Polyline.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
gdi32.Polygon.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
gdi32.TextOutW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, wt.LPCWSTR, ctypes.c_int]
gdi32.GetTextExtentPoint32W.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.c_int, ctypes.c_void_p]

ULW_COLORKEY = 0x1
NULL_BRUSH = 5


def C(r, g, b):
    return r | (g << 8) | (b << 16)


KEYCOL = C(1, 2, 3)          # 透明色键
RED = C(255, 48, 48)
ORANGE = C(255, 140, 0)
WHITE = C(255, 255, 255)
GRAY = C(180, 180, 180)
HPGREEN = C(0, 255, 0)
HPYEL = C(255, 212, 0)
HPRED = C(255, 48, 48)
BLUE = C(0, 160, 255)
DARK = C(40, 40, 40)
BORDGRAY = C(154, 154, 154)


class Gdi:
    """轻量 GDI 绘制上下文（object 池由 dict 缓存）"""

    def __init__(self, hdc, w, h):
        self.hdc = hdc
        self.w, self.h = w, h
        self.pens = {}
        self.brushes = {}
        self.fonts = {}
        self.hollow = gdi32.GetStockObject(NULL_BRUSH)
        self.all_rect = wt.RECT(0, 0, w, h)
        gdi32.SetBkMode(hdc, 1)   # TRANSPARENT

    def pen(self, col, width=1):
        k = (col, width)
        p = self.pens.get(k)
        if p is None:
            p = gdi32.CreatePen(0, width, col)
            self.pens[k] = p
        return p

    def brush(self, col):
        b = self.brushes.get(col)
        if b is None:
            b = gdi32.CreateSolidBrush(col)
            self.brushes[col] = b
        return b

    def font(self, size):
        f = self.fonts.get(size)
        if f is None:
            f = gdi32.CreateFontW(size, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 3, 0, "Microsoft YaHei")
            self.fonts[size] = f
        return f

    def clear(self):
        user32.FillRect(self.hdc, ctypes.byref(self.all_rect), self.brush(KEYCOL))

    def line(self, x1, y1, x2, y2, col, width=1):
        gdi32.SelectObject(self.hdc, self.pen(col, width))
        gdi32.MoveToEx(self.hdc, int(x1), int(y1), None)
        gdi32.LineTo(self.hdc, int(x2), int(y2))

    def pset(self, col, width=1):
        """只选一次画笔，之后可连续 ln() 多条线（省 SelectObject）"""
        gdi32.SelectObject(self.hdc, self.pen(col, width))

    def ln(self, x1, y1, x2, y2):
        gdi32.MoveToEx(self.hdc, int(x1), int(y1), None)
        gdi32.LineTo(self.hdc, int(x2), int(y2))

    def polyline(self, pts, col, width=1):
        pts = [p for p in pts if math.isfinite(p[0]) and math.isfinite(p[1])]
        if len(pts) < 2:
            return
        n = len(pts)
        if n < 2:
            return
        arr = (wt.POINT * n)(*[wt.POINT(int(x), int(y)) for x, y in pts])
        gdi32.SelectObject(self.hdc, self.pen(col, width))
        gdi32.Polyline(self.hdc, arr, n)

    def polygon(self, pts, col):
        n = len(pts)
        arr = (wt.POINT * n)(*[wt.POINT(int(x), int(y)) for x, y in pts])
        gdi32.SelectObject(self.hdc, self.pen(col, 1))
        gdi32.SelectObject(self.hdc, self.brush(col))
        gdi32.Polygon(self.hdc, arr, n)

    def circle(self, cx, cy, r, col, width=1):
        gdi32.SelectObject(self.hdc, self.pen(col, width))
        gdi32.SelectObject(self.hdc, self.hollow)
        gdi32.Ellipse(self.hdc, int(cx - r), int(cy - r), int(cx + r), int(cy + r))

    def fillrect(self, l, t, r, b, col):
        rc = wt.RECT(int(l), int(t), int(r), int(b))
        user32.FillRect(self.hdc, ctypes.byref(rc), self.brush(col))

    def framerect(self, l, t, r, b, col):
        rc = wt.RECT(int(l), int(t), int(r), int(b))
        user32.FrameRect(self.hdc, ctypes.byref(rc), self.brush(col))

    def text(self, x, y, s, col, size=13, anchor="c"):
        gdi32.SelectObject(self.hdc, self.font(size))
        gdi32.SetTextColor(self.hdc, col)
        sz = wt.SIZE()
        gdi32.GetTextExtentPoint32W(self.hdc, s, len(s), ctypes.byref(sz))
        if anchor == "c":
            x -= sz.cx / 2.0
        y -= sz.cy / 2.0
        gdi32.TextOutW(self.hdc, int(x), int(y), s, len(s))


class Overlay:
    def __init__(self):
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.style = 3
        self.wproc = WNDPROC(lambda h, m, w, l: user32.DefWindowProcW(h, m, w, l))
        wc.lpfnWndProc = self.wproc
        wc.hInstance = kernel32.GetModuleHandleW(None)
        wc.lpszClassName = "GdiOverlayESP"
        user32.RegisterClassExW(ctypes.byref(wc))
        ex = 0x80000 | 0x20 | 0x80 | 0x08000000 | 0x8     # LAYERED|TRANSPARENT|TOOLWINDOW|NOACTIVATE|TOPMOST
        self.hwnd = user32.CreateWindowExW(ex, "GdiOverlayESP", "esp", 0x80000000,
                                           0, 0, 1024, 768, None, None, wc.hInstance, None)
        if not self.hwnd:
            raise SystemExit("CreateWindowExW failed %d" % ctypes.get_last_error())
        user32.ShowWindow(self.hwnd, 4)
        self.screen_dc = user32.GetDC(None)
        self.mem_dc = gdi32.CreateCompatibleDC(self.screen_dc)
        self.dib = None
        self.g = None
        self.size = (0, 0)

    def ensure(self, w, h):
        if self.g is not None and self.size == (w, h):
            return
        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = -h
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0
        bits = ctypes.c_void_p()
        self.dib = gdi32.CreateDIBSection(self.screen_dc, ctypes.byref(bmi), 0,
                                          ctypes.byref(bits), None, 0)
        gdi32.SelectObject(self.mem_dc, self.dib)
        self.g = Gdi(self.mem_dc, w, h)
        self.size = (w, h)

    def present(self, x, y):
        w, h = self.size
        dst = wt.POINT(x, y)
        src = wt.POINT(0, 0)
        sz = wt.SIZE(w, h)
        user32.UpdateLayeredWindow(self.hwnd, self.screen_dc, ctypes.byref(dst),
                                   ctypes.byref(sz), self.mem_dc, ctypes.byref(src),
                                   KEYCOL, None, ULW_COLORKEY)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lp", type=lambda x: int(x, 0), default=0x57B1A280)
    ap.add_argument("--auto", action="store_true", help="自动重定位（进新局/世界切换后自动找回 Pawn/PC）")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--fps", type=float, default=20.0, help="overlay 采样/刷新上限帧率")
    args = ap.parse_args()
    try:
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, wt.DWORD]
        kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x4000)  # BELOW_NORMAL
    except Exception:
        pass

    esp = Esp(args.lp)
    if args.auto:
        try:
            from relocate import relocate
        except Exception:
            relocate = None
        if relocate is None:
            print("relocate 模块不可用", flush=True)
        else:
            while not relocate(esp, log=print):
                time.sleep(2.0)
    ov = Overlay()
    state = {"geom": None, "ok": 0, "fail": 0, "n": 0, "nvis": 0}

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
            dx, dy, dz = p[0] - camx, p[1] - camy, p[2] - camz
            if (dx * dx + dy * dy + dz * dz) <= 300.0 * 300.0 * 10000.0:
                return True
        return False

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
        gd = ov.g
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
            for ax0, ay0, dx, dy in ((x0, y0, 1, 1), (x1, y0, -1, 1),
                                     (x0, y1, 1, -1), (x1, y1, -1, -1)):
                gd.polyline([(ax0 + dx * cc, ay0), (ax0, ay0), (ax0, ay0 + dy * cc)], col, 2)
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
                for a, b in SKEL_LINKS:
                    if a in bp and b in bp:
                        adj.setdefault(a, []).append(b)
                        adj.setdefault(b, []).append(a)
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
    while True:
        t_s = time.time()
        g = game_client_origin()
        if g:
            state["geom"] = g
            if ov.size != (g[2], g[3]):
                ov.ensure(g[2], g[3])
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
                ov.present(state["geom"][0], state["geom"][1])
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
            print("fps=%.1f ren=%.2fms(pre clr=%.2fms draw=%.2fms) pre=%.2fms rd=%.2fms miss=%d ok=%d fail=%d n=%d vis=%d" %
                  (fps, acc["r"] / c * 1000,
                   state.get("tclr", 0.0) / max(1, state.get("tnc", 1)) * 1000,
                   state.get("tren", 0.0) / max(1, state.get("tnc", 1)) * 1000,
                   acc["p"] / c * 1000, acc["rd"] * 1000,
                   acc["miss"], state["ok"], state["fail"], state["n"], state["nvis"]),
                  flush=True)
            state["tclr"] = state["tren"] = 0.0
            state["tnc"] = 0
            acc["r"] = acc["p"] = 0.0
            acc["c"] = 0
            acc["miss"] = 0
        time.sleep(0.001)


if __name__ == "__main__":
    main()
