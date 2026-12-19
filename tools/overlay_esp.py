# -*- coding: utf-8 -*-
r"""
ESP 悬浮窗（置顶 + 透明 + 鼠标穿透）

    python tools\overlay_esp.py                # 用当前进程的 LocalPlayer 地址
    python tools\overlay_esp.py --lp 0x57B1A280

数据来源：lib\drv.py 的内核只读
绘制：tkinter 分层透明窗口（-transparentcolor 抠掉背景色），16:9 视口校正见 docs\31

链路：
    LP+0x30 -> PC
    PC+0x688 -> MGR (POV 在 MGR+0x640)
    PC+0x668 -> Pawn(自己)
    Pawn+0x20 -> Level
    Level+0xA0 -> TArray<AActor*>  (177 个左右)
    元素+0x10 == Pawn class -> 是 Pawn
    Pawn+0x180 -> 世界坐标
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import math
import queue
import threading
import os
import struct
import sys
import time
import tkinter as tk

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))

import numpy as np  # noqa: E402
from lib.drv import Driver  # noqa: E402
from camw2s import make_view, project  # noqa: E402

GAME_TITLE = "和平精英模拟器高清版"
KEY = "#010203"                      # 透明色键（画面上不会出现）
ASPECT = 16.0 / 9.0                  # POV 里的 AspectRatio = 1.7778

# 火柴人：17 个骨骼点（真实骨骼索引）+ 16 条连线
# head(6) neck(5) chest_upper(4) chest_lower(3) pelvis(1)
# arm l: upperarm_l(14) lowerarm_l(15) hand_l(16)
# arm r: upperarm_r(35) lowerarm_r(36) hand_r(37)
# leg l: thigh_l(55) calf_l(56) foot_l(57)
# leg r: thigh_r(59) calf_r(60) foot_r(61)
SKEL_POINTS = (6, 5, 4, 3, 1, 14, 15, 16, 35, 36, 37, 55, 56, 57, 59, 60, 61)
SKEL_LINKS = [
    (6, 5), (5, 4), (4, 3), (3, 1),
    (4, 14), (14, 15), (15, 16),
    (4, 35), (35, 36), (36, 37),
    (1, 55), (55, 56), (56, 57),
    (1, 59), (59, 60), (60, 61),
]


def qrot(q, v):
    """四元数旋转向量（x,y,z,w）"""
    x, y, z, w = q
    cx = y * v[2] - z * v[1]
    cy = z * v[0] - x * v[2]
    cz = x * v[1] - y * v[0]
    tx, ty, tz = 2 * cx, 2 * cy, 2 * cz
    ux = y * tz - z * ty
    uy = z * tx - x * tz
    uz = x * ty - y * tx
    return (v[0] + w * tx + ux, v[1] + w * ty + uy, v[2] + w * tz + uz)


def draw_abox(canvas, x0, y0, x1, y1, col, width=2):
    """四角括号框 + 四边中点短刻度（参考图里的准星式边框）"""
    w, h = x1 - x0, y1 - y0
    c = max(6.0, min(18.0, w * 0.30, h * 0.12))
    # 四个角
    for (ax, ay, dx, dy) in ((x0, y0, 1, 1), (x1, y0, -1, 1), (x0, y1, 1, -1), (x1, y1, -1, -1)):
        canvas.create_line(ax, ay, ax + dx * c, ay, fill=col, width=width)
        canvas.create_line(ax, ay, ax, ay + dy * c, fill=col, width=width)
    # 四边中点刻度
    mx, my = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    t = 5.0
    canvas.create_line(mx - t, y0, mx + t, y0, fill=col, width=width)
    canvas.create_line(mx - t, y1, mx + t, y1, fill=col, width=width)
    canvas.create_line(x0, my - t, x0, my + t, fill=col, width=width)
    canvas.create_line(x1, my - t, x1, my + t, fill=col, width=width)


class RECT(ctypes.Structure):
    _fields_ = [("left", wt.LONG), ("top", wt.LONG), ("right", wt.LONG), ("bottom", wt.LONG)]


user32 = ctypes.WinDLL("user32", use_last_error=True)
try:
    user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))  # 必须 DPI-aware，坐标才是物理像素
except Exception:
    pass


def game_client_origin():
    hw = user32.FindWindowW(None, GAME_TITLE)
    if not hw:
        return None
    pt = wt.POINT()
    user32.ClientToScreen(hw, ctypes.byref(pt))
    r = wt.RECT()
    user32.GetClientRect(hw, ctypes.byref(r))
    return pt.x, pt.y, r.right, r.bottom


class Esp:
    REFRESH_S = 30.0

    def __init__(self, lp):
        self.d = Driver()
        self.lp = lp
        self.pc = self.mgr = self.pawn = self.pawn_cls = self.level = 0
        self.arr_ptr = self.arr_cnt = 0
        self.pawn_ids = []
        self.arr_sig = ()
        self.last_refresh = 0.0
        self.pawn_bones = {}          # pawn -> (mesh, bone_ptr, bone_cnt, parents)
        self.skel_cache = {}          # skeletalmesh -> parents
        self.ps_map = {}              # pawn -> PlayerState 指针

    def q(self, a):
        b = self.d.read(a, 8)
        return struct.unpack("<Q", b)[0] if b else 0

    def read(self, addr, n):
        return self.d.read(addr, n)

    def read_many(self, ops, timeout=4.0):
        """read_batch 一次最多 128 段，自动分块"""
        out = []
        for i in range(0, len(ops), 128):
            out.extend(self.d.read_batch(ops[i:i + 128], timeout=timeout))
        return out

    def refresh(self):
        """完整链 + 重新筛 class（慢，~0.2-0.25s），只在开局/换局/数组变化时做"""
        self.pc = self.q(self.lp + 0x30)
        if not self.pc:
            return False
        b = self.read(self.pc + 0x660, 0x30)          # 0x668 Pawn, 0x688 MGR
        if not b or len(b) < 0x30:
            return False
        self.pawn = struct.unpack_from("<Q", b, 0x08)[0]
        self.mgr = struct.unpack_from("<Q", b, 0x28)[0]
        if not self.pawn or not self.mgr:
            return False
        pb = self.read(self.pawn, 0x30)               # +0x10 class, +0x20 Outer(Level)
        if not pb or len(pb) < 0x30:
            return False
        self.pawn_cls = struct.unpack_from("<Q", pb, 0x10)[0]
        self.level = struct.unpack_from("<Q", pb, 0x20)[0]
        if not self.level:
            return False
        lh = self.read(self.level + 0xA0, 16)
        if not lh:
            return False
        self.arr_ptr, self.arr_cnt, _ = struct.unpack("<QII", lh)
        if not (self.arr_ptr and 0 < self.arr_cnt < 20000):
            return False
        arr = self.read(self.arr_ptr, self.arr_cnt * 8)
        if not arr:
            return False
        objs = struct.unpack("<" + "Q" * self.arr_cnt, arr)
        ids = [o for o in objs if o > 0x10000]
        res = self.read_many([(o + 0x10, 8) for o in ids])
        self.pawn_ids = [o for o, r in zip(ids, res)
                         if r and struct.unpack("<Q", r)[0] == self.pawn_cls]
        self.arr_sig = tuple(sorted(ids))
        self.last_refresh = time.time()

        # ---- 骨骼元数据：只给"新出现的 Pawn"加载一次，其余缓存复用
        ids_set = set(self.pawn_ids)
        for o in list(self.pawn_bones):
            if o not in ids_set:
                del self.pawn_bones[o]
        newp = [o for o in self.pawn_ids if o not in self.pawn_bones]
        if newp:
            mr = self.read_many([(o + 0x660, 8) for o in newp])
            pairs = []
            for o, r in zip(newp, mr):
                if r:
                    m = struct.unpack("<Q", r)[0]
                    if m:
                        pairs.append((o, m))
            if pairs:
                r1 = self.read_many([(m + 0x1058, 16) for _, m in pairs])
                r2 = self.read_many([(m + 0x830, 8) for _, m in pairs])
                for (o, m), a, b in zip(pairs, r1, r2):
                    if not a or not b:
                        continue
                    bp, bc = struct.unpack_from("<QI", a, 0)
                    sm = struct.unpack("<Q", b)[0]
                    par = None
                    if sm:
                        par = self.skel_cache.get(sm)
                        if par is None:
                            h = self.read(sm + 0x220, 16)
                            if h:
                                p, c, _ = struct.unpack("<QII", h)
                                if p and 0 < c < 400:
                                    data = self.read(p, c * 16)
                                    if data:
                                        par = [struct.unpack_from("<4I", data, i * 16)[2] for i in range(c)]
                                        self.skel_cache[sm] = par
                    if bp and bc and par:
                        self.pawn_bones[o] = (m, bp, bc, par)

        # 缓存 PlayerState 指针（team / LiveState 并进主批次读，省一次驱动往返）
        self.ps_map = {}
        if self.pawn_ids:
            pr = self.read_many([(o + 0x5F8, 8) for o in self.pawn_ids])
            for o, r in zip(self.pawn_ids, pr):
                if r:
                    v = struct.unpack("<Q", r)[0]
                    if v:
                        self.ps_map[o] = v
        return bool(self.pawn_ids)

    def frame(self):
        """快路径：一次 read_batch 读 POV + actor 数组 + 已知 Pawn 坐标"""
        now = time.time()
        if ((not self.pawn_ids) or self.pawn not in self.pawn_ids
                or (now - self.last_refresh) > self.REFRESH_S):
            if not self.refresh():
                return None

        n = len(self.pawn_ids)
        ops = [(self.mgr + 0x640, 0x80), (self.arr_ptr, self.arr_cnt * 8)]
        pos_base = len(ops)
        ops += [(o + 0x180, 12) for o in self.pawn_ids]
        hp_base = len(ops)
        ops += [(o + 0x1060, 12) for o in self.pawn_ids]
        bh_base = len(ops)
        ops += [(o + 0x2828, 8) for o in self.pawn_ids]
        dy_base = len(ops)
        ops += [(o + 0x2505, 1) for o in self.pawn_ids]
        bone_base = len(ops)
        has_bone = []
        for o in self.pawn_ids:
            b = self.pawn_bones.get(o)
            if b:
                m, bp, bc, par = b
                ops.append((m + 0x1F0, 0x30))        # quat + translation
                ops.append((bp, bc * 0x30))           # bone transforms
                has_bone.append(True)
            else:
                has_bone.append(False)
        ps_ops = []
        ps_start = []
        for o in self.pawn_ids:
            ps = self.ps_map.get(o, 0)
            if ps:
                ps_start.append(len(ps_ops))
                ps_ops.append((ps + 0x7DC, 4))
                ps_ops.append((ps + 0x1588, 1))
            else:
                ps_start.append(-1)
        ps_base = len(ops)
        ops += ps_ops
        res = self.read_many(ops)
        fb, arr = res[0], res[1]
        if not fb or not arr:
            self.last_refresh = 0.0
            return None
        f = np.frombuffer(fb, dtype=np.float32)
        loc = tuple(float(x) for x in f[4:7])
        rot = tuple(float(x) for x in f[10:13])
        fov = float(f[16])
        if not (1 < fov < 170):
            return None
        view = make_view(loc, rot[0], rot[1], rot[2])

        objs = struct.unpack("<" + "Q" * self.arr_cnt, arr)
        sig = tuple(sorted(o for o in objs if o > 0x10000))
        if sig != self.arr_sig:          # 数组变了（新 Pawn / 换局）→ 下一帧重筛
            self.last_refresh = 0.0
        teams = {}
        lives = {}
        for i, st in enumerate(ps_start):
            if st >= 0:
                rt, rl = res[ps_base + st], res[ps_base + st + 1]
                if rt:
                    teams[i] = struct.unpack("<i", rt)[0]
                if rl:
                    lives[i] = rl[0]
        out = []
        kb = bone_base
        for i, o in enumerate(self.pawn_ids):
            team = teams.get(i)
            dying = lives.get(i) == 4
            hp = hp_max = body = head = None
            rh = res[hp_base + i]
            if rh and len(rh) >= 12:
                hp, _addscale, hmax = struct.unpack_from("<3f", rh, 0)
                hp_max = hmax * 100.0 if 0 < hmax <= 1.5 else (hmax if hmax > 1.5 else 100.0)
            rb = res[bh_base + i]
            if rb and len(rb) >= 8:
                body, head = struct.unpack_from("<2f", rb, 0)
            rd = res[dy_base + i]
            if rd:
                dying = dying or bool(rd[0])
            bones = None
            mtr = None
            if has_bone[i]:
                if kb + 1 < len(res) and res[kb] and res[kb + 1]:
                    mf = struct.unpack_from("<7f", res[kb], 0)
                    quat = mf[0:4]
                    mtr = mf[4:7]
                    rawb = res[kb + 1]
                    bones = []
                    for bi in SKEL_POINTS:
                        off = bi * 0x30 + 0x10
                        if off + 12 > len(rawb):
                            break
                        t = struct.unpack_from("<3f", rawb, off)
                        rt = qrot(quat, t)
                        bones.append((bi, (rt[0] + mtr[0], rt[1] + mtr[1], rt[2] + mtr[2])))
                kb += 2
            rp = res[pos_base + i]
            if rp and len(rp) >= 12:
                p = struct.unpack_from("<3f", rp, 0)
                # 载具中 actor+0x180 会滞后；mesh 组件的世界平移(实时)优先
                if mtr is not None and (abs(mtr[0]) + abs(mtr[1]) + abs(mtr[2])) > 1.0:
                    p = (mtr[0], mtr[1], mtr[2])
                out.append((o, p, o == self.pawn, bones, hp, hp_max, body, head, team, dying))
        return view, fov, out


def make_clickthrough(win, key=KEY):
    hwnd = user32.GetParent(win.winfo_id()) or win.winfo_id()
    GWL_EXSTYLE = -20
    WS_EX_LAYERED = 0x80000
    WS_EX_TRANSPARENT = 0x20
    WS_EX_TOOLWINDOW = 0x80
    WS_EX_NOACTIVATE = 0x08000000
    old = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
    user32.SetWindowLongW(hwnd, GWL_EXSTYLE, old | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)
    # 关键：SetWindowLong 会冲掉分层窗口的颜色键属性，必须重设（否则整窗不可见）
    r, g, b = int(key[1:3], 16), int(key[3:5], 16), int(key[5:7], 16)
    colorref = r | (g << 8) | (b << 16)
    user32.SetLayeredWindowAttributes(hwnd, colorref, 0, 1)  # LWA_COLORKEY


def abox_lines(x0, y0, x1, y1):
    """返回四角括号 + 四边中点刻度的 12 段 (x1,y1,x2,y2)"""
    w, h = x1 - x0, y1 - y0
    cc = max(6.0, min(18.0, w * 0.30, h * 0.12))
    segs = []
    for ax, ay, dx, dy in ((x0, y0, 1, 1), (x1, y0, -1, 1), (x0, y1, 1, -1), (x1, y1, -1, -1)):
        segs.append((ax, ay, ax + dx * cc, ay))
        segs.append((ax, ay, ax, ay + dy * cc))
    mx, my = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    t = 5.0
    segs.append((mx - t, y0, mx + t, y0))
    segs.append((mx - t, y1, mx + t, y1))
    segs.append((x0, my - t, x0, my + t))
    segs.append((x1, my - t, x1, my + t))
    return segs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lp", type=lambda x: int(x, 0), default=0x57B1A280)
    ap.add_argument("--hz", type=float, default=2.0)
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--slots", type=int, default=24)
    args = ap.parse_args()

    esp = Esp(args.lp)
    root = tk.Tk()
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.attributes("-transparentcolor", KEY)
    canvas = tk.Canvas(root, bg=KEY, highlightthickness=0, bd=0)
    canvas.pack(fill="both", expand=True)
    root.update_idletasks()
    make_clickthrough(root)
    c = canvas

    # ---- 预创建 canvas 图元（只建一次；之后只改 coords / itemconfig / state）
    NSLOT = max(4, args.slots)
    base_ring = c.create_oval(0, 0, 0, 0, outline="#b4b4b4", width=1)
    slots = []
    for i in range(NSLOT):
        s = {}
        # 4 个 L 角（3 点折线）+ 4 个刻度，共 8 item，共用 tag bx<i> 一次 itemconfigure
        s["box"] = [c.create_line(0, 0, 0, 0, 0, 0, fill="#ff3030", width=2,
                                  state="hidden", tags=("dyn", "bx%d" % i)) for _ in range(4)]
        s["tick"] = [c.create_line(0, 0, 0, 0, fill="#ff3030", width=2,
                                   state="hidden", tags=("dyn", "bx%d" % i)) for _ in range(4)]
        s["ray"] = c.create_line(0, 0, 0, 0, fill="#ff3030", width=1,
                                 state="hidden", tags=("dyn", "s%d" % i))
        s["dist"] = c.create_text(0, 0, text="", fill="#ff3030", font=("Consolas", 9),
                                  state="hidden", tags=("dyn", "s%d" % i))
        s["hpbg"] = c.create_rectangle(0, 0, 0, 0, fill="#282828", outline="#9a9a9a",
                                       state="hidden", tags=("dyn", "s%d" % i))
        s["hp"] = c.create_rectangle(0, 0, 0, 0, fill="#00FF00", outline="",
                                     state="hidden", tags=("dyn", "s%d" % i))
        s["hpt"] = c.create_text(0, 0, anchor="w", text="", fill="#00FF00",
                                 font=("Consolas", 8), state="hidden", tags=("dyn", "s%d" % i))
        s["arbg"] = c.create_rectangle(0, 0, 0, 0, fill="#282828", outline="#9a9a9a",
                                       state="hidden", tags=("dyn", "s%d" % i))
        s["ar"] = c.create_rectangle(0, 0, 0, 0, fill="#00A0FF", outline="",
                                     state="hidden", tags=("dyn", "s%d" % i))
        s["art"] = c.create_text(0, 0, anchor="w", text="", fill="#00A0FF",
                                 font=("Consolas", 8), state="hidden", tags=("dyn", "s%d" % i))
        s["skel"] = c.create_line(0, 0, 0, 0, fill="#ffffff", width=1,
                                  state="hidden", tags=("dyn", "s%d" % i))
        s["arrow"] = c.create_polygon(0, 0, 0, 0, 0, 0, fill="#ff3030", outline="",
                                      state="hidden", tags=("dyn", "s%d" % i))
        s["rdist"] = c.create_text(0, 0, text="", fill="#ff3030", font=("Consolas", 9),
                                   state="hidden", tags=("dyn", "s%d" % i))
        slots.append(s)

    state = {"geom": None, "ok": 0, "fail": 0, "n": 0, "nvis": 0,
             "vis": set(), "mode": {}, "hpset": set()}

    def render_frame(fr):
        view, fov, ents = fr
        g = state["geom"]
        cw = g[2] if g else c.winfo_width()
        ch = g[3] if g else c.winfo_height()
        vh = float(ch)
        vw = vh * ASPECT
        ox = (cw - vw) / 2.0
        oy = 0.0
        my_team = None
        for e in ents:
            if e[2]:
                my_team = e[8]
                break

        # 底座：圆环 + 中心十字
        rcx, rcy, rring = cw / 2.0, ch / 2.0, 180.0
        c.coords(base_ring, rcx - rring, rcy - rring, rcx + rring, rcy + rring)

        def ensure_slot(k):
            if k not in state["vis"]:
                c.itemconfigure("s%d" % k, state="normal")
                state["vis"].add(k)

        camx = -(view[0][0] * view[0][3] + view[1][0] * view[1][3] + view[2][0] * view[2][3])
        camy = -(view[0][1] * view[0][3] + view[1][1] * view[1][3] + view[2][1] * view[2][3])
        camz = -(view[0][2] * view[0][3] + view[1][2] * view[1][3] + view[2][2] * view[2][3])
        fwx, fwy = view[0][0], view[0][1]
        rtx, rty = view[1][0], view[1][1]
        fl = math.hypot(fwx, fwy) or 1.0
        fwx, fwy = fwx / fl, fwy / fl
        rl = math.hypot(rtx, rty) or 1.0
        rtx, rty = rtx / rl, rty / rl

        si = 0
        nvis = 0
        for o, p, is_self, bones, hp, hp_max, body, head, team, dying in ents:
            if si >= NSLOT:
                break
            if is_self:
                continue
            if team is not None and my_team is not None and team == my_team:
                continue
            ddx, ddy, ddz = p[0] - camx, p[1] - camy, p[2] - camz
            dist_m = math.sqrt(ddx * ddx + ddy * ddy + ddz * ddz) / 100.0
            if dist_m > 300.0:
                continue
            col = "#FF8C00" if dying else "#ff3030"

            # 骨骼投影 + 头顶世界点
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
                # 屏幕外（含相机背后）：圆环上画箭头 + 距离
                Lh = math.hypot(ddx, ddy)
                if Lh < 1e-3:
                    continue
                nx = (ddx * rtx + ddy * rty) / Lh
                ny = -(ddx * fwx + ddy * fwy) / Lh
                px, py = rcx + nx * rring, rcy + ny * rring
                ax, ay = px + nx * 13, py + ny * 13
                wx, wy = -ny * 7, nx * 7
                k = si
                s = slots[si]
                si += 1
                ensure_slot(k)
                if state["mode"].get(k) != "ring":
                    c.itemconfigure("bx%d" % k, state="hidden")
                    for key in ("ray", "skel", "hpbg", "hp", "hpt", "arbg", "ar", "art"):
                        c.itemconfigure(s[key], state="hidden")
                    state["mode"][k] = "ring"
                    state["hpset"].discard(k)
                c.coords(s["arrow"], ax, ay, px + wx, py + wy, px - wx, py - wy)
                c.itemconfigure(s["arrow"], state="normal", fill=col)
                c.coords(s["rdist"], px + nx * 26, py + ny * 26)
                c.itemconfigure(s["rdist"], state="normal", fill=col,
                                text="%d米" % int(dist_m))
                continue

            # ---- 屏幕内：框 / 血甲 / 射线 / 骨骼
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
            k = si
            s = slots[si]
            si += 1
            ensure_slot(k)
            if state["mode"].get(k) != "box":
                c.itemconfigure(s["arrow"], state="hidden")
                c.itemconfigure(s["rdist"], state="hidden")
                state["mode"][k] = "box"

            # 射线（去掉头点小圆，省一个 item）
            hd = bp.get(6, (cx, y0))
            c.coords(s["ray"], cw / 2.0, 0.0, hd[0], hd[1])
            c.itemconfigure(s["ray"], state="normal", fill=col)

            # 括号框：4 个 L 角（3 点折线）+ 4 个刻度，共 8 个 item
            cc = max(6.0, min(18.0, (x1 - x0) * 0.30, (y1 - y0) * 0.12))
            for it, (px, py, dx, dy) in zip(s["box"], ((x0, y0, 1, 1), (x1, y0, -1, 1),
                                                       (x0, y1, 1, -1), (x1, y1, -1, -1))):
                c.coords(it, px + dx * cc, py, px, py, px, py + dy * cc)
            mx_, my_ = (x0 + x1) / 2.0, (y0 + y1) / 2.0
            tt = 5.0
            for it, sg in zip(s["tick"], ((mx_ - tt, y0, mx_ + tt, y0),
                                          (mx_ - tt, y1, mx_ + tt, y1),
                                          (x0, my_ - tt, x0, my_ + tt),
                                          (x1, my_ - tt, x1, my_ + tt))):
                c.coords(it, *sg)
            c.itemconfigure("bx%d" % k, state="normal", fill=col)

            # 距离
            c.coords(s["dist"], cx, y0 - 47)
            c.itemconfigure(s["dist"], state="normal", fill=col,
                            text="%dm" % int(dist_m))

            if hp is not None and hp_max:
                ratio = max(0.0, min(1.0, hp / hp_max))
                if ratio >= 0.7:
                    hc = "#00FF00"
                elif ratio >= 0.3:
                    hc = "#FFD400"
                else:
                    hc = "#FF3030"
                bw = 80.0
                bx = cx - bw / 2.0
                by = y0 - 38.0
                c.coords(s["hpbg"], bx, by, bx + bw, by + 6)
                c.itemconfigure(s["hpbg"], state="normal")
                c.coords(s["hp"], bx, by, bx + bw * ratio, by + 6)
                c.itemconfigure(s["hp"], state="normal", fill=hc)
                c.coords(s["hpt"], bx + bw + 4, by + 3)
                c.itemconfigure(s["hpt"], state="normal", fill=hc,
                                text="HP-%d" % round(hp))
                ay = by + 8
                ar = 0.0 if body is None else max(0.0, min(1.0, body / 100.0))
                c.coords(s["arbg"], bx, ay, bx + bw, ay + 5)
                c.itemconfigure(s["arbg"], state="normal")
                c.coords(s["ar"], bx, ay, bx + bw * ar, ay + 5)
                c.itemconfigure(s["ar"], state="normal")
                c.coords(s["art"], bx + bw + 4, ay + 2)
                c.itemconfigure(s["art"], state="normal",
                                text="ARM-%d" % int(body or 0))
                state["hpset"].add(k)
            else:
                if k in state["hpset"]:
                    for key in ("hpbg", "hp", "hpt", "arbg", "ar", "art"):
                        c.itemconfigure(s[key], state="hidden")
                    state["hpset"].discard(k)

            # 火柴人：DFS 一条折线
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
                        flat = []
                        for pt in pts:
                            flat.extend(pt)
                        c.coords(s["skel"], *flat)
                        c.itemconfigure(s["skel"], state="normal")
        for kk in list(state["vis"]):
            if kk >= si:
                c.itemconfigure("s%d" % kk, state="hidden")
                state["vis"].discard(kk)
        state["n"], state["nvis"] = len(ents), nvis

    q = queue.Queue(maxsize=1)

    def reader():
        """后台读线程：只做 read_batch + 解析，不碰任何 Tk 对象"""
        while True:
            t0 = time.time()
            try:
                fr = esp.frame()
            except Exception as e:
                fr = None
                print("reader error:", e, flush=True)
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
            time.sleep(0.001)

    threading.Thread(target=reader, daemon=True).start()

    def poll():
        t_s = time.time()
        g = game_client_origin()
        if g and g != state["geom"]:
            state["geom"] = g
            root.geometry("%dx%d+%d+%d" % (g[2], g[3], g[0], g[1]))
        snap = None
        while True:
            try:
                snap = q.get_nowait()
            except queue.Empty:
                break
        age = 0.0
        render_t = 0.0
        if snap is not None:
            fr, rd, ts_snap = snap
            age = time.time() - ts_snap
            if fr is not None:
                state["ok"] += 1
                t_r = time.time()
                render_frame(fr)
                render_t = time.time() - t_r
            else:
                state["fail"] += 1
        t_i = time.time()
        try:
            c.update_idletasks()
        except Exception:
            pass
        idle_t = time.time() - t_i
        if args.debug:
            print("tick t=%.3f rd=%.3f age=%.3f ren=%.3f idl=%.3f ok=%d fail=%d n=%d vis=%d items=%d canvas=%dx%d bbox=%s" %
                  (time.time() - t_s, (snap[1] if snap else 0.0), age, render_t, idle_t,
                   state["ok"], state["fail"],
                   state["n"], state["nvis"], len(c.find_all()), c.winfo_width(), c.winfo_height(),
                   str(c.bbox("all"))), flush=True)
        if snap is not None:
            root.after_idle(poll)      # 有数据：立刻下一帧，避开 Tk after 的 ~15ms 粒度
        else:
            root.after(1, poll)

    poll()
    root.mainloop()


if __name__ == '__main__':
    main()
