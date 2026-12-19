# -*- coding: utf-8 -*-
r"""
相机版 W2S（UE4 基向量 + 横向 FOV）

修正记录（2026-12-15，物理分辨率 1024x768 客户区实测校准）：
  · UE 中 Pitch 抬头为正 → forward.z = +sin(pitch)
    旧实现写成 -sin，等价于 pitch 取反；roll=0 时 right = (-sin yaw, cos yaw, 0)
    up = (-sin p cos y, -sin p sin y, cos p)
  · POV 的 FOV 是**横向 FOV**（103°），纵向 FOV = 2*atan(tan(hfov/2) * H/W)
  · 渲染视口 16:9，按客户区高度铺满：H = clientH, W = H * aspect
    在 4:3 窗口里水平居中裁切，offset.x = (clientW - W) / 2, offset.y = 0
  · Pawn+0x180 的 z 是胶囊体中心，头顶 ≈ +90，脚底 ≈ -90

用法：
    python tools\camw2s.py --addr 0x... --fov 103
"""

from __future__ import annotations

import argparse
import math
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)


def make_view(pos, pitch, yaw, roll=0.0):
    """返回行主序 4x4 view 矩阵：第0行 forward，第1行 right，第2行 up"""
    sp, cp = math.sin(math.radians(pitch)), math.cos(math.radians(pitch))
    sy, cy = math.sin(math.radians(yaw)), math.cos(math.radians(yaw))
    sr, cr = math.sin(math.radians(roll)), math.cos(math.radians(roll))
    fwd = (cp * cy, cp * sy, sp)
    right = (-sy, cy, 0.0)
    up = (-sp * cy, -sp * sy, cp)
    if roll:
        r2 = (cr * right[0] + sr * up[0], cr * right[1] + sr * up[1], cr * right[2] + sr * up[2])
        u2 = (-sr * right[0] + cr * up[0], -sr * right[1] + cr * up[1], -sr * right[2] + cr * up[2])
        right, up = r2, u2
    m = [[0.0] * 4 for _ in range(4)]
    for i, a in enumerate((fwd, right, up)):
        m[i][0], m[i][1], m[i][2] = a
        m[i][3] = -(a[0] * pos[0] + a[1] * pos[1] + a[2] * pos[2])
    m[3][3] = 1.0
    return m


def project(p, view, fov_h_deg, w, h):
    """fov_h_deg 是横向 FOV；返回视口内像素坐标，depth<1 返回 None"""
    x, y, z = p
    depth = x * view[0][0] + y * view[0][1] + z * view[0][2] + view[0][3]
    right = x * view[1][0] + y * view[1][1] + z * view[1][2] + view[1][3]
    up = x * view[2][0] + y * view[2][1] + z * view[2][2] + view[2][3]
    if depth < 1.0:
        return None
    th = math.tan(math.radians(fov_h_deg) / 2.0)
    if not (th > 1e-9):
        return None
    nx = right / (depth * th)
    ny = up / (depth * th * (h / w))
    rx = w * 0.5 + nx * w * 0.5
    ry = h * 0.5 - ny * h * 0.5
    if not (math.isfinite(rx) and math.isfinite(ry)):
        return None
    return (rx, ry)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--fov", type=float, default=103.0, help="横向 FOV")
    ap.add_argument("--w", type=int, default=1365)
    ap.add_argument("--h", type=int, default=768)
    args = ap.parse_args()
    from lib.drv import Driver
    drv = Driver()
    A = int(args.addr, 0)
    b = drv.read_batch([(A, 0x80)], timeout=0.6)[0]
    if not b:
        sys.exit("POV 读不到")
    f = struct.unpack_from("<24f", b, 0)
    loc = f[0:3]
    rot = f[6:9]
    print("[cam] loc=%s rot=%s fov=%.1f" % (loc, rot, f[12]))
    view = make_view(loc, rot[0], rot[1], rot[2])
    print("      center ->", project(loc, view, args.fov, args.w, args.h))
    return 0


if __name__ == "__main__":
    sys.exit(main())
