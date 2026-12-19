# -*- coding: utf-8 -*-
r"""
用画面验证相机候选：检测角色屏幕位置 + 投影比对

原理：
  · 角色穿粉色外套 → 截图里能稳定分离出它的像素团 → 得到屏幕坐标 (sx, sy)
  · 我方世界坐标已知（ftdiff）
  · 任一候选 POV(loc, rot) 能把世界坐标投影成屏幕坐标
  · 两者误差 < 阈值 → 该候选是真的相机

这个过程不需要"地址稳定"——候选活着的瞬间就能判定真伪。

用法：
    python tools\vision_check.py --pos 428781.7,692745.8,380.3
    python tools\vision_check.py --pos ... --shot logs\screen2.png
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tools"))

from lib.drv import Driver                  # noqa: E402
import screen_cap as SC                     # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
LOGS = os.path.join(HERE, "logs")
CAM_OUT = os.path.join(PD, "sc_scancam.txt")


def find_pink(path):
    """在截图里找粉色像素团（角色外套），返回 (sx, sy, count, bbox)"""
    from PIL import Image
    im = Image.open(path).convert("RGB")
    w, h = im.size
    px = im.load()
    xs, ys, n = [], [], 0
    for y in range(0, h, 2):
        for x in range(0, w, 2):
            r, g, b = px[x, y]
            # 粉色：R 高、G 低、B 中高
            if r > 180 and g < 130 and b > 100 and (r - g) > 90:
                xs.append(x); ys.append(y); n += 1
    if n < 30:
        return None
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    return (sum(xs) / n, sum(ys) / n, n, (x0, y0, x1, y1))


def view_matrix(pos, pitch, yaw, roll=0.0):
    sp, cp = math.sin(math.radians(pitch)), math.cos(math.radians(pitch))
    sy, cy = math.sin(math.radians(yaw)), math.cos(math.radians(yaw))
    sr, cr = math.sin(math.radians(roll)), math.cos(math.radians(roll))
    r0 = (cp * cy, cp * sy, -sp)
    r1 = (sr * sp * cy - cr * sy, sr * sp * sy + cr * cy, sr * cp)
    r2 = (cr * sp * cy + sr * sy, cr * sp * sy - sr * cy, cr * cp)
    return (r0, r1, r2, pos)


def project(vm, p, fov, w, h):
    (r0, r1, r2, cam) = vm
    v = (p[0] - cam[0], p[1] - cam[1], p[2] - cam[2])
    dep = v[0] * r0[0] + v[1] * r0[1] + v[2] * r0[2]
    if dep < 1.0:
        return None
    rt = v[0] * r1[0] + v[1] * r1[1] + v[2] * r1[2]
    up = v[0] * r2[0] + v[1] * r2[1] + v[2] * r2[2]
    th = math.tan(math.radians(fov) / 2)
    asp = w / h
    return (w / 2 + (rt / (dep * th * asp)) * w / 2, h / 2 - (up / (dep * th)) * h / 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", required=True, help="我方世界坐标（脚底）")
    ap.add_argument("--shot", default=os.path.join(LOGS, "screen_v.png"))
    ap.add_argument("--tol", type=float, default=70.0)
    ap.add_argument("--chest", type=float, default=60.0, help="胸口相对脚底的高度")
    ap.add_argument("--fov", type=float, default=90.0)
    args = ap.parse_args()

    px, py, pz = [float(v) for v in args.pos.split(",")]
    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    raw, w, h = SC.grab(0, 0, SC.user32.GetSystemMetrics(0), SC.user32.GetSystemMetrics(1))
    SC.save(raw, w, h, args.shot)
    pink = find_pink(args.shot)
    if not pink:
        sys.exit("截图里没找到粉色角色（可能被挡住/不在画面）")
    sx, sy, n, bbox = pink
    print("[vision] 角色屏幕位置 ≈ (%.0f, %.0f)  像素 %d  bbox=%s" % (sx, sy, n, bbox))

    bx, by, bz = [struct.unpack("<I", struct.pack("<f", v))[0] for v in (px, py, pz)]
    txt = ""
    for lo, hi in ((0x100000000, 0x200000000), (0x02000000, 0x40000000)):
        if os.path.exists(CAM_OUT):
            os.remove(CAM_OUT)
        drv.cmd("scancam 0x%X 0x%X 0x%X 0x%X 0x%X" % (bx, by, bz, lo, hi), wait=None, timeout=20)
        t0 = time.time()
        while time.time() - t0 < 200 and not os.path.exists(CAM_OUT):
            time.sleep(0.25)
        if os.path.exists(CAM_OUT):
            txt += open(CAM_OUT, "rb").read().decode("utf-8", "replace")
    addrs = sorted({int(m, 16) for m in re.findall(r"hit=0x([0-9A-Fa-f]+)", txt)})
    print("[vision] 相机候选 %d 个" % len(addrs))

    best = []
    for k in range(0, len(addrs), 128):
        part = addrs[k:k + 128]
        res = drv.read_batch([(a, 28) for a in part], timeout=0.4)
        for a, b in zip(part, res):
            if not b or len(b) != 28:
                continue
            loc = struct.unpack_from("<3f", b, 0)
            rot = struct.unpack_from("<3f", b, 12)
            if abs(rot[0]) > 89.5 or abs(rot[1]) > 180.5 or abs(rot[2]) > 25:
                continue
            for dz, tag in ((args.chest, "chest"), (0.0, "feet")):
                vm = view_matrix(loc, rot[0], rot[1], rot[2])
                p = project(vm, (px, py, pz + dz), args.fov, w, h)
                if not p:
                    continue
                err = math.hypot(p[0] - sx, p[1] - sy)
                if err < args.tol:
                    best.append((err, a, tag, loc, rot, p))
    best.sort(key=lambda t: t[0])
    print("[vision] 通过画面验证的候选：%d 个" % len(best))
    for err, a, tag, loc, rot, p in best[:10]:
        print("    0x%-12X err=%5.1fpx (%s) cam=(%.0f,%.0f,%.0f) rot=(%.1f,%.1f,%.1f)"
              % (a, err, tag, loc[0], loc[1], loc[2], rot[0], rot[1], rot[2]))
    if best:
        json.dump({"addr": best[0][1], "err": best[0][0], "cam": best[0][3],
                   "rot": best[0][4]}, open(os.path.join(LOGS, "vision_pick.json"), "w"))
        print("\n[vision] ★ 已存 logs\\vision_pick.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
