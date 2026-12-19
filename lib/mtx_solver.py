# -*- coding: utf-8 -*-
r"""
ViewProj 矩阵校验 / 求解

背景（社区结论 + 我们两次踩坑）：
  ViewProj 有 11 个有效自由度；一组「世界坐标 ↔ 屏幕像素」只给 2 个方程，
  所以**单点匹配必然误判**（静态常量块会大量通过）。
  正确做法：
    · 校验候选矩阵：至少两个相距较远的对应点（4 个方程）+ 行正交约束
    · 直接求解：需要 ≥6 组非共面对应（DLT），否则只能校验

本模块提供：
    project(mat, world, w, h)                单个点投影
    reproj_errors(mat, pairs, w, h)          多组对应的重投影误差
    filter_candidates(mats, pairs, tol)      按"所有点都误差<tol"筛
    orthonormality(mat)                       旋转部分正交性检查
    solve_dlt(pairs, w, h)                   ≥6 组对应的最小二乘求解

用法（命令行）：
    python lib\mtx_solver.py selftest
    python lib\mtx_solver.py check --addr 0x11C947110 --pairs logs\pairs.json
    python lib\mtx_solver.py solve --pairs logs\pairs.json
"""

from __future__ import annotations

import json
import math
import os
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)


def project(mat, world, w, h):
    """mat: 16 floats 行主序；world: (x,y,z) → 屏幕 (sx,sy) 或 None"""
    x, y, z = world
    m = mat
    sw = m[12] * x + m[13] * y + m[14] * z + m[15]
    if sw <= 1e-6:
        return None
    sx = (m[0] * x + m[1] * y + m[2] * z + m[3]) / sw
    sy = (m[4] * x + m[5] * y + m[6] * z + m[7]) / sw
    return (sx * w * 0.5 + w * 0.5, -sy * h * 0.5 + h * 0.5)


def reproj_errors(mat, pairs, w=1536, h=864):
    """pairs: [{'world':[x,y,z], 'screen':[sx,sy], 'name':?}...]"""
    out = []
    for p in pairs:
        s = project(mat, p["world"], w, h)
        if s is None:
            out.append((p.get("name", "?"), 1e9, None))
            continue
        err = math.hypot(s[0] - p["screen"][0], s[1] - p["screen"][1])
        out.append((p.get("name", "?"), err, s))
    return out


def filter_candidates(mats, pairs, tol=25.0, w=1536, h=864):
    keep = []
    for m in mats:
        errs = reproj_errors(m, pairs, w, h)
        if all(e <= tol for _, e, _ in errs):
            keep.append((max(e for _, e, _ in errs), m))
    keep.sort(key=lambda t: t[0])
    return keep


def orthonormality(mat):
    """返回 (|r0|, |r1|, |r0·r1|)，值越接近 (1,1,0) 越像视图矩阵的旋转部分"""
    r0 = np.array(mat[0:3], dtype=float)
    r1 = np.array(mat[4:7], dtype=float)
    return float(np.linalg.norm(r0)), float(np.linalg.norm(r1)), float(abs(np.dot(r0, r1)))


def solve_dlt(pairs, w=1536, h=864):
    """
    ≥6 组对应 → 最小二乘求 3x4 投影矩阵（11 自由度）
    返回 16 floats（最后一行补 [0,0,0,1] 以兼容 project()）
    """
    if len(pairs) < 6:
        raise ValueError("DLT 需要至少 6 组对应（当前 %d）" % len(pairs))
    A = []
    for p in pairs:
        x, y, z = p["world"]
        # 屏幕 → 归一化坐标
        u = (p["screen"][0] - w * 0.5) / (w * 0.5)
        v = -(p["screen"][1] - h * 0.5) / (h * 0.5)
        A.append([x, y, z, 1, 0, 0, 0, 0, -u * x, -u * y, -u * z, -u])
        A.append([0, 0, 0, 0, x, y, z, 1, -v * x, -v * y, -v * z, -v])
    A = np.array(A, dtype=float)
    _, _, vt = np.linalg.svd(A)
    p = vt[-1]
    m = [float(t) for t in p[0:4]] + [float(t) for t in p[4:8]] + \
        [float(t) for t in p[8:12]] + [0.0, 0.0, 0.0, 1.0]
    return m


def selftest():
    print("[solver] 自测：构造已知矩阵 → 生成对应 → 校验能否识别真伪")
    W, H = 1536, 864
    # 与 project() 的约定对齐：screen = (m0..m2·p + m3) / (m12..m14·p + m15)
    yaw = math.radians(90.0)
    cy, sy = math.cos(yaw), math.sin(yaw)
    r0 = (cy, sy, 0.0)            # forward
    r1 = (-sy, cy, 0.0)           # right
    r2 = (0.0, 0.0, 1.0)          # up
    cam = (1000.0, 2000.0, 300.0)
    fov = 90.0
    tan_h = math.tan(math.radians(fov) / 2)
    asp = W / H
    kx = tan_h * asp              # 水平缩放
    ky = tan_h

    def d3(v):
        return v[0] * cam[0] + v[1] * cam[1] + v[2] * cam[2]

    true_mat = [
        r1[0] / kx, r1[1] / kx, r1[2] / kx, -d3(r1) / kx,     # x 分子
        r2[0] / ky, r2[1] / ky, r2[2] / ky, -d3(r2) / ky,     # y 分子（屏幕 y 反向由 project 处理）
        r0[0], r0[1], r0[2], -d3(r0),                          # （保留一行空位）
        r0[0], r0[1], r0[2], -d3(r0),                          # 分母行 = 深度
    ]
    # 用"投影 + 透视除法"的简化式构造屏幕点
    def scr(p):
        v = (p[0] - cam[0], p[1] - cam[1], p[2] - cam[2])
        dep = v[0] * r0[0] + v[1] * r0[1] + v[2] * r0[2]
        rt = v[0] * r1[0] + v[1] * r1[1] + v[2] * r1[2]
        up = v[0] * r2[0] + v[1] * r2[1] + v[2] * r2[2]
        th = math.tan(math.radians(90) / 2)
        return (W / 2 + (rt / (dep * th * (W / H))) * W / 2, H / 2 - (up / (dep * th)) * H / 2)

    # 注意：y 不能等于相机 y，否则深度=0（相机朝向 +Y）
    worlds = [(1200, 2600, 100), (1500, 2300, 120), (1000, 3000, 90)]
    pairs = [{"world": p, "screen": scr(p), "name": "P%d" % i} for i, p in enumerate(worlds)]

    # ① 真矩阵应全部通过
    fake = [m * 1.0001 for m in true_mat]
    fake[3] += 5000.0          # 明显偏移的假矩阵
    keep = filter_candidates([true_mat, fake], pairs, tol=20.0, w=W, h=H)
    print("     真矩阵通过? %s（%d 个候选留下）" % (keep and keep[0][1] is true_mat, len(keep)))
    ok1 = bool(keep) and keep[0][0] < 1.0

    # ② 单点判据会误判：只用第一个点，假矩阵也可能通过
    one = [pairs[0]]
    errs_fake_one = reproj_errors(fake, one, W, H)[0][1]
    errs_fake_all = max(e for _, e, _ in reproj_errors(fake, pairs, W, H))
    print("     假矩阵：单点误差 %.1fpx，三点最大误差 %.1fpx" % (errs_fake_one, errs_fake_all))
    ok2 = errs_fake_one < errs_fake_all      # 单点更容易蒙混 → 证明单点不可靠

    # ③ 正交性检查
    o = orthonormality(true_mat)
    print("     正交性 (|r0|,|r1|,r0·r1) = (%.3f, %.3f, %.3f)" % o)
    # ViewProj 的行被 1/(tan*aspect) 和 1/tan 缩放，所以 |r0|*aspect ≈ |r1|
    ok3 = abs(o[0] * asp - o[1]) < 1e-3 and abs(o[2]) < 1e-6

    print("[solver] 自测结果：%s" % ("通过" if (ok1 and ok2 and ok3) else "失败"))
    return 0 if (ok1 and ok2 and ok3) else 1


def main():
    if len(sys.argv) < 2:
        print("用法: mtx_solver.py selftest | check --addr 0x.. --pairs file | solve --pairs file")
        return 1
    cmd = sys.argv[1]
    if cmd == "selftest":
        return selftest()

    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("--addr", default=None)
    ap.add_argument("--pairs", default=None)
    ap.add_argument("--tol", type=float, default=25.0)
    ap.add_argument("--w", type=int, default=1536)
    ap.add_argument("--h", type=int, default=864)
    a = ap.parse_args()

    pairs = json.load(open(a.pairs)) if a.pairs else []
    if a.cmd == "solve":
        m = solve_dlt(pairs, a.w, a.h)
        print("求解得到的矩阵：")
        for i in range(4):
            print("  [%10.4f %10.4f %10.4f %10.4f]" % tuple(m[i * 4:i * 4 + 4]))
        for name, err, s in reproj_errors(m, pairs, a.w, a.h):
            print("    %s 重投影误差 %.2f px → %s" % (name, err, s))
        return 0

    if a.cmd == "check":
        if not a.addr:
            print("check 需要 --addr")
            return 1
        from lib.drv import Driver
        drv = Driver()
        if not drv.alive():
            print("驱动不在线")
            return 1
        b = drv.read(int(a.addr, 0), 64)
        if not b:
            print("读不到矩阵")
            return 1
        mat = list(struct.unpack("<16f", b))
        o = orthonormality(mat)
        print("正交性 (|r0|,|r1|,r0·r1) = (%.4f, %.4f, %.4f)" % o)
        for name, err, s in reproj_errors(mat, pairs, a.w, a.h):
            print("    %s 误差 %.2f px → %s" % (name, err, s))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
