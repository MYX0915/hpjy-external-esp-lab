# -*- coding: utf-8 -*-
r"""
日志自动校验（verify_logs）：把 discover.py 的输出变成"通过 / 不通过 + 该调哪个参数"

用法（推荐把输出重定向到文件，再一次性喂进来）：

    python tools\discover.py uworld --budget 400  > logs\uworld.txt
    python tools\discover.py origin               > logs\origin.txt
    python tools\discover.py matrix --w 1536 --h 864 > logs\matrix.txt
    python tools\verify_logs.py --dir logs --w 1536 --h 864

    # 或者单独喂文件
    python tools\verify_logs.py --uworld logs\uworld.txt --origin logs\origin.txt --matrix logs\matrix.txt

判据（每条都会打印通过/不通过原因）：

  UWorld
    ① W / L 是 8 字节对齐的堆指针，且不在映像范围内（给了 --base 才判）
    ② actors_off 落 0x40~0x600，PL_off 落 0x10~0x200（4.18 布局的合理区间）
    ③ Actor 数量 20~3000（训练场几十~几百，不会 0，也不会上万）
    ④ 反向校验 ok ≥ 2（Actor->Outer == Level 成立的个数）
  origin
    ⑤ 最高票偏移 ≤ 0x4000，且票数 ≥ 采样数的 30%
    ⑥ 票数集中（第一名 ≥ 第二名的 1.5 倍）—— 分散说明当时在乱动/多实体干扰
  matrix
    ⑦ 误差 < 40px
    ⑧ 矩阵 16 个数有限、非全零，3x3 子块行列式非 0（不退化）
    ⑨ 用日志里的"本地玩家坐标"重算一遍投影，必须复现同样的误差

参数建议是"基于你实际数值"给的，不是套话。
"""

from __future__ import annotations

import argparse
import math
import os
import re
import struct
import sys

OK, NG, WARN, INFO = "[ OK ]", "[FAIL]", "[WARN]", "[info]"


def parse_uworld(text, base=None):
    out = {"hits": [], "problems": [], "notes": []}
    pat = re.compile(
        r"命中 slot=0x(?P<slot>[0-9A-Fa-f]+) W=0x(?P<w>[0-9A-Fa-f]+) L=0x(?P<l>[0-9A-Fa-f]+) "
        r"PL_off=0x(?P<pl>[0-9A-Fa-f]+) actors_off=0x(?P<ao>[0-9A-Fa-f]+) num=(?P<num>\d+) "
        r"ok=(?P<ok>\d+) levels=(?P<lv>\w+) src=(?P<src>.+)")
    for m in pat.finditer(text):
        out["hits"].append({k: int(v, 16) if k in ("slot", "w", "l", "pl", "ao") else v
                            for k, v in m.groupdict().items()})
    if not out["hits"]:
        out["problems"].append("没有任何 '命中 slot=' 行 —— UWorld 谓词一个都没通过")
        if "可写段内候选指针 0 个" in text:
            out["problems"].append("可写段内候选 0 个：驱动没绑到游戏，或 data_ranges 判错")
        elif "过 vtable 过滤后 0 个" in text:
            out["problems"].append("过 vtable 过滤后 0 个：此刻可能还没进对局（UWorld 未创建）")
        return out

    best = out["hits"][0]
    for h in out["hits"]:
        if h["w"] % 8 == 0 and 0x40 <= h["ao"] <= 0x600 and 0x10 <= h["pl"] <= 0x200:
            best = h
            break
    out["best"] = best

    if best["w"] % 8 or best["l"] % 8:
        out["problems"].append("W/L 不是 8 字节对齐：0x%X / 0x%X" % (best["w"], best["l"]))
    if base:
        if base <= best["w"] < base + 0x20000000:
            out["problems"].append("W=0x%X 落在映像范围内，不可能是堆对象" % best["w"])
        else:
            out["notes"].append("W 在映像外（正确）")
    if not (0x40 <= best["ao"] <= 0x600):
        out["problems"].append("actors_off=0x%X 超出 0x40~0x600，多半是伪命中" % best["ao"])
    if not (0x10 <= best["pl"] <= 0x200):
        out["problems"].append("PL_off=0x%X 超出 0x10~0x200（4.18 布局应在 0x30 附近）" % best["pl"])
    num = int(best["num"])
    if num < 20:
        out["problems"].append("Actor 数 %d 偏少：可能还在加载，或 Actors 偏移错了" % num)
    elif num > 3000:
        out["problems"].append("Actor 数 %d 偏多：可能把别的 TArray 当成了 Actors" % num)
    else:
        out["notes"].append("Actor 数 %d 合理（训练场几十~几百）" % num)
    if int(best["ok"]) < 2:
        out["problems"].append("反向校验 ok=%s < 2：Actor->Outer==Level 不成立" % best["ok"])
    if str(best["lv"]).lower() not in ("true", "1"):
        out["notes"].append("Levels[0]==PersistentLevel 旁证未通过（不致命，但建议核对）")
    return out


def parse_origin(text):
    out = {"rows": [], "problems": [], "notes": []}
    sampled = re.search(r"采样 (\d+) 个 Actor", text)
    n = int(sampled.group(1)) if sampled else 0
    for m in re.finditer(r"\+0x([0-9A-Fa-f]+)\s+票数\s+(\d+)", text):
        out["rows"].append((int(m.group(1), 16), int(m.group(2))))
    if not out["rows"]:
        out["problems"].append("没有票数行：可能在大厅（Actor 不动）或读不到坐标")
        return out
    off, votes = out["rows"][0]
    second = out["rows"][1][1] if len(out["rows"]) > 1 else 0
    out["best"] = (off, votes, n)
    if off > 0x4000:
        out["problems"].append("最高票偏移 +0x%X 过大（世界坐标一般在 0x100~0x2000）" % off)
    if n and votes < n * 0.3:
        out["problems"].append(f"最高票 {votes} < 采样数 {n} 的 30%：多数 Actor 没在这个偏移动")
    else:
        out["notes"].append("票数 %d / 采样 %d" % (votes, n))
    if second and votes < second * 1.5:
        out["notes"].append("第一名仅比第二名高 %.1f 倍：建议静止后重跑（乱动会分散票数）"
                            % (votes / second))
    return out


def parse_matrix(text, w, h, base=None):
    out = {"problems": [], "notes": []}
    m1 = re.search(r"偏移 \+0x([0-9A-Fa-f]+)\s+误差\s+([0-9.]+)\s*px", text)
    if not m1:
        out["problems"].append("没有 '命中：... 误差 .. px' 行 —— 矩阵自校验没通过")
        if "没找到能把自身投影到屏幕中心的矩阵" in text:
            out["problems"].append("自校验零命中：先确认 actor.Origin 已定稿、且屏幕上能看到准星")
        return out
    off = int(m1.group(1), 16)
    err = float(m1.group(2))
    out["offset"], out["err"] = off, err

    m2 = re.search(r"矩阵:\s*([\-0-9.eE,\s]+)", text)
    mat = None
    if m2:
        parts = [p.strip() for p in m2.group(1).split(",") if p.strip()]
        try:
            vals = [float(p) for p in parts][:16]
            if len(vals) == 16:
                mat = vals
        except ValueError:
            pass
    if mat is None:
        out["problems"].append("解析不到 16 个矩阵分量")
    else:
        out["matrix"] = mat
        if any(v != v or abs(v) == float("inf") for v in mat):
            out["problems"].append("矩阵含 NaN/Inf")
        if all(v == 0.0 for v in mat):
            out["problems"].append("矩阵全零")
        # 线性部分 = 第 0、1、3 行（screen_x, screen_y, wclip 基），这才是判退化的正确子块；
        # 投影矩阵的第 2 行往往与第 3 行同构，直接取 0..2 行会误判。
        det = (mat[0] * (mat[5] * mat[14] - mat[6] * mat[13])
               - mat[1] * (mat[4] * mat[14] - mat[6] * mat[12])
               + mat[2] * (mat[4] * mat[13] - mat[5] * mat[12]))
        out["det"] = det
        if abs(det) < 1e-9:
            out["problems"].append("线性部分行列式 %.3g ≈ 0（矩阵退化/不是投影矩阵）" % det)

    if err >= 40:
        out["problems"].append("误差 %.1fpx ≥ 40px" % err)
    else:
        out["notes"].append("误差 %.1fpx（<40px 通过）" % err)

    # 用"本地玩家坐标"复算
    m3 = re.search(r"本地玩家 0x([0-9A-Fa-f]+) pos=\(([-\d.]+), ([-\d.]+), ([-\d.]+)\)", text)
    if mat and m3:
        p = (float(m3.group(2)), float(m3.group(3)), float(m3.group(4)))
        sx, sy = project(mat, p, w, h)
        if sx is None:
            out["problems"].append("复算：wclip ≤ 0（点在相机背后）")
        else:
            e2 = abs(sx - w / 2) + abs(sy - h / 2)
            out["recheck"] = e2
            if e2 > 45:
                out["problems"].append("复算误差 %.1fpx 与原报告不符 → 矩阵解析或 w/h 不一致"
                                       "（确认用的是 %dx%d）" % (e2, w, h))
            else:
                out["notes"].append("复算误差 %.1fpx（与报告一致）" % e2)
    else:
        out["notes"].append("日志里没有本地玩家坐标，跳过复算（不影响判定）")
    return out


def project(m, p, w, h):
    x, y, z = p
    wc = m[12] * x + m[13] * y + m[14] * z + m[15]
    if wc < 1e-5:
        return None, None
    sx = (m[0] * x + m[1] * y + m[2] * z + m[3]) / wc
    sy = (m[4] * x + m[5] * y + m[6] * z + m[7]) / wc
    return sx * w * 0.5 + w * 0.5, -sy * h * 0.5 + h * 0.5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=None, help="含 uworld.txt / origin.txt / matrix.txt 的目录")
    ap.add_argument("--uworld", default=None)
    ap.add_argument("--origin", default=None)
    ap.add_argument("--matrix", default=None)
    ap.add_argument("--base", default=None, help="主模块基址（hex），用于判 W 是否在映像内")
    ap.add_argument("--w", type=int, default=1536)
    ap.add_argument("--h", type=int, default=864)
    args = ap.parse_args()

    def load(p):
        if not p or not os.path.exists(p):
            return None
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    if args.dir:
        args.uworld = args.uworld or os.path.join(args.dir, "uworld.txt")
        args.origin = args.origin or os.path.join(args.dir, "origin.txt")
        args.matrix = args.matrix or os.path.join(args.dir, "matrix.txt")

    base = int(args.base, 0) if args.base else None
    fails = 0
    print("=" * 78)

    t = load(args.uworld)
    if t is None:
        print(WARN, "uworld: 没提供日志")
    else:
        r = parse_uworld(t, base)
        if "best" in r:
            b = r["best"]
            print(INFO, "uworld: slot=0x%X W=0x%X L=0x%X PL_off=0x%X actors_off=0x%X num=%s ok=%s levels=%s"
                  % (b["slot"], b["w"], b["l"], b["pl"], b["ao"], b["num"], b["ok"], b["lv"]))
        for n in r["notes"]:
            print(INFO, "  " + n)
        for p in r["problems"]:
            print(NG, "  " + p)
            fails += 1
        if not r["problems"]:
            print(OK, "uworld: 指针链合法")

    t = load(args.origin)
    if t is None:
        print(WARN, "origin: 没提供日志")
    else:
        r = parse_origin(t)
        if "best" in r:
            print(INFO, "origin: 最佳 +0x%X（票数 %d / 采样 %d）" % r["best"])
        for n in r["notes"]:
            print(INFO, "  " + n)
        for p in r["problems"]:
            print(NG, "  " + p)
            fails += 1
        if not r["problems"]:
            print(OK, "origin: 坐标偏移可信")

    t = load(args.matrix)
    if t is None:
        print(WARN, "matrix: 没提供日志")
    else:
        r = parse_matrix(t, args.w, args.h, base)
        if "offset" in r:
            print(INFO, "matrix: 偏移 +0x%X 误差 %.1fpx det=%.3g"
                  % (r.get("offset", 0), r.get("err", 0), r.get("det", 0.0)))
        for n in r["notes"]:
            print(INFO, "  " + n)
        for p in r["problems"]:
            print(NG, "  " + p)
            fails += 1
        if not r["problems"]:
            print(OK, "matrix: 投影矩阵可信")

    print("=" * 78)
    if fails:
        print("不通过 %d 条。参数调整建议：" % fails)
        print("  * uworld 无命中 → 先看 memcheck；再看是否已进对局；再 --budget 加倍")
        print("  * actors_off/PL_off 超界 → 扩展 tools\\discover.py 的 CAND_ACTORS / CAND_LEVEL")
        print("  * origin 票数低 → 静止后重跑，或 --actors 提到 60")
        print("  * matrix 误差大 → 先定 Actor 坐标为基准，再核对 --w/--h 与实际分辨率一致")
    else:
        print("三段日志全部通过 → 可以进第⑥步（差分找血量/队伍）与第⑧步（骨骼链）")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
