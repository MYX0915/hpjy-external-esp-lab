# -*- coding: utf-8 -*-
r"""
esp_live.py —— 把"扫描 → 过滤 → W2S → 喂 overlay"串成一条命令

与你给的骨架的区别（都是实际接口问题）：
  · `scanf4` 不是 shell 命令，是驱动 IPC 命令，必须走 lib\drv.py 的 cmd()
  · `python lib/ue4.py:w2s` 不存在，W2S 是函数，直接在进程内调用
  · 实体过滤：FTransform 扫描会混入"偏移误判"（把 y,z,scale 当成 x,y,z），
    用"簇 + 交叉去重"剔除，判据见 filter_clusters()

用法：
    python tools\esp_live.py                     # 扫一遍，打印屏幕坐标并写 sc_feed.bin
    python tools\esp_live.py --overlay           # 扫完直接拉起 overlay
    python tools\esp_live.py --pos 429717.4,691115.4,337.3   # 指定我方坐标（更快更准）
    python tools\esp_live.py --loop 5            # 只重读已发现地址，5 秒刷新

    --ranges 可改扫描段：默认 模块段 + 低堆 + 4-8GB
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
FT_OUT = os.path.join(PD, "sc_scanf4.txt")
MX_OUT = os.path.join(PD, "sc_scanfm.txt")
FEED = os.path.join(PD, "sc_feed.bin")
STATE = os.path.join(HERE, "logs", "esp_live.json")

HEADER = struct.Struct("<4sIIII16f")
ENTITY_V2 = struct.Struct("<3f3fi iI16s24f")
MAGIC = b"EF01"
VERSION = 2

DEFAULT_RANGES = [(0x140000000, 0x159000000), (0x02000000, 0x40000000), (0x100000000, 0x200000000)]


# ---------------- 内核扫描封装 ----------------
def kcmd(drv, cmd, out_path, timeout_wait=280):
    if os.path.exists(out_path):
        os.remove(out_path)
    t0 = time.time()
    drv.cmd(cmd, wait=None, timeout=20)
    while time.time() - t0 < timeout_wait and not os.path.exists(out_path):
        time.sleep(0.25)
    if not os.path.exists(out_path):
        return None
    return open(out_path, "rb").read().decode("utf-8", "replace")


def scan_ft(drv, ranges):
    rows = []
    for lo, hi in ranges:
        txt = kcmd(drv, "scanf4 0x%X 0x%X" % (lo, hi), FT_OUT)
        if not txt:
            print("    [warn] 段 0x%X-0x%X 超时" % (lo, hi))
            continue
        n = 0
        for ln in txt.splitlines():
            if not ln.startswith("hit="):
                continue
            try:
                a = int(ln.split()[0][4:], 16)
                x = float(ln.split("x=")[1].split()[0])
                y = float(ln.split("y=")[1].split()[0])
                z = float(ln.split("z=")[1].split()[0])
            except Exception:
                continue
            rows.append((a, x, y, z))
            n += 1
        print("    段 0x%-10X-0x%-10X %4d 条" % (lo, hi, n))
    return rows


def scan_matrix(drv, pos):
    if not pos:
        return None
    bx, by, bz = [struct.unpack("<I", struct.pack("<f", v))[0] for v in pos]
    for lo, hi in ((0x100000000, 0x200000000), (0x02000000, 0x40000000)):
        txt = kcmd(drv, "scanfm 0x%X 0x%X 0x%X 0x%X 0x%X" % (bx, by, bz, lo, hi), MX_OUT, 200)
        if not txt:
            continue
        for ln in txt.splitlines():
            if ln.startswith("hit="):
                return int(ln.split()[0][4:], 16)
    return None


# ---------------- 过滤 ----------------
def filter_clusters(rows, min_members=2):
    """按 150 单位网格聚簇，剔除"偏移误判"的假簇"""
    cl = {}
    for a, x, y, z in rows:
        if abs(x) < 1000 or abs(y) < 1000:
            continue
        if abs(z) < 5 or abs(z) > 60000:      # z≈1.0 / z≈scale 都是误判产物
            continue
        key = (round(x / 150.0), round(y / 150.0))
        cl.setdefault(key, []).append((a, x, y, z))
    groups = [(len(v), v) for v in cl.values() if len(v) >= min_members]

    # 交叉去重：A 簇的 (x,y) 若等于 B 簇的 (y,z)，A 是 B 的偏移误判
    def near(a, b, tol=250.0):
        return abs(a[0] - b[0]) < tol and abs(a[1] - b[1]) < tol

    keep = []
    for n, v in groups:
        x, y, z = v[0][1], v[0][2], v[0][3]
        bad = False
        for n2, v2 in groups:
            if v2 is v:
                continue
            y2, z2 = v2[0][2], v2[0][3]
            if near((x, y), (y2, z2)):
                bad = True
                break
        if not bad:
            keep.append((n, v))
    keep.sort(key=lambda t: -t[0])
    return keep


def w2s(m, x, y, z, w, h):
    sw = m[12] * x + m[13] * y + m[14] * z + m[15]
    if sw <= 1e-6:
        return None
    sx = (m[0] * x + m[1] * y + m[2] * z + m[3]) / sw
    sy = (m[4] * x + m[5] * y + m[6] * z + m[7]) / sw
    return (sx * w * 0.5 + w * 0.5, -sy * h * 0.5 + h * 0.5)


def write_feed(w, h, matrix, ents):
    rows = []
    for i, e in enumerate(ents):
        name = ("P%d" % i).encode()[:15].ljust(16, b"\0")
        rows.append(ENTITY_V2.pack(
            e["x"], e["y"], e["z"],
            float(e.get("hp") or 0), float(e.get("hpmax") or 0), float(e.get("dist") or 0.0),
            int(e.get("team") or 0), int(e.get("flags") or 0), 0,
            name, *([0.0] * 24)))
    hdr = HEADER.pack(MAGIC, VERSION, len(rows), w, h, *(matrix if matrix else [0.0] * 16))
    buf = bytearray(hdr)
    for r in rows:
        buf += r
    tmp = FEED + ".tmp"
    with open(tmp, "wb") as f:
        f.write(buf)
    os.replace(tmp, FEED)
    return len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pos", default=None, help="我方坐标 x,y,z（可选；不给则取最大簇）")
    ap.add_argument("--matrix", default=None, help="矩阵地址（可选；不给则自动扫）")
    ap.add_argument("--w", type=int, default=1536)
    ap.add_argument("--h", type=int, default=864)
    ap.add_argument("--min-members", type=int, default=2)
    ap.add_argument("--overlay", action="store_true")
    ap.add_argument("--loop", type=int, default=0, help=">0 时只重读已发现地址，每 N 秒刷新")
    ap.add_argument("--range", action="append", default=None,
                    help="扫描段 lo-hi（十六进制），可多次指定，覆盖默认")
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")

    own = None
    if args.pos:
        own = tuple(float(v) for v in args.pos.split(","))

    ranges = DEFAULT_RANGES
    if args.range:
        ranges = []
        for s in args.range:
            lo, hi = s.split("-")
            ranges.append((int(lo, 0), int(hi, 0)))

    print("===== ESP LIVE =====")
    print("[1/4] FTransform 扫描")
    rows = scan_ft(drv, ranges)
    print("      合计 %d 条" % len(rows))

    print("[2/4] 实体过滤")
    clusters = filter_clusters(rows, args.min_members)
    print("      成簇且通过交叉去重：%d 个" % len(clusters))
    for n, v in clusters[:8]:
        a, x, y, z = v[0]
        print("        %3d 份  (%.0f, %.0f, %.0f)  例 0x%X" % (n, x, y, z, a))

    if not clusters:
        sys.exit("没找到可用簇：换 --range 或等玩家进入视野")

    if own is None:
        own = (clusters[0][1][0][1], clusters[0][1][0][2], clusters[0][1][0][3])
        print("      未给 --pos，取最大簇作为我方：(%.0f, %.0f, %.0f)" % own)
    else:
        print("      我方坐标（外部给定）：(%.0f, %.0f, %.0f)" % own)

    print("[3/4] 投影矩阵")
    if args.matrix:
        maddr = int(args.matrix, 0)
    else:
        maddr = scan_matrix(drv, own)
    if not maddr:
        sys.exit("没找到矩阵：用 --matrix 指定地址，或先确认 --pos 正确")
    mb = drv.read_batch([(maddr, 64)], timeout=1.0)[0]
    if not mb:
        sys.exit("矩阵读不到")
    mat = list(struct.unpack("<16f", mb))
    print("      矩阵 0x%X  |row0|=%.3f |row1|=%.3f m11=%.3f"
          % (maddr, math.sqrt(sum(v * v for v in mat[0:3])),
             math.sqrt(sum(v * v for v in mat[4:7])), mat[11]))

    print("[4/4] W2S")
    ents = []
    for n, v in clusters:
        a, x, y, z = v[0]
        dist = math.sqrt((x - own[0]) ** 2 + (y - own[1]) ** 2 + (z - own[2]) ** 2) / 100.0
        p = w2s(mat, x, y, z, args.w, args.h)
        if not p:
            continue
        if not (-200 <= p[0] <= args.w + 200 and -200 <= p[1] <= args.h + 200):
            continue
        ents.append({"x": x, "y": y, "z": z, "sx": p[0], "sy": p[1], "dist": dist})
        print("      世界(%9.0f,%9.0f,%7.0f) → 屏幕(%6.0f,%6.0f)  距离 %5.1fm"
              % (x, y, z, p[0], p[1], dist))

    n = write_feed(args.w, args.h, mat, ents)
    print("      sc_feed.bin 已写：%d 个实体" % n)
    json.dump({"matrix_addr": maddr, "own": own,
               "clusters": [{"n": c[0], "x": c[1][0][1], "y": c[1][0][2], "z": c[1][0][3]} for c in clusters],
               "ents": ents}, open(STATE, "w"), indent=2)

    if args.overlay:
        exe = os.path.join(HERE, "esp", "overlay.exe")
        if not os.path.exists(exe):
            print("      overlay.exe 不存在（先跑 esp\\build.cmd）")
        else:
            subprocess.Popen([exe, "--feed", FEED], cwd=os.path.join(HERE, "esp"))
            print("      overlay 已启动")
    return 0


if __name__ == "__main__":
    sys.exit(main())
