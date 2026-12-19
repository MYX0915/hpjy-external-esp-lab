# -*- coding: utf-8 -*-
r"""
生成一份 v2 feed（带骨骼）用于离线验证 overlay 的解析与绘制。

等价于 esp_probe.py 的输出格式，只是数据是合成的：
    header: "EF01" | ver=2 | count | screenW | screenH | 0 | matrix[16]
    entity: x,y,z | hp,hpMax | dist | team | flags | boneMask | name[16] | bones[8][3]

矩阵用最简单的针孔投影，便于手算核对：
    wclip = z
    sx = x/z, sy = y/z  →  屏幕 = (sx*W/2+W/2, -sy*H/2+H/2)

用法：
    python tools\mkfeed_demo.py
    esp\overlay.exe --feed C:\ProgramData\sc_feed_demo.bin --render --shot esp\demo_feed.bmp
    esp\overlay.exe --feed C:\ProgramData\sc_feed_demo.bin --render --debug --shot esp\demo_feed_dbg.bmp
"""

from __future__ import annotations

import os
import struct

HEADER = struct.Struct("<4sIIII16f")
ENTITY = struct.Struct("<3f3fi iI16s24f")
OUT = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "sc_feed_demo.bin")

BONE_SLOTS = ("head", "chest", "pelvis", "lhand", "rhand", "lfoot", "rfoot", "root")


def skeleton(feet, height=180.0, half_width=32.0):
    """按人体比例摆 8 根骨骼（单位 uu，1m=100uu）"""
    x, y, z = feet
    return {
        "head":   (x, y, z + height),
        "chest":  (x, y, z + height * 0.78),
        "pelvis": (x, y, z + height * 0.50),
        "lhand":  (x - half_width, y, z + height * 0.55),
        "rhand":  (x + half_width, y, z + height * 0.55),
        "lfoot":  (x - half_width * 0.5, y, z + 5.0),
        "rfoot":  (x + half_width * 0.5, y, z + 5.0),
        "root":   (x, y, z),
    }


def main():
    W, H = 1280, 720
    # UE4 轴序：X 前 / Y 右 / Z 上；相机在原点看 +X。
    #   sx = y/x, sy = z/x, wclip = x
    #   屏幕 = (sx*W/2+W/2, -sy*H/2+H/2)   ← 与 overlay.cpp / lib\ue4.py 的 w2s 一致
    matrix = [0.0, 1.0, 0.0, 0.0,
              0.0, 0.0, 1.0, 0.0,
              0.0, 0.0, 1.0, 0.0,
              1.0, 0.0, 0.0, 0.0]

    ents = [
        # (世界脚底坐标 x,y,z), hp, hpMax, dist(uu), team, flags(bit0=enemy), name
        ((600.0, -160.0, 0.0), 62.0, 100.0, 620.0, 1, 1, b"enemy_A"),
        ((500.0,   40.0, 0.0), 94.0, 100.0, 502.0, 2, 0, b"mate"),
        ((350.0,  220.0, 0.0), 18.0, 100.0, 414.0, 1, 1, b"enemy_B"),
    ]

    buf = bytearray(HEADER.pack(b"EF01", 2, len(ents), W, H, *matrix))
    for feet, hp, hpmax, dist, team, flags, name in ents:
        sk = skeleton(feet)
        flat = []
        for slot in BONE_SLOTS:
            flat.extend(sk[slot])
        buf += ENTITY.pack(feet[0], feet[1], feet[2],
                           hp, hpmax, dist, team, flags,
                           1, name.ljust(16, b"\0"), *flat)

    with open(OUT, "wb") as f:
        f.write(buf)
    print("wrote %s  (%d bytes, %d entities, v2 with bones)" % (OUT, len(buf), len(ents)))
    print("next:")
    print(r"  esp\overlay.exe --feed %s --render --shot esp\demo_feed.bmp" % OUT)
    print(r"  esp\overlay.exe --feed %s --render --debug --shot esp\demo_feed_dbg.bmp" % OUT)


if __name__ == "__main__":
    main()
