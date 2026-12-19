# -*- coding: utf-8 -*-
r"""
会话状态监视：判断"是否在靶场、在线、画面是否还在动"

用途：避免对着掉线/卡死的状态空跑调试（今天就吃过这个亏）

判据：
  · 进程在不在
  · 连续两次截图是否"完全一样"（一模一样 = 画面冻结，通常意味着掉线弹框/卡死）
  · 顶部 HUD 区域是否还有罗盘/人数（在局内的特征）
  · 我方位置记录是否还在（可选，需要给地址）

用法：
    python tools\session_watch.py                # 单次判定
    python tools\session_watch.py --loop 10      # 每 10 秒判定一次
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(HERE, "logs")
TITLE = "和平精英模拟器高清版"


def cap(tag):
    out = os.path.join(LOGS, "watch_%s.png" % tag)
    try:
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "cap_pw.py"), "--out", out],
                       capture_output=True, timeout=20)
    except Exception:
        return None, None
    if not os.path.exists(out):
        return None, None
    h = hashlib.md5(open(out, "rb").read()).hexdigest()
    return out, h


def hud_score(path):
    """顶部中央 HUD 的"非背景"像素占比，用来粗略判断是否在局内"""
    try:
        from PIL import Image
    except Exception:
        return -1.0
    im = Image.open(path).convert("RGB")
    w, h = im.size
    box = im.crop((int(w * 0.35), 0, int(w * 0.65), int(h * 0.10)))
    px = box.load()
    bw, bh = box.size
    n = 0
    total = 0
    for y in range(0, bh, 2):
        for x in range(0, bw, 2):
            r, g, b = px[x, y]
            total += 1
            if r > 200 and g > 200 and b > 200:      # 罗盘刻度/文字偏白
                n += 1
    return n / max(1, total)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--loop", type=int, default=0)
    ap.add_argument("--proc", default="wgprojectm")
    args = ap.parse_args()

    while True:
        alive = bool(subprocess.run(["tasklist", "/FI", "IMAGENAME eq %s.exe" % args.proc],
                                    capture_output=True, text=True).stdout.lower().count(args.proc))
        p1, h1 = cap("a")
        time.sleep(1.5)
        p2, h2 = cap("b")
        frozen = (h1 == h2)
        score = hud_score(p2) if p2 else -1
        verdict = []
        if not alive:
            verdict.append("进程不在")
        if frozen:
            verdict.append("画面冻结（疑似掉线弹框/卡死）")
        if score >= 0 and score < 0.002:
            verdict.append("顶部 HUD 无内容（不在局内）")
        if not verdict:
            verdict.append("看起来在局内")

        print("[watch] %s  进程=%s 冻结=%s HUD=%.4f  → %s"
              % (time.strftime("%H:%M:%S"), alive, frozen, score, "，".join(verdict)), flush=True)
        if args.loop <= 0:
            return 0
        time.sleep(args.loop)


if __name__ == "__main__":
    sys.exit(main())
