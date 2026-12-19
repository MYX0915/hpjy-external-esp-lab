# -*- coding: utf-8 -*-
r"""
把 inject-kit 的 mdump.sys 驱动改绑到和平精英模拟器（wgprojectm.exe）

为什么必须改：驱动里 4 处硬编码了 L"r5apex_dx12.exe"——Waiter 线程靠它找进程，
ComputeModBase 靠它拿主模块基址。绑定错了就永远找不到目标进程。

驱动本身已经是纯只读默认（g_readOnly=1、g_autoGlow=0），
所以只需要改进程名，不需要动任何游戏逻辑常量。

用法：
    python drv\retarget.py                 # 只生成 drv\mdump_wg.c + 打印改动
    python drv\retarget.py --install       # 顺便拷进 test-game\inject-kit\test\
    python drv\retarget.py --build         # --install 之后直接调 build-sc.cmd

⚠ 载入新驱动前先重启系统：kdmapper 映射的驱动无法卸载，而新旧驱动共用
  C:\ProgramData\sc_req.txt / sc_rd.bin / kmaplog.txt，同时在线会互相抢文件。
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys

SRC = r"E:\Users\MYX\Desktop\test-game\inject-kit\test\mdump.c"
KIT = r"E:\Users\MYX\Desktop\test-game\inject-kit"
OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "drv")
OUT = os.path.join(OUT_DIR, "mdump_wg.c")

OLD = 'L"r5apex_dx12.exe"'
NEW = 'L"wgprojectm.exe"'


def patch(text: str):
    n = text.count(OLD)
    return text.replace(OLD, NEW), n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--install", action="store_true", help="拷进 inject-kit\\test\\mdump_wg.c")
    ap.add_argument("--build", action="store_true", help="调用 build-sc.cmd mdump_wg")
    args = ap.parse_args()

    if not os.path.exists(SRC):
        sys.exit("源文件不存在：%s" % SRC)
    with open(SRC, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    new_text, n = patch(text)
    if n == 0:
        sys.exit("没找到 %s，确认源文件版本" % OLD)

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="") as f:
        f.write(new_text)

    print("[retarget] 替换 %d 处 %s -> %s" % (n, OLD, NEW))
    for m in re.finditer(r"L\"wgprojectm\.exe\"", new_text):
        line = new_text.count("\n", 0, m.start()) + 1
        print("   line %d" % line)
    print("[retarget] 已写出 %s" % OUT)
    print("[retarget] 驱动默认开关：g_readOnly=1（拒绝一切写）、g_autoGlow=0（不跑自动高亮）")

    # 静态自检：确认没有残留的旧进程名
    left = new_text.count("r5apex")
    print("[retarget] 残留 r5apex 引用：%d 处（RVA 常量里的注释可以忽略，但 L\"...\" 必须为 0）" % left)
    for m in re.finditer(r"L\"[^\"]*r5apex[^\"]*\"", new_text):
        print("   ⚠ 还有硬编码：%s" % m.group(0))

    if args.install:
        dst = os.path.join(KIT, "test", "mdump_wg.c")
        shutil.copyfile(OUT, dst)
        print("[retarget] 已安装到 %s" % dst)

    if args.build:
        if not os.path.exists(os.path.join(KIT, "test", "mdump_wg.c")):
            sys.exit("先加 --install")
        active = os.path.join(KIT, "cmd", "active")
        r = subprocess.run(["cmd", "/c", "build-sc.cmd", "mdump_wg"], cwd=active)
        sys.exit(r.returncode)

    print("\n下一步：")
    print("  python drv\\retarget.py --install")
    print("  cd %s && build-sc.cmd mdump_wg      (或 python drv\\retarget.py --build)" % KIT)
    print("  重启系统 → 用 kdmapper 载入 bin\\mdump_wg.sys → 启动游戏")


if __name__ == "__main__":
    main()
