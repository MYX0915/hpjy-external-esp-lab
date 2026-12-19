# -*- coding: utf-8 -*-
r"""
启动前检查（preflight）：把"能不能开跑"从感觉变成判据

12 项检查，每项有明确通过条件。任何一项 ❌ 都不要往下跑，
否则后面会出现"读不到 → 猜偏移"的死循环（这是外部 ESP 最常见的坑）。

检查项：
   1  管理员权限（写 C:\ProgramData、开进程都要求）
   2  目标进程 wgprojectm.exe 是否在跑
   3  旧探针 / overlay 进程是否残留（并发读内存会放大访问特征，且抢 feed 文件）
   4  驱动 IPC 文件存在（sc_req.txt / sc_rd.bin / sc_ang.bin）
   5  驱动日志新鲜度（kmaplog.txt 在 20s 内更新 = 驱动在线）
   6  驱动是否绑到 wgprojectm（日志里 module= 且不是 r5apex 的残留）
   7  主模块基址是否标准 Win64 映像 base
   8  offsets.json 可读、结构完整
   9  屏幕分辨率（discover.py matrix --w/--h 要与之一致）
  10  游戏窗口是否已创建（UnrealWindow）
  11  feed 文件是否还是上一局的残留（会导致 overlay 画旧数据）
  12  日志里是否已有 slot 命中记录（说明这局已经定位过）

用法：
    python tools\preflight.py
    python tools\preflight.py --strict      # 任一项 FAIL 直接非零退出
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
PD = os.environ.get("ProgramData", r"C:\ProgramData")
LOG = os.path.join(PD, "kmaplog.txt")
REQ = os.path.join(PD, "sc_req.txt")
RD = os.path.join(PD, "sc_rd.bin")
ANG = os.path.join(PD, "sc_ang.bin")
FEED = os.path.join(PD, "sc_feed.bin")

TARGET_EXE = "wgprojectm.exe"
STALE_HINTS = ("skel_feed", "skel9", "bone_esp", "esp-overlay", "esp_probe", "overlay.exe",
               "nade", "aimbot", "stick", "draw_place")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
u32 = ctypes.WinDLL("user32", use_last_error=True)

TH32CS_SNAPPROCESS = 0x00000002


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


def list_processes():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return []
    pe = PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(pe)
    out = []
    ok = k32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        out.append((pe.th32ProcessID, pe.szExeFile))
        ok = k32.Process32NextW(snap, ctypes.byref(pe))
    k32.CloseHandle(snap)
    return out


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def screen_size():
    try:
        return (u32.GetSystemMetrics(0), u32.GetSystemMetrics(1))
    except Exception:
        return (0, 0)


def find_window(cls):
    h = u32.FindWindowW(cls, None)
    if not h:
        h = u32.FindWindowW(None, "和平精英")
    return h


class Report:
    def __init__(self):
        self.rows = []
        self.fails = 0

    def add(self, ok, title, detail=""):
        mark = "OK  " if ok is True else ("WARN" if ok is None else "FAIL")
        if ok is False:
            self.fails += 1
        self.rows.append((mark, title, detail))

    def show(self):
        print("=" * 78)
        for mark, title, detail in self.rows:
            print("  [%s] %-34s %s" % (mark, title, detail))
        print("=" * 78)
        if self.fails:
            print("阻塞项 %d 个 —— 先解决再开跑" % self.fails)
        else:
            print("全部通过 —— 可以进训练场了")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args()
    r = Report()

    # 1 管理员
    adm = is_admin()
    r.add(adm, "管理员权限", "已提权" if adm else "用管理员身份重开终端（否则写不了 sc_req.txt）")

    # 2 目标进程
    procs = list_processes()
    names = [n.lower() for _, n in procs]
    target = [(p, n) for p, n in procs if n.lower() == TARGET_EXE]
    r.add(bool(target), "目标进程 %s" % TARGET_EXE,
          ("PID %d" % target[0][0]) if target else "游戏还没起来")

    # 3 旧探针残留
    stale = [(p, n) for p, n in procs
             if any(h in n.lower() for h in STALE_HINTS) and n.lower() not in
             ("python.exe", "pythonw.exe", "conhost.exe")]
    py_running = [n for _, n in procs if n.lower() in ("python.exe", "pythonw.exe")]
    if stale:
        r.add(False, "旧探针/overlay 残留",
              "、".join("%s(%d)" % (n, p) for p, n in stale[:4]) + " → 先结束它们")
    elif py_running:
        r.add(None, "旧探针/overlay 残留",
              "有 %d 个 python 进程在跑，确认不是旧的 esp_probe/skel_feed" % len(py_running))
    else:
        r.add(True, "旧探针/overlay 残留", "干净")

    # 4 IPC 文件
    missing = [os.path.basename(p) for p in (REQ, RD, ANG) if not os.path.exists(p)]
    r.add(not missing, "驱动 IPC 文件",
          "齐全" if not missing else "缺 " + "、".join(missing) + "（驱动没载入过？）")

    # 5 日志新鲜度
    age = None
    if os.path.exists(LOG):
        age = time.time() - os.path.getmtime(LOG)
        r.add(age < 20, "驱动日志新鲜度",
              "%.1fs 前（在线）" % age if age < 20 else "%.0fs 前 → 驱动可能没在轮询" % age)
    else:
        r.add(False, "驱动日志新鲜度", "%s 不存在" % LOG)

    # 6 绑定对象 + 7 基址
    base = 0
    if os.path.exists(LOG):
        with open(LOG, "rb") as f:
            f.seek(max(0, os.path.getsize(LOG) - (4 << 20)))
            txt = f.read().decode("utf-8", "replace")
        mods = re.findall(r"module=0x([0-9A-Fa-f]+)", txt)
        if mods:
            base = int(mods[-1], 16)
        if "r5apex" in txt[-4000:]:
            r.add(False, "驱动绑定对象", "日志尾部还有 r5apex → 载入的是旧 mdump.sys，不是 mdump_wg")
        else:
            r.add(bool(base), "驱动绑定对象",
                  "base=0x%X" % base if base else "日志里没有 module= 行（游戏没启动或未绑定）")
    else:
        r.add(False, "驱动绑定对象", "无日志")

    # 7 基址形态
    if base:
        sane = (0x10000000 <= base < 0x7FFF_FFFF_0000) and base % 0x1000 == 0
        r.add(sane, "主模块基址形态",
              "0x%X（标准 Win64 映像）" % base if sane else "0x%X 形态异常" % base)
    else:
        r.add(False, "主模块基址形态", "未取到")

    # 8 offsets.json
    try:
        with open(OFFSETS, "r", encoding="utf-8-sig") as f:
            off = json.load(f)
        keys = ("uworld", "ulevel", "actor", "camera", "uobject")
        ok = all(k in off for k in keys)
        state = []
        state.append("gworld_rva=" + (hex(off["gworld_rva"]) if off.get("gworld_rva") else "未定"))
        state.append("Origin=" + ("已定" if off["actor"].get("Origin") is not None else "未定"))
        state.append("Matrix=" + ("已定" if off["camera"].get("Matrix") is not None else "未定"))
        r.add(ok, "offsets.json", "  ".join(state))
    except Exception as e:
        r.add(False, "offsets.json", "读不了：%s" % e)

    # 9 分辨率
    w, h = screen_size()
    r.add(w >= 1280, "屏幕分辨率", "%dx%d（discover.py matrix 用同样的 --w/--h）" % (w, h))

    # 10 游戏窗口
    hwnd = find_window("UnrealWindow")
    r.add(bool(hwnd), "游戏窗口 UnrealWindow",
          ("hwnd=0x%X" % hwnd) if hwnd else "没找到：overlay 贴不上窗口（改成无边框窗口化再试）")

    # 11 feed 残留
    if os.path.exists(FEED):
        fage = time.time() - os.path.getmtime(FEED)
        r.add(None, "feed 残留", "sc_feed.bin 是 %.0fs 前的（上一局的旧数据，overlay 会先画它）" % fage)
    else:
        r.add(True, "feed 残留", "无")

    # 12 本局是否已定位过
    if os.path.exists(LOG):
        with open(LOG, "rb") as f:
            f.seek(max(0, os.path.getsize(LOG) - (1 << 20)))
            tail = f.read().decode("utf-8", "replace")
        hit = re.search(r"命中 slot=0x([0-9A-Fa-f]+)", tail)
        r.add(None, "本局 uworld 定位记录",
              ("已有 slot=0x%s" % hit.group(1)) if hit else "还没定位过（正常，第②步会做）")

    r.show()
    print("\n下一步：")
    print("  ① python tools\\memcheck.py                  # 读内存链路 6 项")
    print("  ② python tools\\discover.py uworld --budget 400")
    print("  ③ python tools\\discover.py slot 0x<slot>")
    print("  ④ python tools\\discover.py origin")
    print("  ⑤ python tools\\discover.py matrix --w %d --h %d" % (w, h))

    if args.strict and r.fails:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
