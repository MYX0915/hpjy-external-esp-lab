# -*- coding: utf-8 -*-
r"""
驱动驻留判定 + 热替换一致性检查

为什么不能用"枚举内核模块"判断：kdmapper 是手工映射，驱动不在 PsLoadedModuleList 里，
查不到 ≠ 没载入（隐形正是手工映射的特征）。

判断用三条证据：

  证据 A  时间线：本次开机时间 vs IPC 文件最后写入时间
          驱动只能活在一次开机之内；kmaplog / sc_ang.bin / sc_feed.bin 的 mtime
          晚于本次开机 → 这次开机里载入过 → kdmapper 不能卸载 → 还在内核里

  证据 B  活体探针：往 sc_req.txt 发只读无害命令 "readonly"，6s 内日志是否被追加
          有更新 = ReqLoop 活着（最硬的证据）

  证据 C  日志尾部：是否还是 "esp tick" 这类常驻线程输出

判定：
  A 成立 或 B 有响应        → 必须重启
  A 不成立 且 B 无响应      → 不需要重启，可直接载入
  无权限等无法确认          → 建议重启（成本 1 分钟）

热替换检查（--gen-check）：
  · C:\ProgramData\mdump_gen.txt 是"当前主人"的代号（DeclareGen 写入）
  · 日志里每有新实例启动会打 "gen=N declared"；让位打 "superseded"；强制停机打 "HALT requested"

用法：
    python tools\drv_state.py
    python tools\drv_state.py --gen-check
    python tools\drv_state.py --probe-timeout 8
"""

from __future__ import annotations

import argparse
import ctypes
import os
import re
import time

PD = os.environ.get("ProgramData", r"C:\ProgramData")
FILES = {
    "kmaplog.txt": os.path.join(PD, "kmaplog.txt"),
    "sc_ang.bin": os.path.join(PD, "sc_ang.bin"),
    "sc_rd.bin": os.path.join(PD, "sc_rd.bin"),
    "sc_feed.bin": os.path.join(PD, "sc_feed.bin"),
    "sc_readonly.txt": os.path.join(PD, "sc_readonly.txt"),
}
REQ_T = os.path.join(PD, "sc_req.tmp")
REQ_D = os.path.join(PD, "sc_req.txt")
LOG = FILES["kmaplog.txt"]
GEN = os.path.join(PD, "mdump_gen.txt")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


def tail_text(path, nbytes=8192):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - nbytes))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def file_probe(timeout):
    try:
        before = os.path.getmtime(LOG) if os.path.exists(LOG) else 0.0
    except OSError:
        before = 0.0
    try:
        with open(REQ_T, "w", encoding="utf-8", newline="") as f:
            f.write("readonly\r\n")
        k32.MoveFileExW(REQ_T, REQ_D, 0x1 | 0x8)
    except OSError as e:
        return None, "写不了 %s（%s）→ 需要管理员终端" % (REQ_T, e)
    t0 = time.time()
    while time.time() - t0 < timeout:
        time.sleep(0.2)
        try:
            if os.path.getmtime(LOG) > before:
                return True, "kmaplog.txt 在 %.1fs 内被追加（ReqLoop 活着）" % (time.time() - t0)
        except OSError:
            pass
    return False, "%.1fs 内日志无追加" % timeout


def gen_check():
    cur = None
    if os.path.exists(GEN):
        try:
            cur = int(open(GEN, encoding="utf-8").read().strip())
        except ValueError:
            cur = None
    txt = tail_text(LOG, 1 << 20)
    declared = [int(m) for m in re.findall(r"gen=(\d+) declared", txt)]
    superseded = txt.count("superseded")
    halted = txt.count("HALT requested")

    print("=" * 78)
    print("gen 文件（当前主人）       : %s" % (cur if cur is not None else "不存在"))
    print("日志里的 declared gen      : %s" % (declared[-6:] if declared else "无"))
    print("superseded 消息             : %d 条" % superseded)
    print("HALT 消息                   : %d 条" % halted)

    ok = bool(declared) and cur is not None and declared[-1] == cur
    if ok:
        print("\n结论：一致 —— 最新声明的实例就是当前主人，没有旧实例在抢文件。")
    elif declared and cur is not None and declared[-1] > cur:
        print("\n结论：有实例声明了更新的代号却没拿到所有权 → 可能有两个实例在跑，需重启清核。")
    elif declared and cur is not None:
        print("\n结论：gen 文件比日志里的更新 —— 可能刚载入、日志未刷；等 2 秒重跑。")
    else:
        print("\n结论：缺数据（驱动没跑过 / 日志被清过），无法判断。")
    print("=" * 78)
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe-timeout", type=float, default=6.0)
    ap.add_argument("--gen-check", action="store_true", help="只看热替换一致性")
    args = ap.parse_args()

    if args.gen_check:
        return gen_check()

    up = k32.GetTickCount64()
    now = time.time()
    boot = now - up / 1000.0
    print("=" * 78)
    print("本次开机时间 : %s（已运行 %.2f 小时）"
          % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(boot)), up / 3600000))

    print("\n--- 证据 A：IPC 文件时间线 ---")
    in_session = []
    for name, path in FILES.items():
        if not os.path.exists(path):
            print("   %-16s 不存在" % name)
            continue
        mt = os.path.getmtime(path)
        rel = "晚于开机（本开机内被写过）" if mt >= boot else "早于开机（上次开机的残留）"
        print("   %-16s %s  %s" % (name, time.strftime("%m-%d %H:%M:%S", time.localtime(mt)), rel))
        if mt >= boot:
            in_session.append(name)
    if in_session:
        print("   → %s 在本次开机里被写过" % "、".join(in_session))

    print("\n--- 证据 B：活体探针（发送 readonly）---")
    alive, detail = file_probe(args.probe_timeout)
    inconclusive = alive is None
    print("   " + (detail or ""))
    if alive is None:
        alive = False

    print("\n--- 证据 C：日志尾部 ---")
    tail = tail_text(LOG)
    last = [ln for ln in tail.strip().splitlines() if ln.strip()][-3:]
    for ln in last:
        print("   " + ln[:110])
    ticking = any(("esp tick" in ln) or ("waiter alive" in ln) for ln in last)

    print("\n" + "=" * 78)
    if alive or in_session:
        print("结论：必须重启。")
        if alive:
            print("      · 旧驱动仍在响应文件 IPC（ReqLoop 活着）")
        if in_session:
            print("      · %s 在本次开机内被写过，而 kdmapper 映射的驱动无法卸载" % "、".join(in_session))
        if ticking:
            print("      · 日志尾部还是常驻线程输出（目标进程早没了，线程还在跑）")
        print("      → 现在再载入一个驱动会出现两个实例共用 sc_req.txt/sc_rd.bin。")
    elif inconclusive:
        print("结论：无法确认（缺少写权限）。保险起见重启一次，成本 1 分钟。")
    else:
        print("结论：不需要重启。所有 IPC 文件都早于本次开机，且没有响应者。")
        print("      → 可以直接：run\\50-load-driver.cmd")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
