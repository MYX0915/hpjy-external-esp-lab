# -*- coding: utf-8 -*-
r"""
热替换交接等待（wait_handover）：阻塞到旧实例三个线程全部让位，再放行上层探针

为什么需要它
  新实例刚载入时，旧实例的线程还没察觉：
     EspLoop      每 16 轮 ≈128ms 才查一次 gen
     AngPushThread 每 32 轮 ≈256ms
     ReqLoop      每 64 轮 ≈500ms
  这段时间里两个实例并行。虽然共享内存段按 gen 隔离（mdump_shm_v<gen>），
  但 sc_ang.bin / sc_feed.bin 是**同名文件**，上层探针此刻读到的可能是旧实例写的。

  所以正确顺序是：载入 → 等交接完成 → 再启动 esp_probe / discover。

判定"交接完成"的三条证据
  ① gen 文件 == 期望代号（DeclareGen 由新实例写入）
  ② 日志里出现旧实例的让位消息：
        superseded by newer build   (ReqLoop)
        ang push superseded         (AngPushThread)
        esp loop superseded         (EspLoop)
  ③ 正向验证：发一条 readonly，新实例必须应答（证明接管者真的在服务）

  老版本驱动（gen≤36，没有守卫）只会有 ① 和 ③ —— 用 --allow-partial 放行，
  并打印"旧实例可能仍在写文件"的提示。

用法
  python tools\wait_handover.py                       # 等到三条都齐
  python tools\wait_handover.py --timeout 30
  python tools\wait_handover.py --allow-partial       # 老驱动兼容：ReqLoop 让位即可
  python tools\wait_handover.py --launch "python tools\esp_probe.py --hz 30 --range 400"
  python tools\wait_handover.py --gen 40 --launch "esp\overlay.exe"

返回值：0 = 交接完成（可放行）；1 = 超时/不满足
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time

PD = os.environ.get("ProgramData", r"C:\ProgramData")
LOG_FILE = os.path.join(PD, "kmaplog.txt")
GEN = os.path.join(PD, "mdump_gen.txt")
REQ_T = os.path.join(PD, "sc_req.tmp")
REQ_D = os.path.join(PD, "sc_req.txt")

MARKERS = {
    "ReqLoop": "superseded by newer build",
    "AngPushThread": "ang push superseded",
    "EspLoop": "esp loop superseded",
}


def read_gen():
    try:
        return int(open(GEN, encoding="utf-8").read().strip())
    except (OSError, ValueError):
        return None


def log_size():
    try:
        return os.path.getsize(LOG_FILE)
    except OSError:
        return 0


def read_from(off):
    try:
        with open(LOG_FILE, "rb") as f:
            f.seek(off)
            raw = f.read()
            return raw.decode("utf-8", "replace"), len(raw)
    except OSError:
        return "", 0


def probe_alive(timeout=3.0):
    """发 readonly，看新实例是否应答（正向证据）"""
    before = log_size()
    try:
        with open(REQ_T, "w", encoding="utf-8", newline="") as f:
            f.write("readonly\r\n")
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.MoveFileExW(REQ_T, REQ_D, 0x1 | 0x8)
    except OSError:
        return None
    t0 = time.time()
    while time.time() - t0 < timeout:
        time.sleep(0.15)
        if log_size() > before:
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", type=int, default=None, help="期望接管的代号（默认读 mdump_gen.txt）")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--allow-partial", action="store_true",
                    help="只要求 ReqLoop 让位（老版本驱动没有另两个守卫时用）")
    ap.add_argument("--scan-all", action="store_true", help="从日志开头扫描（默认只看启动之后的新行）")
    ap.add_argument("--launch", default=None, help="交接完成后自动执行的命令")
    ap.add_argument("--log", default=None, help="覆盖日志路径（自测用）")
    ap.add_argument("--skip-probe", action="store_true", help="跳过 readonly 正向验证（自测用）")
    args = ap.parse_args()

    expect = args.gen if args.gen is not None else read_gen()
    print("=" * 78)
    print("期望接管代号 : %s" % (expect if expect is not None else "未知（将只以日志为准）"))
    print("等待让位消息 : %s" % ("、".join(MARKERS) if not args.allow_partial else "ReqLoop（部分放行）"))
    print("=" * 78)

    globals()["LOG_FILE"] = args.log or LOG_FILE
    off = 0 if args.scan_all else log_size()
    seen = {}
    declared_seen = None
    t0 = time.time()
    last_report = 0.0

    while time.time() - t0 < args.timeout:
        chunk, nread = read_from(off)
        if chunk:
            off += nread
            for name, pat in MARKERS.items():
                if name not in seen and pat in chunk:
                    seen[name] = time.time() - t0
                    print("  [+%.2fs] %-14s 已让位" % (seen[name], name))
            m = re.findall(r"gen=(\d+) declared", chunk)
            if m:
                declared_seen = int(m[-1])
                print("  [+%.2fs] 新实例声明 gen=%d" % (time.time() - t0, declared_seen))
        need = ["ReqLoop"] if args.allow_partial else list(MARKERS)
        if all(n in seen for n in need) and declared_seen is not None:
            break
        time.sleep(0.1)

    need = ["ReqLoop"] if args.allow_partial else list(MARKERS)
    missing = [n for n in need if n not in seen]
    gen_ok = (expect is None) or (declared_seen == expect) or (read_gen() == expect)

    print("\n--- 证据汇总 ---")
    print("  让位消息        : %s" % ("、".join(seen) if seen else "无"))
    print("  缺失            : %s" % ("、".join(missing) if missing else "无"))
    print("  declared gen    : %s（期望 %s）%s" % (declared_seen, expect, "✔" if gen_ok else "✘"))

    if missing or not gen_ok:
        if args.allow_partial and gen_ok and "ReqLoop" in seen:
            print("\n结论：部分放行 —— 命令通道已让位，但旧实例的数据线程可能还在写文件。")
            print("      ⚠ 如果上一代驱动是 gen<=36（没有 AngPush/EspLoop 守卫），那些线程永远不会退出，")
            print("        会一直往 sc_ang.bin / sc_feed.bin 写旧数据。这种情况请**重启一次**，")
            print("        让带守卫的版本成为第一个实例；之后再热替换就是干净的三条让位。")
        else:
            print("\n结论：未完成交接。排查：")
            print("  · 新驱动真的载入了吗（run\\50-load-driver.cmd 是否报 [OK] mapped once）")
            print("  · 老驱动没有守卫？→ 用 --allow-partial，或先发 halt 命令")
            print("  · 日志被挪走了？→ 用 --scan-all 从文件头扫")
            return 1

    print("\n--- 正向验证：新实例是否应答命令 ---")
    if args.skip_probe:
        print("  已跳过（--skip-probe）")
        alive = True
    else:
        alive = probe_alive()
    if alive:
        print("  readonly 有应答 ✔（接管者具备处理所有命令的能力）")
    else:
        print("  readonly 无应答 ✘ —— 命令通道未就绪，先别启动探针")
        return 1

    print("\n结论：交接完成，可以放行上层探针。")

    if args.launch:
        print("\n启动: %s" % args.launch)
        try:
            subprocess.Popen(args.launch, shell=True)
        except OSError as e:
            print("启动失败: %s" % e)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
