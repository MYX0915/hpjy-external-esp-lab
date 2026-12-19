# -*- coding: utf-8 -*-
r"""
相机窗口差分：用"临时 POV"挖出"持久的 PlayerCameraManager"

社区结论（我们今天实测也吻合）：
  · PlayerCameraManager 里的 CameraCache 有**两份**：
      a) 渲染线程每帧临时分配的 POV 副本 —— 转镜头会变，但地址短命、不属于任何 UObject
      b) UObject 内的持久缓存 —— 稳定，但不在类的最前面，直接扫 FTransform 容易漏
  · 所以正确做法不是"追那个会变的地址"，而是：
      抓到会变的临时 POV → 立刻快照它 ±0x400 的窗口 → 转镜头后再快照 →
      窗口里**不变的部分**就是 UObject 头（vtable / Class / NameIndex / Outer）→
      反推出稳定的 CameraManager 基址

子命令：
    catch  --pos x,y,z    扫相机候选，隔 gap 秒两次读取，找出"角度在变"的那一条（临时 POV）
    window               读该地址 ±0x400 的窗口并原样保存（快照 A）
    diff                 再读一次同窗口，对比：不变=静态头部，变=动态 POV
    verify --addr 0x...  给定一个候选对象基址，校验它像不像 UObject（vtable+Class+Name）

用法（正常流程）：
    python tools\cam_window_diff.py catch --pos 427966.8,693974.3,352.3
    # 转一下视角（此时 POV 已更新，但窗口还没变）
    python tools\cam_window_diff.py window          # 立刻快照
    # 再转一下视角
    python tools\cam_window_diff.py diff            # 分出静态头部与动态区
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

PD = os.environ.get("ProgramData", r"C:\ProgramData")
STATE = os.path.join(HERE, "logs", "cam_window.json")
CAM_OUT = os.path.join(PD, "sc_scancam.txt")
WIN = 0x400
RANGES = [(0x100000000, 0x200000000), (0x02000000, 0x40000000)]


def kcmd(drv, cmd, path, wait=200):
    if os.path.exists(path):
        os.remove(path)
    t0 = time.time()
    drv.cmd(cmd, wait=None, timeout=20)
    while time.time() - t0 < wait and not os.path.exists(path):
        time.sleep(0.25)
    return open(path, "rb").read().decode("utf-8", "replace") if os.path.exists(path) else ""


def read7(drv, addrs):
    out = {}
    for k in range(0, len(addrs), 128):
        part = addrs[k:k + 128]
        res = drv.read_batch([(a, 28) for a in part], timeout=0.4)
        for a, b in zip(part, res):
            if b and len(b) == 28:
                out[a] = struct.unpack("<7f", b)
    return out


def cmd_catch(drv, pos, gap):
    bx, by, bz = [struct.unpack("<I", struct.pack("<f", v))[0] for v in pos]
    txt = ""
    for lo, hi in RANGES:
        txt += kcmd(drv, "scancam 0x%X 0x%X 0x%X 0x%X 0x%X" % (bx, by, bz, lo, hi), CAM_OUT)
    addrs = sorted({int(m, 16) for m in re.findall(r"hit=0x([0-9A-Fa-f]+)", txt)})
    if not addrs:
        sys.exit("scancam 没有候选")
    print("[catch] 候选 %d 个，先读一次…" % len(addrs))
    v1 = read7(drv, addrs)
    print("[catch] 请转动视角（上下摆动），%d 秒后再读…" % gap)
    time.sleep(gap)
    v2 = read7(drv, addrs)
    changed = []
    for a in v1:
        if a not in v2:
            continue
        dp = abs(v2[a][3] - v1[a][3])
        dy = abs(v2[a][4] - v1[a][4])
        if dp > 2 or dy > 2:
            changed.append((max(dp, dy), a, v1[a], v2[a]))
    changed.sort(key=lambda t: -t[0])
    print("[catch] 角度在变的候选 %d 个：" % len(changed))
    for d, a, x, y in changed[:8]:
        print("    0x%-12X rot %s → %s" % (a, ["%.2f" % v for v in x[3:6]], ["%.2f" % v for v in y[3:6]]))
    if not changed:
        sys.exit("没抓到变化的候选：转视角时再跑一次，或确认 --pos 正确")
    a = changed[0][1]
    json.dump({"pov_addr": a}, open(STATE, "w"))
    print("\n[catch] ★ 临时 POV 地址 = 0x%X（已存）" % a)
    print("        下一步：转视角后立刻 python tools\\cam_window_diff.py window")
    return 0


def oscillate(gap, title="和平精英模拟器高清版"):
    """在 gap 秒内上下摆动视角（合成鼠标输入，不需要人工操作）"""
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus(title)
    step = 0
    t0 = time.time()
    while time.time() - t0 < gap:
        IS.mouse_move(0, -60 if step % 2 == 0 else 60)
        step += 1
        time.sleep(0.05)
    print("    [auto] 视角摆动 %d 次" % step)


def cmd_auto(drv, pos, gap):
    """全程自动：扫候选 → 摆动视角抓变化 → 窗口快照 → 再摆 → 差分"""
    bx, by, bz = [struct.unpack("<I", struct.pack("<f", v))[0] for v in pos]
    txt = ""
    for lo0, hi0 in RANGES:
        txt += kcmd(drv, "scancam 0x%X 0x%X 0x%X 0x%X 0x%X" % (bx, by, bz, lo0, hi0), CAM_OUT)
    addrs = sorted({int(m, 16) for m in re.findall(r"hit=0x([0-9A-Fa-f]+)", txt)})
    print("[auto] 相机候选 %d 个" % len(addrs))
    if not addrs:
        return 1
    v1 = read7(drv, addrs)
    oscillate(gap)
    v2 = read7(drv, addrs)
    ch = []
    for a in v1:
        if a not in v2:
            continue
        dp = abs(v2[a][3] - v1[a][3])
        dy = abs(v2[a][4] - v1[a][4])
        if dp > 2 or dy > 2:
            ch.append((max(dp, dy), a))
    ch.sort(key=lambda t: -t[0])
    print("[auto] 角度变化的候选 %d 个：%s" % (len(ch), [("0x%X" % a, round(d, 1)) for d, a in ch[:6]]))
    if not ch:
        return 1
    a = ch[0][1]
    lo = max(0x10000, a - WIN // 2)
    w1 = drv.read_batch([(lo, WIN)], timeout=1.0)[0]
    if not w1:
        print("[auto] 窗口读不到（缓冲已释放）")
        return 1
    oscillate(gap)
    w2 = drv.read_batch([(lo, WIN)], timeout=1.0)[0]
    if not w2:
        print("[auto] 第二次窗口读不到")
        return 1
    n = min(len(w1), len(w2))
    static = [o for o in range(0, n - 8, 8) if w1[o:o + 8] == w2[o:o + 8]]
    dyn = [o for o in range(0, n - 8, 8) if w1[o:o + 8] != w2[o:o + 8]]
    print("[auto] 窗口 0x%X：静态 %d / 动态 %d" % (lo, len(static), len(dyn)))
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    img = (base, base + info.size_of_image)
    print("[auto] 静态区里的指针：")
    shown = 0
    for o in static:
        q, = struct.unpack_from("<Q", w2, o)
        if img[0] <= q < img[1]:
            print("    +0x%-4X (0x%X) = 0x%-12X <- 映像内，像 vtable" % (o, lo + o, q))
            shown += 1
        elif 0x10000 < q < 0x7FFF_FFFF_FFFF:
            print("    +0x%-4X (0x%X) = 0x%-12X <- 堆指针，像 Class/Outer" % (o, lo + o, q))
            shown += 1
        if shown >= 16:
            break
    print("[auto] 动态区（应含 loc/rot）：")
    for o in dyn[:8]:
        f = struct.unpack_from("<2f", w2, o)
        print("    +0x%-4X  %.2f, %.2f" % (o, f[0], f[1]))
    json.dump({"pov_addr": a, "win_lo": lo}, open(STATE, "w"))
    return 0


def cmd_window(drv):
    st = json.load(open(STATE))
    a = st["pov_addr"]
    lo = max(0x10000, a - WIN // 2)
    b = drv.read_batch([(lo, WIN)], timeout=1.0)[0]
    if not b:
        sys.exit("窗口读不到（POV 缓冲可能已释放，重跑 catch）")
    st["win_lo"] = lo
    st["snapA"] = b.hex()
    json.dump(st, open(STATE, "w"))
    print("[window] 已快照 0x%X ~ 0x%X（%d 字节）" % (lo, lo + WIN, len(b)))
    print("         再转一次视角，然后： python tools\\cam_window_diff.py diff")
    return 0


def cmd_diff(drv):
    st = json.load(open(STATE))
    lo = st["win_lo"]
    v1 = bytes.fromhex(st["snapA"])
    v2 = drv.read_batch([(lo, WIN)], timeout=1.0)[0]
    if not v2:
        sys.exit("第二次窗口读不到")
    n = min(len(v1), len(v2))
    static, dyn = [], []
    for off in range(0, n - 8, 8):
        if v1[off:off + 8] == v2[off:off + 8]:
            static.append(off)
        else:
            dyn.append(off)
    print("[diff] 窗口 0x%X：静态 %d 个 qword / 动态 %d 个" % (lo, len(static), len(dyn)))

    # 动态区：应当包含 loc/rot
    print("\n[diff] 动态区（转视角/移动会变的字段）：")
    for off in dyn[:12]:
        f = struct.unpack_from("<2f", v2, off)
        print("    +0x%-4X (0x%X)  %.2f, %.2f" % (off, lo + off, f[0], f[1]))

    # 静态区：找模块指针（vtable）与堆指针（Class/Outer）
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    mods = [(base, base + info.size_of_image, "exe")]
    drv.cmd("peb", wait=r"inject\] peb", timeout=5.0)
    m = re.findall(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(4 << 20))
    if m:
        for nm, b2, s2 in pemod.enumerate_modules(drv, int(m[-1], 16)):
            if b2 and s2:
                mods.append((b2, b2 + s2, nm))

    def mod_of(x):
        for b2, e2, nm in mods:
            if b2 <= x < e2:
                return nm
        return None

    print("\n[diff] 静态区里的指针（UObject 头部的强证据）：")
    found = 0
    for off in static:
        q, = struct.unpack_from("<Q", v2, off)
        nm = mod_of(q)
        tag = ""
        if nm:
            tag = "← 模块内(%s)，像 vtable" % nm
        elif 0x10000 < q < 0x7FFF_FFFF_FFFF:
            tag = "← 堆指针，像 Class/Outer"
        if tag:
            print("    +0x%-4X (0x%X) = 0x%-12X %s" % (off, lo + off, q, tag))
            found += 1
            if found >= 14:
                break
    if found:
        print("\n[diff] 下一步：用 verify 子命令，把含 vtable 的那个基址当对象头验证")
    else:
        print("\n[diff] 静态区里没有指针：这个窗口可能不是对象内成员（换 catch 的候选再试）")
    return 0


def cmd_verify(drv, addr):
    b = drv.read_batch([(addr, 0x28)], timeout=0.8)[0]
    if not b or len(b) < 0x28:
        sys.exit("读不到")
    vt, cls = struct.unpack_from("<2Q", b, 0)
    nidx, = struct.unpack_from("<I", b, 0x18)
    outer, = struct.unpack_from("<Q", b, 0x20)
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)
    in_img = base <= vt < base + info.size_of_image
    print("[verify] 0x%X  vtable=0x%X %s  Class=0x%X  NameIdx=0x%X  Outer=0x%X"
          % (addr, vt, "（映像内✓）" if in_img else "（不是映像指针✗）", cls, nidx, outer))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["catch", "window", "diff", "verify", "auto"])
    ap.add_argument("--pos", default=None)
    ap.add_argument("--gap", type=int, default=6)
    ap.add_argument("--addr", default=None)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")

    if args.cmd == "catch":
        if not args.pos:
            sys.exit("catch 需要 --pos x,y,z")
        return cmd_catch(drv, [float(v) for v in args.pos.split(",")], args.gap)
    if args.cmd == "auto":
        if not args.pos:
            sys.exit("auto 需要 --pos x,y,z")
        return cmd_auto(drv, [float(v) for v in args.pos.split(",")], args.gap)
    if args.cmd == "window":
        return cmd_window(drv)
    if args.cmd == "diff":
        return cmd_diff(drv)
    if args.cmd == "verify":
        if not args.addr:
            sys.exit("verify 需要 --addr")
        return cmd_verify(drv, int(args.addr, 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
