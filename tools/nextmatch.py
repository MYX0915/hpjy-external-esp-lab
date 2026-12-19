# -*- coding: utf-8 -*-
r"""
下一局一键流程：对象表 → 世界内 Actor → 走动差分 → 我方 Pawn → 互指验证

它把 docs\28 的第 6 节固化成一条命令，避免每次手工串七八步。

用法：
    python tools\nextmatch.py                # 复用已有对象表，只做 Actor 差分与链验证
    python tools\nextmatch.py --scan         # 先重扫对象表（新开局必须 --scan）
    python tools\nextmatch.py --top 8        # 只验证位移最大的 8 个

判定逻辑（两个独立事实，不是单点猜测）：
   ① 走动后位移榜 → 候选 Pawn
   ② Pawn+0x600 → Controller，且 Controller+0x5D0 → 回到同一个 Pawn（互指）
   ③ Controller+0x658 → Manager，且 Manager+0x5C8 → 回到同一个 Controller（互指）
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import numpy as np                                        # noqa: E402

from tools.uobj_scan import batch_read, read_group, OBJ_NPZ, CLS_JSON, LOGS, get_driver  # noqa: E402
import tools.world_actors as WA                            # noqa: E402

PLAUS = lambda v: 0x10000 < v < 0x00007FFFFFFF0000 and (v & 7) == 0


def run(*args):
    print("\n$ %s" % " ".join(args))
    return subprocess.call([sys.executable] + list(args), cwd=HERE)


def probe_chain(drv, actor):
    """返回 dict：pawn/controller/manager 与互指结果"""
    def q(a):
        b = drv.read(a, 8)
        return struct.unpack("<Q", b)[0] if b else 0

    out = {"actor": actor, "controller": 0, "manager": 0, "pawn_back": 0,
           "mgr_back": 0, "ok_pawn_pc": False, "ok_pc_mgr": False}
    c = q(actor + 0x600)
    if PLAUS(c):
        out["controller"] = c
        pb = q(c + 0x5D0)
        out["pawn_back"] = pb
        out["ok_pawn_pc"] = (pb == actor)
        m = q(c + 0x658)
        if PLAUS(m):
            out["manager"] = m
            mb = q(m + 0x5C8)
            out["mgr_back"] = mb
            out["ok_pc_mgr"] = (mb == c)
    return out


def read_pov(drv, mgr):
    if not mgr:
        return None
    b = drv.read(mgr + 0x640, 0x80)
    if not b:
        return None
    f = np.frombuffer(b, dtype=np.float32)
    return {"ts": float(f[0]),
            "loc": (float(f[4]), float(f[5]), float(f[6])),
            "rot": (float(f[10]), float(f[11]), float(f[12])),
            "fov": float(f[16])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--top", type=int, default=6)
    ap.add_argument("--walk", type=int, default=1600)
    args = ap.parse_args()

    # 注意：本进程在调用子进程期间**不能**持有驱动客户端（互斥量是进程级的），
    # 所以先只做日志新鲜度检查，等所有子进程跑完再真正连驱动。
    LOG = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "kmaplog.txt")
    try:
        age = time.time() - os.path.getmtime(LOG)
    except OSError:
        age = 1e9
    print("[next] 驱动日志 %.1fs 前更新 → %s" % (age, "在线" if age < 20 else "可能不在线"))
    if age >= 20:
        print("[next] 驱动不在线，先跑 run\\50-load-driver.cmd")
        return 1

    if args.scan or not os.path.exists(OBJ_NPZ):
        # 新开局地址全变，坏块缓存必须清掉，否则会跳过本局有效的内存块
        bb = os.path.join(LOGS, "bad_blocks.json")
        if os.path.exists(bb):
            os.remove(bb)
            print("[next] 已清空坏块缓存（新开局）")
        rc = run("tools\\uobj_scan.py", "scan", "--lo", "0x01000000", "--hi", "0x400000000")
        if rc:
            return rc
        rc = run("tools\\uobj_scan.py", "classes")
        if rc:
            return rc

    rc = run("tools\\world_actors.py", "snap")
    if rc:
        return rc

    # 走动（合成输入，不需要人操作）
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import input_sim as IS
    IS.focus("和平精英模拟器高清版")
    time.sleep(0.3)
    IS.key(0x57)
    time.sleep(args.walk / 1000.0)
    IS.key(0x57, up=True)
    time.sleep(0.5)
    print("[next] 已走动 %d ms" % args.walk)

    rc = run("tools\\world_actors.py", "diff")
    if rc:
        return rc

    mf = os.path.join(LOGS, "world_moved.json")
    if not os.path.exists(mf):
        print("[next] 没有位移记录")
        return 1
    moved = json.load(open(mf))
    print("\n[next] 位移候选 %d 个，逐个验证互指：" % len(moved))
    drv = get_driver()

    verdict = []
    for rec in moved[:args.top]:
        ch = probe_chain(drv, rec["actor"])
        pov = read_pov(drv, ch["manager"]) if ch["ok_pc_mgr"] else None
        ch["pov"] = pov
        ch["d"] = rec["d"]
        verdict.append(ch)
        print("    actor=0x%-12X Δ=%-8.1f ctrl=%s mgr=%s  互指 Pawn↔PC=%s  PC↔Mgr=%s"
              % (rec["actor"], rec["d"],
                 ("0x%X" % ch["controller"]) if ch["controller"] else "-",
                 ("0x%X" % ch["manager"]) if ch["manager"] else "-",
                 "✔" if ch["ok_pawn_pc"] else "✘",
                 "✔" if ch["ok_pc_mgr"] else "✘"))
        if pov:
            print("         POV loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f) fov=%.1f"
                  % (*pov["loc"], *pov["rot"], pov["fov"]))

    good = [v for v in verdict if v["ok_pawn_pc"]]
    json.dump(verdict, open(os.path.join(LOGS, "nextmatch.json"), "w"), indent=1)
    print("\n[next] 已存 logs\\nextmatch.json")
    if good:
        v = good[0]
        print("\n[next] ★ 我方 Pawn = 0x%X" % v["actor"])
        if v["controller"]:
            print("[next]   Controller = 0x%X" % v["controller"])
        if v["manager"]:
            print("[next]   CameraMgr  = 0x%X" % v["manager"])
        if v.get("pov"):
            print("[next]   POV        = loc %s rot %s fov %.1f"
                  % (v["pov"]["loc"], v["pov"]["rot"], v["pov"]["fov"]))
        return 0
    print("\n[next] 互指未成立：说明 0x600/0x5D0/0x658/0x5C8 这组偏移在本版本不同")
    print("[next] 下一步：对位移候选做整段 dump + 转向差分（对象集合已缩到十几个）")
    return 2


if __name__ == "__main__":
    sys.exit(main())
