# -*- coding: utf-8 -*-
r"""
按"类指针分组"直接找玩家实体（绕开 UWorld 与 GNames）

思路
  1. 从缓存里取 22,266 个"被代码引用的 .data 槽"，读值、判堆、判 vtable（批量）
  2. 对 vtable 合格的对象读 0x120 窗口，取出 UObject::Class(+0x10)
  3. 按 Class 分组 —— 同一个类的所有对象共享同一个 UClass 实例
  4. 找出"成员数 5..300、且成员窗口里普遍存在世界坐标量级 float 三元组"的组
     → 这就是 Actor 类（特训岛里就是玩家/假人所在的类）
  5. 在成员上做"坐标偏移投票"（同 discover.py origin 的差分法，但用静态分布）

为什么能成
  ESP 需要的只是"同类对象列表 + 坐标偏移"，不必先有 UWorld。
  类指针是 UObject 的固定成员，分组后玩家类会因为"实例多 + 都有坐标"而凸显。

用法:
    python tools\hunt_class.py
    python tools\hunt_class.py --min-members 4 --top 8
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402
from lib import pe as pemod                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")
CACHE = os.path.join(HERE, "logs", "hunt_cache_v2.pkl")


def batch(drv, ops, tmo=3.0):
    out = []
    for i in range(0, len(ops), 128):
        out.extend(drv.read_batch(ops[i:i + 128], timeout=tmo))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-members", type=int, default=4)
    ap.add_argument("--top", type=int, default=8)
    args = ap.parse_args()

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线")
    base = drv.module_base(refresh=True)
    info = pemod.from_memory(drv, base)

    rdata = list(info.rdata_ranges(0x1000))
    imgs = [(base, base + info.size_of_image)]
    import re
    drv.cmd("peb", wait=r"peb=", timeout=5.0)
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", drv.log_tail(1 << 20))
    if m:
        for nm, mb, msz in pemod.enumerate_modules(drv, int(m.group(1), 16)):
            if mb and msz:
                imgs.append((mb, mb + msz))
                try:
                    rdata += pemod.from_memory(drv, mb).rdata_ranges(0x1000)
                except Exception:
                    pass

    def is_heap(x):
        return bool(x) and 0x10000 <= x < 0x7FFF_FFFF_FFFF and not any(s <= x < e for s, e in imgs)

    def in_rdata(x):
        return any(s <= x < e for s, e in rdata)

    cache = pickle.load(open(CACHE, "rb"))
    slots, DATA = cache["slots"], cache["data"]

    def local_q(addr):
        for s, b in DATA:
            if s <= addr < s + len(b):
                o = addr - s
                return struct.unpack_from("<Q", b, o)[0] if o + 8 <= len(b) else None
        return None

    cands = [(s, local_q(s)) for s in slots]
    cands = [(s, v) for s, v in cands if v and is_heap(v)]
    print("[class] 堆指针槽 %d" % len(cands), flush=True)

    vt = batch(drv, [(v, 8) for _, v in cands])
    keep = []
    for (s, v), b in zip(cands, vt):
        if b and len(b) >= 8:
            val, = struct.unpack("<Q", b)
            if in_rdata(val):
                keep.append((s, v, val))
    print("[class] vtable 合格 %d" % len(keep), flush=True)

    # 读 0x120 窗口：取 Class(+0x10) 与整段（后面找坐标）
    wins = batch(drv, [(v, 0x4000) for _, v, _ in keep], tmo=4.0)
    objs = []
    for (s, v, val), b in zip(keep, wins):
        if not b or len(b) < 0x120:
            continue
        cls, = struct.unpack_from("<Q", b, 0x10)
        if not is_heap(cls):
            continue
        objs.append((v, cls, b))
    print("[class] 有 Class 指针的对象 %d" % len(objs), flush=True)

    groups = {}
    for v, cls, b in objs:
        groups.setdefault(cls, []).append((v, b))
    print("[class] 类分组 %d 个，前 12 大组：" % len(groups), flush=True)
    stat = []
    for cls, members in groups.items():
        # 坐标投票：在每个 8 字节偏移上找"三轴量级合理"的 float 三元组
        votes = {}
        for v, b in members[:60]:
            for o in range(0, len(b) - 12, 4):
                x, y, z = struct.unpack_from("<3f", b, o)
                if any(abs(t) != abs(t) for t in (x, y, z)):
                    continue
                if not (10 < abs(x) < 400000 and 10 < abs(y) < 400000 and abs(z) < 50000):
                    continue
                votes[o] = votes.get(o, 0) + 1
        best = max(votes.items(), key=lambda kv: kv[1]) if votes else (None, 0)
        stat.append((len(members), cls, best[0], best[1], len(members[:60])))
    stat.sort(key=lambda t: -t[0])
    for n, cls, off, cov, sampled in stat[:12]:
        print("        members=%-4d cls=0x%-12X coord_off=%-8s cov=%d/%d"
              % (n, cls, hex(off) if off is not None else "-", cov, sampled), flush=True)

    # 选:成员多 + 坐标覆盖率高
    ranked = sorted(stat, key=lambda t: -(t[3] / max(1, t[4])) * min(t[0], 200))[:args.top]
    print("\n[class] 候选实体类（按 覆盖率×成员数 排序）：", flush=True)
    picks = []
    for n, cls, off, cov, sampled in ranked:
        if n < args.min_members or not cov:
            continue
        picks.append((n, cls, off, cov, sampled))
        print("        members=%-4d cls=0x%-12X coord_off=%-8s cov=%d/%d"
              % (n, cls, hex(off) if off is not None else "-", cov, sampled))

    if not picks:
        sys.exit("没有找到\"成员多且有坐标\"的类")

    n, cls, off, cov, sampled = picks[0]
    members = [v for v, b in groups[cls][:64]]
    print("\n[class] 选中 cls=0x%X（%d 个成员），coord_off=0x%X" % (cls, n, off))

    # 用真实成员验证坐标：打印前 6 个成员在该偏移处的三元组
    blobs = batch(drv, [(v + off, 12) for v in members[:24]], tmo=3.0)
    print("[class] 成员坐标抽样：")
    coords = []
    for v, b in zip(members[:24], blobs):
        if not b or len(b) < 12:
            continue
        x, y, z = struct.unpack("<3f", b)
        coords.append((v, x, y, z))
        print("        0x%-12X (%9.1f, %9.1f, %9.1f)" % (v, x, y, z))

    try:
        off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
    except Exception:
        off_j = {}
    off_j["entities"] = {
        "Class": cls,
        "Members": [hex(v) for v in members[:64]],
        "Count": n,
    }
    off_j.setdefault("actor", {})["Origin"] = off
    json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print("\n[class] 已写入 offsets.json: entities.Class=0x%X  entities.Count=%d  actor.Origin=0x%X"
          % (cls, n, off))
    print("下一步： python tools\\esp_probe.py --entities-from-cache")
    return 0


if __name__ == "__main__":
    sys.exit(main())
