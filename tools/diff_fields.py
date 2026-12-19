# -*- coding: utf-8 -*-
r"""
差分字段探测：血量 / 队伍 / 生死（游戏派生类字段，只能现场定）

为什么不能抄偏移：`STExtraPlayerCharacter` 是 ShadowTrackerExtra 的派生类，
它的 Health / TeamID / bIsAI 后面的字段顺序由腾讯自己的头文件决定，
和 PUBGM / 其它 UE4 手游都不一样（`docs\04` 已实测引擎是 4.18，但派生类布局不由引擎决定）。

三种探测模式，全部有"可复现判据"，不靠肉眼猜：

  health --scan            统计法：血条字段的特征是「绝大多数同值、值域 10~2000、无 0」
  health --event           事件法（最硬）：受伤前/后各一次快照，只有本人这一格该下降
  health --watch 0x9C8     逐帧盯住某个偏移，验证"挨打就掉、回血就涨"
  team                     统计法：队伍字段的特征是「取值种类很少（2~8）、每组 2~4 人」
  dead                     事件法：死亡瞬间 0→2（ECharacterLifeState）或 bool 翻转

用法：
    python tools\diff_fields.py health --scan --actors 30
    python tools\diff_fields.py health --event --self 0x1F3A2C0010
    python tools\diff_fields.py health --watch 0x9C8
    python tools\diff_fields.py team
    python tools\diff_fields.py dead

命中后写进 offsets.json 的 actor.Health / actor.Team / actor.Dead。
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver          # noqa: E402
from lib import pe as pemod          # noqa: E402
from lib import ue4                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS_PATH = os.path.join(HERE, "offsets.json")
HEALTH_MAX_HINTS = (100, 120, 150, 200, 300, 1000)


def load_offsets():
    with open(OFFSETS_PATH, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def save_offsets(off):
    with open(OFFSETS_PATH, "w", encoding="utf-8") as f:
        json.dump(off, f, indent=2, ensure_ascii=False)
    print("[offsets] 已更新 %s" % OFFSETS_PATH)


class Target:
    def __init__(self, args):
        self.args = args
        self.off = load_offsets()
        self.drv = Driver()
        if not self.drv.alive():
            raise SystemExit("驱动不在线")
        self.base = self.drv.module_base(refresh=True)
        self.pe = pemod.from_memory(self.drv, self.base)

    # ---------------------------------------------------------- 拿玩家 Actor
    def uworld(self):
        if self.off.get("gworld_rva") is not None:
            return self.drv.ptr(self.base + self.off["gworld_rva"])
        return self.off.get("gworld_va")

    def actors(self, limit=64):
        w = self.uworld()
        if not w:
            return []
        pl = self.off["uworld"].get("PersistentLevel")
        ao = self.off["ulevel"].get("Actors")
        if pl is None or ao is None:
            return []
        level = self.drv.ptr(w + pl)
        data, num, _ = ue4.read_tarray(self.drv, level + ao)
        if not data:
            return []
        n = min(num, limit)
        blob = self.drv.read(data, 8 * n) or b""
        out = []
        for i in range(len(blob) // 8):
            p, = struct.unpack_from("<Q", blob, i * 8)
            if ue4.plausible_heap_ptr(p):
                out.append(p)
        return out

    def player_actors(self, limit=32):
        """
        优先用类名过滤（offsets.json.class_filter 或 PLAYER_HINTS）；
        没有 FNamePool 时退回"vtable 分组后取最大组"。
        """
        ptrs = self.actors(limit * 4)
        if not ptrs:
            return []
        hints = self.args.players or self.off.get("class_filter") or \
            ["STExtraPlayerCharacter", "STExtraBaseCharacter", "STExtraCharacter"]
        pool = ue4.FNamePool.locate(self.drv, verbose=False) if self.args.names else None
        picked = []
        if pool:
            for p in ptrs:
                cls = self.drv.ptr(p + 0x10)
                name = pool.name(self.drv.u32(cls + 0x18)) if cls else None
                if name and any(h in name for h in hints):
                    picked.append(p)
                if len(picked) >= limit:
                    break
            print("[target] FNamePool 类名过滤：命中 %d 个玩家类" % len(picked))
            if picked:
                return picked
        # 退回 vtable 分组
        vt = {}
        for p in ptrs:
            v = self.drv.ptr(p)
            vt.setdefault(v, []).append(p)
        if not vt:
            return []
        v, group = max(vt.items(), key=lambda kv: len(kv[1]))
        print("[target] 无类名，退回 vtable 分组：vtable=0x%X 组大小 %d" % (v, len(group)))
        return group[:limit]

    def snap(self, ptrs, size):
        blobs = []
        for i in range(0, len(ptrs), 128):
            chunk = ptrs[i:i + 128]
            blobs.extend(self.drv.read_batch([(p, size) for p in chunk]))
        return {p: b for p, b in zip(ptrs, blobs) if b}


# ---------------------------------------------------------------- health scan

def health_scan(t: Target):
    """
    统计法。血条字段的指纹：
      * 所有活跃玩家都在同一档满血（100/120/…）→ 众数覆盖率极高
      * 值域 10~2000，且不出现 0（0 是死亡/未生成）
      * ±0x40 附近通常还有一个"护甲"或"最大血量"字段
    """
    ptrs = t.player_actors()
    if len(ptrs) < 3:
        print("玩家类 Actor 不足 3 个，先进对局/训练场")
        return
    size = t.args.size
    print("采样 %d 个玩家 Actor × 0x%X" % (len(ptrs), size))
    snaps = t.snap(ptrs, size)
    if len(snaps) < 3:
        print("读取失败过多，先跑 memcheck")
        return

    cands = []
    for off in range(0, size - 4, 4):
        vals = []
        for b in snaps.values():
            v, = struct.unpack_from("<i", b, off)
            vals.append(v)
        if any(v == 0 for v in vals):
            continue
        if not all(5 <= v <= 2000 for v in vals):
            continue
        cnt = {}
        for v in vals:
            cnt[v] = cnt.get(v, 0) + 1
        modal, cover = max(cnt.items(), key=lambda kv: kv[1])
        if modal not in HEALTH_MAX_HINTS:
            continue
        if cover < max(2, len(vals) * 0.6):
            continue
        cands.append((off, modal, cover, len(cnt)))
    cands.sort(key=lambda c: (-c[2], c[0]))
    print("\n血量候选（偏移, 众数, 覆盖率, 不同取值数）：")
    for off, modal, cover, distinct in cands[:20]:
        print("   +0x%-5X  %4d  %d/%d  distinct=%d" % (off, modal, cover, len(snaps), distinct))
    if not cands:
        print("  没有候选：可能所有人血量都不同（正在打）—— 用 --event 模式更准")
        return

    # 交叉验证：候选附近应存在"最大值"字段（同值或更大）
    best = cands[0][0]
    print("\n对 +0x%X 做邻域佐证（±0x60）：" % best)
    for off in cands[:3]:
        near = [o for o in range(max(0, off[0] - 0x60), off[0] + 0x60, 4)
                if any(struct.unpack_from("<i", b, o)[0] in HEALTH_MAX_HINTS for b in snaps.values())]
        print("   +0x%-5X 邻域最大值字段 %d 处" % (off[0], len(near)))
    off = load_offsets()
    off["actor"]["Health"] = best
    save_offsets(off)
    print("\n已写入 actor.Health = +0x%X（建议再用 --event 或 --watch 确认一次）" % best)


# ---------------------------------------------------------------- health event

def health_event(t: Target):
    """
    事件法（最硬）：只对**本人**做前后快照。
      「受伤前」→ 你打自己/被击中/跳崖 →「受伤后」
    只有血量那一格（以及派生字段）会下降；最大血量、队伍、坐标都不会。
    """
    self_addr = int(t.args.self, 0) if t.args.self else None
    if not self_addr:
        print("需要 --self 0x<本地 Actor 地址>（discover.py origin 输出里能看到，或 esp_probe 日志）")
        return
    size = t.args.size
    print("快照 A：本人 0x%X × 0x%X" % (self_addr, size))
    a = t.drv.read(self_addr, size)
    if not a:
        print("读不到本人对象")
        return
    input("→ 现在去受伤（挨枪/摔落/毒圈），然后回车……")
    b = t.drv.read(self_addr, size)
    if not b:
        print("读不到第二次")
        return

    dec_i32, dec_f32 = [], []
    for off in range(0, size - 4, 4):
        va, = struct.unpack_from("<i", a, off)
        vb, = struct.unpack_from("<i", b, off)
        if 1 <= va <= 2000 and va - vb > 0:
            dec_i32.append((off, va, vb))
        fa, = struct.unpack_from("<f", a, off)
        fb, = struct.unpack_from("<f", b, off)
        if 1.0 <= fa <= 2000.0 and fa - fb > 0.01:
            dec_f32.append((off, round(fa, 2), round(fb, 2)))
    print("\n下降的 int32 字段 %d 个：" % len(dec_i32))
    for off, va, vb in dec_i32[:20]:
        print("   +0x%-5X  %4d → %4d   (掉 %d)" % (off, va, vb, va - vb))
    print("下降的 float 字段 %d 个：" % len(dec_f32))
    for off, va, vb in dec_f32[:10]:
        print("   +0x%-5X  %.2f → %.2f" % (off, va, vb))
    if dec_i32:
        off = load_offsets()
        off["actor"]["Health"] = dec_i32[0][0]
        save_offsets(off)
        print("\n已写入 actor.Health = +0x%X" % dec_i32[0][0])


# ---------------------------------------------------------------- health watch

def health_watch(t: Target):
    off = int(t.args.watch, 0)
    ptrs = t.player_actors(t.args.actors)
    if not ptrs:
        print("拿不到玩家 Actor")
        return
    print("盯 +0x%X，%d 个 Actor，Ctrl+C 结束" % (off, len(ptrs)))
    try:
        while True:
            vals = []
            for i in range(0, len(ptrs), 128):
                chunk = ptrs[i:i + 128]
                blobs = t.drv.read_batch([(p + off, 4) for p in chunk])
                for b in blobs:
                    vals.append(struct.unpack("<i", b)[0] if b else None)
            print("  hp=" + " ".join("%4d" % v if v is not None else "   ?" for v in vals))
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n结束")


# ---------------------------------------------------------------- team

def team_scan(t: Target):
    """
    统计法。队伍字段的指纹：
      * 取值种类很少（2~8 个），且每组人数 1~6
      * 取值一般从 1 开始连续（1,2,3,4…）或为 small bitset
      * 同值的两个 Actor，世界距离通常 < 200m（队友靠近走）
    """
    ptrs = t.player_actors()
    if len(ptrs) < 4:
        print("玩家不足 4 个，无法做队伍分组（组队模式更准）")
        return
    size = t.args.size
    snaps = t.snap(ptrs, size)
    origin_off = t.off["actor"].get("Origin")
    origins = {}
    if origin_off is not None:
        for p in snaps:
            v = t.drv.vec3(p + origin_off)
            if v:
                origins[p] = v

    cands = []
    for off in range(0, size - 4, 4):
        vals = {}
        ok = True
        for p, b in snaps.items():
            v, = struct.unpack_from("<i", b, off)
            if not (0 <= v <= 200):
                ok = False
                break
            vals[p] = v
        if not ok:
            continue
        groups = {}
        for p, v in vals.items():
            groups.setdefault(v, []).append(p)
        if not (2 <= len(groups) <= 8):
            continue
        sizes = [len(g) for g in groups.values()]
        if max(sizes) > 6:
            continue
        # 同组距离应当明显小于异组距离（有坐标时才算）
        score = 0.0
        if origins and len(groups) >= 2:
            same, diff = [], []
            ps = list(vals.keys())
            for i in range(len(ps)):
                for j in range(i + 1, len(ps)):
                    if ps[i] not in origins or ps[j] not in origins:
                        continue
                    d = ue4.dist3(origins[ps[i]], origins[ps[j]])
                    (same if vals[ps[i]] == vals[ps[j]] else diff).append(d)
            if same and diff:
                score = (sum(diff) / len(diff)) / max(1.0, sum(same) / len(same))
        cands.append((off, len(groups), sizes, round(score, 2),
                      sorted(groups.keys())))
    cands.sort(key=lambda c: (-c[3], c[1]))
    print("\n队伍候选（偏移, 组数, 各组人数, 异组/同组距离比, 取值）：")
    for off, ng, sizes, score, keys in cands[:15]:
        print("   +0x%-5X  groups=%d sizes=%s  距离比=%.2f  values=%s"
              % (off, ng, sizes, score, keys))
    if cands:
        off = load_offsets()
        off["actor"]["Team"] = cands[0][0]
        save_offsets(off)
        print("\n已写入 actor.Team = +0x%X（距离比越大越可信，>1.5 说明队友确实更近）"
              % cands[0][0])


# ---------------------------------------------------------------- dead

def dead_event(t: Target):
    self_addr = int(t.args.self, 0) if t.args.self else None
    if not self_addr:
        print("需要 --self 0x<本地 Actor 地址>")
        return
    size = t.args.size
    print("快照 A（活着）")
    a = t.drv.read(self_addr, size)
    input("→ 现在去死/被打倒，然后回车……")
    b = t.drv.read(self_addr, size)
    if not a or not b:
        print("读取失败")
        return
    print("\n发生变化的字段（活 → 死）：")
    for off in range(0, size - 4, 4):
        va, = struct.unpack_from("<i", a, off)
        vb, = struct.unpack_from("<i", b, off)
        if va == vb:
            continue
        if (va, vb) in ((0, 2), (0, 3), (1, 2), (0, 1), (1, 0), (2, 0)):
            print("   +0x%-5X  i32  %d → %d   ← LifeState 候选" % (off, va, vb))
    if t.args.save:
        off = load_offsets()
        off["actor"]["Dead"] = int(t.args.save, 0)
        save_offsets(off)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["health", "team", "dead"])
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--event", action="store_true")
    ap.add_argument("--watch", default=None)
    ap.add_argument("--self", default=None)
    ap.add_argument("--save", default=None)
    ap.add_argument("--actors", type=int, default=32)
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0x1000)
    ap.add_argument("--names", action="store_true", default=True)
    ap.add_argument("--players", nargs="*", default=None)
    args = ap.parse_args()

    t = Target(args)
    if args.mode == "health":
        if args.watch:
            health_watch(t)
        elif args.event:
            health_event(t)
        else:
            health_scan(t)
    elif args.mode == "team":
        team_scan(t)
    else:
        dead_event(t)


if __name__ == "__main__":
    main()
