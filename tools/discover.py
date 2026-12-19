# -*- coding: utf-8 -*-
"""
UE4 全局对象定位（结构谓词法，不依赖任何社区硬编码偏移）

为什么不用"网上抄 RVA"：
  这个工程是 wgprojectm 1.39.13.16220，节名被混淆成重复 .std，游戏模块还带 TVM 保护，
  社区那些 GameLoop/PUBG Mobile 的 RVA 一个都对不上。所有偏移必须现场定位 + 结构自校验。

子命令：
  info     驱动状态、主模块基址、节表（先跑这个）
  modules  PEB 模块枚举（拿到 wgprojectmBase.dll 基址）
  uworld   结构谓词扫描 GWorld（核心）
  slot     由已找到的 UWorld 反查全局槽位 RVA（写进 offsets.json，下次直接 base+RVA）
  origin   差分采样定位 Actor 世界坐标偏移
  matrix   自校验定位相机投影矩阵（把本地玩家投影到屏幕中心）
  names    定位 FNamePool（可选，用于类名过滤）

用法：
  python tools\\discover.py info
  python tools\\discover.py uworld --budget 400
  python tools\\discover.py slot 0x1F3A2C0010
  python tools\\discover.py origin
  python tools\\discover.py matrix

每一次成功定位都会写进 offsets.json，后续 esp_probe.py / overlay 直接读。
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                      # noqa: E402
from lib import pe as pemod                     # noqa: E402
from lib import ue4                             # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS_PATH = os.path.join(HERE, "offsets.json")

# ---------------------------------------------------------------- UE4.18 候选
# 实测 wgprojectm.exe 内嵌 `++UE4+Release-4.18`（tools\static_sdk.py），
# 所以引擎类的成员偏移按 4.18 布局先试候选值，命中即用，未命中才退回暴力窗口扫描。
# 候选只用来"加速 + 给证据"，绝不做唯一依据。
CAND_LEVEL      = (0x30, 0x38, 0x40)                 # UWorld::PersistentLevel
CAND_ACTORS     = (0xA0, 0x1F0, 0xB0, 0x1B8, 0x1D0)  # ULevel::Actors (TArray<AActor*>)
CAND_LEVELS     = (0x150, 0x158, 0x140, 0x160)       # UWorld::Levels (TArray<ULevel*>)
MIN_HEAP_PTR    = 0x1_0000_0000   # 4GB：用户态堆指针下限，砍掉 .data 里大量小整数/RVA 假候选
PLAYER_HINTS    = ("STExtraPlayerCharacter", "STExtraBaseCharacter", "STExtraCharacter",
                   "GenericCharacter", "PlayerState_TeamMatch", "STExtraPlayerState")


# ---------------------------------------------------------------- offsets.json

def load_offsets():
    try:
        with open(OFFSETS_PATH, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {
            "target": "wgprojectm.exe",
            "version": "1.39.13.16220",
            "gworld_rva": None,
            "gworld_va": None,
            "uworld": {"PersistentLevel": None, "Levels": None},
            "ulevel": {"Actors": None},
            "actor": {"Origin": None, "Health": None, "HealthMax": None,
                      "Team": None, "Dead": None, "BoneArray": None},
            "camera": {"Matrix": None, "Manager": None},
            "uobject": dict(ue4.DEFAULT_UOBJ),
        }


def save_offsets(off):
    with open(OFFSETS_PATH, "w", encoding="utf-8") as f:
        json.dump(off, f, indent=2, ensure_ascii=False)
    print("[offsets] 已写入 %s" % OFFSETS_PATH)


# ---------------------------------------------------------------- 基础设施

def open_target(args):
    d = Driver()
    if not d.alive():
        print("驱动不在线：先跑 inject-kit\\启动.cmd（映射 mdump.sys），再确认日志在更新")
        print("日志：%s" % d.log)
        sys.exit(2)
    base = d.module_base(refresh=True)
    if not base:
        print("拿不到主模块基址：日志里没有 module=0x... 行")
        sys.exit(2)
    info = pemod.from_memory(d, base)
    return d, base, info


def batch_read(drv, addrs, size=8):
    """批量读同尺寸数据，返回与 addrs 对应的 list[bytes|None]"""
    out = []
    for i in range(0, len(addrs), 128):
        chunk = addrs[i:i + 128]
        out.extend(drv.read_batch([(a, size) for a in chunk]))
    return out


# ---------------------------------------------------------------- info

def cmd_info(args):
    d, base, info = open_target(args)
    print("驱动在线      : %s" % d.alive())
    print("主模块基址    : 0x%X" % base)
    print(info.describe())
    print("可写数据段（GWorld 这类全局量所在）:")
    for s, e in info.data_ranges(0x1000):
        print("   0x%X - 0x%X  (%.1f MB)" % (s, e, (e - s) / 1048576))
    print("只读非执行段（vtable 所在）:")
    for s, e in info.rdata_ranges(0x1000)[:6]:
        print("   0x%X - 0x%X  (%.1f MB)" % (s, e, (e - s) / 1048576))


# ---------------------------------------------------------------- modules

def cmd_modules(args):
    d, base, info = open_target(args)
    d.cmd("peb", wait=r"\[inject\] peb=", timeout=5.0)
    time.sleep(0.05)
    import re
    m = re.search(r"peb=0x([0-9A-Fa-f]+)", d.log_tail(1 << 20))
    if not m:
        print("驱动没打印 PEB 地址")
        return
    peb = int(m.group(1), 16)
    print("PEB = 0x%X" % peb)
    mods = pemod.enumerate_modules(d, peb)
    print("%-40s %-18s %s" % ("模块", "基址", "大小"))
    for name, b, s in mods:
        mark = " <= 主映像" if b == base else ""
        print("%-40s 0x%-16X 0x%X%s" % (name, b, s, mark))
    game = [x for x in mods if x[0].lower().endswith("wgprojectmbase.dll")]
    if game:
        print("\n游戏模块 wgprojectmBase.dll = 0x%X（类/逻辑在这里，全局引擎对象在 exe）" % game[0][1])


# ---------------------------------------------------------------- uworld

def _looks_like_level(drv, level, info, max_probe=4):
    """
    ULevel 判定（低往返版）：只做 3 次 rdm
      ① 读 Level 的 0x1000 块（1 次）
      ② 本地扫出所有 TArray<AActor*> 候选偏移 → 批量读各候选的前 4 个 Actor 指针（1 次）
      ③ 批量读这些 Actor 的头部 0x28，校验 vtable 与 Outer==Level（1 次）
    返回 (actors_off, num, ok_count, from_candidate)
    """
    blob = drv.read(level, 0x1000)
    if not blob:
        return None

    offs = []
    for off in range(0, len(blob) - 16, 8):
        data, num, mx = struct.unpack_from("<Qii", blob, off)
        if not ue4.plausible_heap_ptr(data) or num < 2 or num > 4000:
            continue
        if mx < num or mx > 4000:
            continue
        offs.append((off, data, num))
    if not offs:
        return None
    offs.sort(key=lambda t: (CAND_ACTORS.index(t[0]) if t[0] in CAND_ACTORS else 99))
    offs = offs[:6]

    res = drv.read_batch([(data, 8 * min(num, max_probe)) for _, data, num in offs])
    actor_addrs = []
    for (off, data, num), r in zip(offs, res):
        if not r:
            continue
        for i in range(len(r) // 8):
            a, = struct.unpack_from("<Q", r, i * 8)
            if ue4.plausible_heap_ptr(a):
                actor_addrs.append((off, a))
    if not actor_addrs:
        return None

    heads = drv.read_batch([(a, 0x28) for _, a in actor_addrs])
    votes = {}
    for (off, a), h in zip(actor_addrs, heads):
        if not h or len(h) < 0x28:
            continue
        vt, = struct.unpack_from("<Q", h, 0)
        outer, = struct.unpack_from("<Q", h, 0x20)
        if info.is_vtable_candidate(vt) and outer == level:
            votes[off] = votes.get(off, 0) + 1
    if not votes:
        return None
    off, ok = max(votes.items(), key=lambda kv: kv[1])
    if ok < 2:
        return None
    num = next(n for o, d, n in offs if o == off)
    return (off, num, ok, off in CAND_ACTORS)

def find_uworld(drv, base, info, budget=400, verbose=True, bands=None):
    """
    结构谓词扫描（按堆地址段分桶，小段先扫）

    为什么分桶：.data 里有 284 万个 qword，其中 78 万"像指针"。按高 32 位分桶后，
    小桶只有几千个（实测 0x28_xxxxxxxx = 3648），先扫小桶能几十秒出结果；
    大桶（0x1_xxxxxxxx = 43 万）留到最后兜底。

    谓词链：槽值 V（堆指针）→ [V] 是映像 .rdata 里的 vtable → V 的窗口里有 Level L →
            L 的块里有 TArray<AActor*> 且 Actor->Outer == L（≥2）→ Levels[0] == L
    """
    groups = {}
    for s, e in info.data_ranges(0x10000):
        for addr, v in ue4.scan_aligned_qwords(drv, s, e):
            if not ue4.plausible_heap_ptr(v):
                continue
            if info.in_image(v):
                continue
            if v % 16:            # UObject 至少 16 字节对齐（实测样例全部满足），再砍一半
                continue
            groups.setdefault(v >> 32, []).append((addr, v))
    big = [(b, items) for b, items in groups.items() if len(items) >= 16]
    tail = [it for b, items in groups.items() if len(items) < 16 for it in items]
    if verbose:
        print("[uworld] 分组：大桶 %d 个，碎桶合并 %d 个候选" % (len(big), len(tail)), flush=True)
        for b, items in sorted(big, key=lambda kv: len(kv[1])):
            print("        band 0x%08X_xxxxxxxx : %d" % (b, len(items)), flush=True)

    order = sorted(big, key=lambda kv: len(kv[1]))
    if bands:
        want = set(bands)
        order = [kv for kv in order if kv[0] in want]
        print("[uworld] 只扫指定段：%s" % ", ".join("0x%X" % b for b in sorted(want)), flush=True)
    if tail and not bands:
        order.append((-1, tail))
    for band, items in order:
        if verbose:
            print("[uworld] == 扫 band 0x%08X (%d 个) ==" % (band, len(items)), flush=True)
        keep = []
        for i in range(0, len(items), 128):
            chunk = items[i:i + 128]
            vtabs = drv.read_batch([(v, 8) for _, v in chunk])
            for (slot, v), vb in zip(chunk, vtabs):
                if not vb:
                    continue
                vt, = struct.unpack("<Q", vb)
                if info.is_vtable_candidate(vt):
                    keep.append((slot, v, vt))
        if verbose:
            print("        vtable 过滤后 %d 个" % len(keep), flush=True)

        results = []
        for slot, w, vt in keep[:budget]:
            win0 = drv.read(w, 0x600)
            if not win0:
                continue
            lvl_cands = []
            for off in range(0, len(win0) - 8, 8):
                l, = struct.unpack_from("<Q", win0, off)
                if ue4.plausible_heap_ptr(l) and not info.in_image(l):
                    lvl_cands.append((off, l))
            lvl_cands.sort(key=lambda t: (CAND_LEVEL.index(t[0]) if t[0] in CAND_LEVEL else 99))

            hit = None
            for l_off, l in lvl_cands[:8]:
                got = _looks_like_level(drv, l, info)
                if not got:
                    continue
                actors_off, num, ok, from_cand = got
                hit = {
                    "slot": slot, "uworld": w, "vtable": vt,
                    "PersistentLevel": l_off, "level": l,
                    "Actors": actors_off, "actor_num": num, "validated": ok,
                    "Levels": None, "levels_match": False,
                    "source": "ue4.18 candidate" if l_off in CAND_LEVEL else "window scan",
                    "actors_from_candidate": from_cand,
                }
                break
            if hit is None:
                continue

            win2 = drv.read(w, 0x400) or b""
            lo = 0
            while lo + 16 <= len(win2):
                data, lnum, lmx = struct.unpack_from("<Qii", win2, lo)
                if ue4.plausible_heap_ptr(data) and 0 < lnum <= 64:
                    fb = drv.read(data, 8)
                    if fb and struct.unpack("<Q", fb)[0] == hit["level"]:
                        hit["Levels"] = lo
                        hit["levels_match"] = True
                        break
                lo += 8

            results.append(hit)
            if verbose:
                print("[uworld] 命中 slot=0x%X W=0x%X L=0x%X PL_off=0x%X actors_off=0x%X "
                      "num=%d ok=%d levels=%s src=%s"
                      % (hit["slot"], hit["uworld"], hit["level"], hit["PersistentLevel"],
                         hit["Actors"], hit["actor_num"], hit["validated"],
                         hit["levels_match"], hit["source"]), flush=True)
            if hit["validated"] >= 4 and hit["levels_match"]:
                return results

        results.sort(key=lambda r: (r["validated"] + (2 if r["levels_match"] else 0)), reverse=True)
        if results:
            return results
    return []

def cmd_uworld(args):
    d, base, info = open_target(args)
    bands = None
    if getattr(args, "bands", None):
        bands = [int(x, 0) for x in args.bands.split(",")]
    res = find_uworld(d, base, info, budget=args.budget, bands=bands)
    if not res:
        print("没找到。排查顺序：")
        print("  1) 是不是在大厅/加载界面（UWorld 数据不完整）→ 进对局再跑")
        print("  2) 加大 --budget，或把 data_ranges 阈值降到 0x1000 再扫一遍")
        print("  3) 用 info 确认可写段大小是否合理")
        return
    best = res[0]
    print("\n最佳候选：")
    for k, v in best.items():
        print("   %-18s %s" % (k, ("0x%X" % v) if isinstance(v, int) else v))
    off = load_offsets()
    off["gworld_va"] = best["uworld"]
    off["uworld"]["PersistentLevel"] = best["PersistentLevel"]
    off["uworld"]["Levels"] = best["Levels"]
    off["ulevel"]["Actors"] = best["Actors"]
    off["_slot_va"] = best["slot"]
    save_offsets(off)
    print("\n下一步：python tools\\discover.py slot 0x%X" % best["slot"])


# ---------------------------------------------------------------- slot RVA

def cmd_slot(args):
    d, base, info = open_target(args)
    w = int(args.uworld, 0) if args.uworld else load_offsets().get("gworld_va")
    if not w:
        print("需要 UWorld 地址（先把 uworld 子命令跑通）")
        return
    d.cmd("findptrs 0x%X" % w, wait=r"findptrs\] done", timeout=25.0)
    import re
    from lib.ue4 import _hits_from_file
    vals = _hits_from_file(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                                        "sc_findptrs.txt"))
    off = load_offsets()
    best = None
    for v in vals:
        if base <= v < base + info.size_of_image:
            rva = v - base
            best = (v, rva)
    if not best:
        print("模块里没有指向 0x%X 的槽（可能是堆上容器持有，只能靠扫描重建）" % w)
        return
    print("GWorld 槽 VA=0x%X  RVA=0x%X" % best)
    off["gworld_rva"] = best[1]
    off["gworld_va"] = w
    save_offsets(off)
    print("下次启动只要 base+RVA 就能直接读 GWorld，不用再扫。")


# ---------------------------------------------------------------- origin

def cmd_origin(args):
    """
    差分法找 AActor 的世界坐标偏移：
    两轮采样，找「三轴同时变化、量级像世界坐标」的 float 三元组。
    """
    d, base, info = open_target(args)
    off = load_offsets()
    w = int(args.uworld, 0) if args.uworld else off.get("gworld_va")
    if not w:
        print("先跑 uworld")
        return
    pl_off = off["uworld"]["PersistentLevel"] or 0x38
    level = d.ptr(w + pl_off)
    a_off = off["ulevel"]["Actors"]
    if not level or a_off is None:
        print("先跑 uworld 拿到 PersistentLevel / Actors 偏移")
        return
    data, num, _ = ue4.read_tarray(d, level + a_off)
    if not data:
        print("Actor 数组读不到")
        return
    n = min(num, args.actors)
    ptrs = [struct.unpack("<Q", d.read(data + i * 8, 8))[0] for i in range(n)]
    ptrs = [p for p in ptrs if ue4.plausible_heap_ptr(p)]
    print("采样 %d 个 Actor，每次读 0x%X 字节" % (len(ptrs), args.size))

    def snap():
        blobs = batch_read(d, ptrs, args.size)
        return {p: b for p, b in zip(ptrs, blobs) if b}

    s1 = snap()
    print("移动/转视角 3 秒……")
    time.sleep(3.0)
    s2 = snap()

    votes = {}
    for p in s1.keys() & s2.keys():
        a, b = s1[p], s2[p]
        for o in range(0, min(len(a), len(b)) - 12, 4):
            x1, y1, z1 = struct.unpack_from("<3f", a, o)
            x2, y2, z2 = struct.unpack_from("<3f", b, o)
            dx, dy, dz = x2 - x1, y2 - y1, z2 - z1
            moved = sum(1 for d_ in (dx, dy, dz) if abs(d_) > 0.5)
            if moved < 2:
                continue
            mags = [abs(v) for v in (x2, y2, z2)]
            if not all(10 < m < 300000 for m in mags):
                continue
            votes[o] = votes.get(o, 0) + 1
    ranked = sorted(votes.items(), key=lambda kv: kv[1], reverse=True)[:10]
    if not ranked:
        print("没有候选：确认对局中且在移动（大厅里 Actor 坐标不动）")
        return
    print("\n偏移候选（票数 = 有多少个 Actor 在该偏移出现三轴变化）：")
    for o, c in ranked:
        print("   +0x%-6X 票数 %d" % (o, c))
    off["actor"]["Origin"] = ranked[0][0]
    save_offsets(off)
    print("\n已写入 actor.Origin = +0x%X（多验证几个 Actor 再定稿）" % ranked[0][0])


# ---------------------------------------------------------------- matrix

def cmd_matrix(args):
    """
    自校验找投影矩阵：
    遍历每个 Actor 的 0x800 窗口，把 16 个 float 当矩阵，把「本地玩家坐标」
    投影到屏幕，误差最小的那一个就是 ProjectionMatrix 所在的偏移。
    需要 offsets.json 里已有 actor.Origin 和本地玩家坐标。
    """
    d, base, info = open_target(args)
    off = load_offsets()
    w = off.get("gworld_va")
    if not w:
        print("先跑 uworld")
        return
    origin_off = off["actor"]["Origin"]
    if origin_off is None:
        print("先跑 origin 拿到 actor.Origin")
        return
    level = d.ptr(w + (off["uworld"]["PersistentLevel"] or 0x38))
    data, num, _ = ue4.read_tarray(d, level + off["ulevel"]["Actors"])
    n = min(num, args.actors)
    ptrs = [struct.unpack("<Q", d.read(data + i * 8, 8))[0] for i in range(n)]
    ptrs = [p for p in ptrs if ue4.plausible_heap_ptr(p)]
    print("扫描 %d 个 Actor 的矩阵候选，屏幕 %dx%d" % (len(ptrs), args.w, args.h))

    # 本地玩家：坐标合法且 hp>0 的第一个（先粗判，后续可用队伍号收紧）
    self_pos = None
    self_actor = None
    for p in ptrs:
        v = d.vec3(p + origin_off)
        if v and all(10 < abs(c) < 300000 for c in v):
            self_pos, self_actor = v, p
            break
    if not self_pos:
        print("读不到本地玩家坐标")
        return
    print("本地玩家 0x%X pos=(%.0f, %.0f, %.0f)" % (self_actor, *self_pos))

    best = None
    for p in ptrs:
        blob = d.read(p, args.size)
        if not blob:
            continue
        for o in range(0, len(blob) - 64, 4):
            try:
                m = struct.unpack_from("<16f", blob, o)
            except struct.error:
                continue
            if any(v != v or abs(v) > 1e7 for v in m):
                continue
            if sum(1 for v in m if v != 0.0) < 8:
                continue
            e = ue4.project_error(m, self_pos, (args.w / 2, args.h / 2), args.w, args.h)
            if e < 40 and (best is None or e < best[0]):
                best = (e, p, o, m)
    if not best:
        print("没找到能把自身投影到屏幕中心的矩阵")
        return
    e, p, o, m = best
    print("\n命中：Actor=0x%X 偏移 +0x%X 误差 %.1f px" % (p, o, e))
    print("  矩阵: %s" % ", ".join("%.5f" % v for v in m))
    off["camera"]["Matrix"] = o
    off["camera"]["Manager"] = p
    save_offsets(off)


# ---------------------------------------------------------------- classes

def cmd_classes(args):
    """
    列出场景里 Actor 的类名直方图（靠 FNamePool 解出 UClass 名字）。
    用途：确定该画哪些类 —— 例如只画 STExtraPlayerCharacter / STExtraBaseCharacter，
    而不是"所有 vtable 相同的对象"，这样载具、箱子、掉落物不会混进 ESP。
    """
    d, base, info = open_target(args)
    off = load_offsets()
    w = off.get("gworld_va")
    if off.get("gworld_rva") is not None:
        w = d.ptr(base + off["gworld_rva"])
    if not w:
        print("先跑 uworld 拿到 UWorld")
        return
    pl_off = off["uworld"].get("PersistentLevel")
    a_off = off["ulevel"].get("Actors")
    if pl_off is None or a_off is None:
        print("先跑 uworld 拿到 PersistentLevel / Actors 偏移")
        return
    level = d.ptr(w + pl_off)
    data, num, _ = ue4.read_tarray(d, level + a_off)
    if not data:
        print("Actor 数组读不到")
        return
    n = min(num, args.max_actors)
    blob = d.read(data, 8 * n)
    ptrs = []
    for i in range(len(blob or b"") // 8):
        p, = struct.unpack_from("<Q", blob, i * 8)
        if ue4.plausible_heap_ptr(p):
            ptrs.append(p)
    print("Actor 数 %d，开始解类名（需要 FNamePool）" % len(ptrs))

    pool = ue4.FNamePool.locate(d)
    if not pool:
        print("FNamePool 未定位到 → 类名过滤不可用，退回按 vtable 分组")
        vt = {}
        for p in ptrs:
            v = d.ptr(p)
            vt[v] = vt.get(v, 0) + 1
        for v, c in sorted(vt.items(), key=lambda kv: -kv[1])[:20]:
            print("   vtable 0x%-14X x%d" % (v, c))
        return

    hist = {}
    for p in ptrs:
        cls = d.ptr(p + 0x10)                     # UObject::ClassPrivate (4.18)
        name = None
        if cls:
            name = pool.name(d.u32(cls + 0x18))   # UObject::NamePrivate
        hist[name or "<?>"] = hist.get(name or "<?>", 0) + 1
    print("\n%-40s %s   %s" % ("类名", "数量", "玩家类?"))
    for name, c in sorted(hist.items(), key=lambda kv: -kv[1])[:args.top]:
        mark = "  <== 玩家" if any(h in str(name) for h in PLAYER_HINTS) else ""
        print("%-40s %5d %s" % (name, c, mark))
    off["class_filter"] = [k for k in hist if any(h in str(k) for h in PLAYER_HINTS)]
    save_offsets(off)


# ---------------------------------------------------------------- names

def cmd_names(args):
    d, base, info = open_target(args)
    pool = ue4.FNamePool.locate(d)
    if not pool:
        print("FNamePool 没定位到（这一步是可选的，不影响 uworld/esp）")
        return
    print("pool=0x%X store_off=0x%X" % (pool.pool, pool.store_off))
    print("前 20 个名字（应出现 None / ByteProperty / IntProperty …）:")
    for i in range(20):
        print("   idx=0x%X -> %s" % (i, pool.name(i)))


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="UE4 全局对象定位")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info")
    sub.add_parser("modules")
    p = sub.add_parser("uworld")
    p.add_argument("--budget", type=int, default=400)
    p.add_argument("--bands", default=None, help="只扫这些高32位地址段，如 0x1,0x42")
    p = sub.add_parser("slot")
    p.add_argument("uworld", nargs="?")
    p = sub.add_parser("origin")
    p.add_argument("--uworld", default=None)
    p.add_argument("--actors", type=int, default=40)
    p.add_argument("--size", type=lambda s: int(s, 0), default=0x600)
    p = sub.add_parser("matrix")
    p.add_argument("--actors", type=int, default=200)
    p.add_argument("--size", type=lambda s: int(s, 0), default=0x800)
    p.add_argument("--w", type=int, default=1920)
    p.add_argument("--h", type=int, default=1080)
    p = sub.add_parser("classes")
    p.add_argument("--max-actors", type=int, default=512)
    p.add_argument("--top", type=int, default=30)
    sub.add_parser("names")

    args = ap.parse_args()
    {"info": cmd_info, "modules": cmd_modules, "uworld": cmd_uworld,
     "slot": cmd_slot, "origin": cmd_origin, "matrix": cmd_matrix,
     "classes": cmd_classes, "names": cmd_names}[args.cmd](args)


if __name__ == "__main__":
    main()
