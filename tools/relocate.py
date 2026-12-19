# -*- coding: utf-8 -*-
r"""自动重定位：给 overlay_exe 用的 relocate(esp)

流程:
  findq(Level类) -> 有效 Level 实例 -> +0xA0 Actors 数组 -> +0x10 Class
  -> 动态 SuperStruct(+0x30) 向上 -> 命中 Character 类
  -> 读 +0x5F8 PlayerState != 0 的实例 = 本地 Pawn
  -> 扫 Pawn 内存找指向 PlayerController 派生类的指针槽
  -> esp.lp = pawn + slot - 0x30   (满足 esp 的 q(lp+0x30) == pc)
  -> esp.refresh()
"""
from __future__ import annotations

import os
import struct
import time

FINDQ_FILE = r"C:\ProgramData\sc_findq.txt"

# 同一进程内类地址稳定（游戏重启后会变，需要重新解析）
LEVEL_CLS = 0x1CA77C00
CHAR_CLS = 0x1C025000
PC_CLS = 0x1C07E400
SPC_CLS = 0x1C08E000

_ACT_SUPER = 0x30


def _q(d, a):
    b = d.read(a, 8)
    return struct.unpack("<Q", b)[0] if b else 0


def _valid_obj(d, o):
    b = d.read(o, 0x30)
    if not b or len(b) < 0x30:
        return False
    vt, = struct.unpack_from("<Q", b, 0)
    fl, ix = struct.unpack_from("<II", b, 8)
    ni = struct.unpack_from("<I", b, 0x18)[0]
    return 0x140000000 <= vt < 0x160000000 and 0 < ix < 4000000 and 0 < ni < 4000000



def _walk_sup(d, seeds, target, sup):
    """逐层批量读 SuperStruct(+0x30)，返回 seeds 中能走到 target 的集合"""
    pending = {s: s for s in seeds}
    out = set()
    for _ in range(30):
        need = [v for v in set(pending.values()) if v not in sup]
        for i in range(0, len(need), 128):
            chunk = need[i:i + 128]
            res = d.read_batch([(c + 0x30, 8) for c in chunk])
            for c, b in zip(chunk, res):
                sup[c] = struct.unpack("<Q", b)[0] if b else 0
        nxt = {}
        for origin, node in pending.items():
            if node == target:
                out.add(origin)
                continue
            s = sup.get(node, 0)
            if s and s != node:
                nxt[origin] = s
        if not nxt:
            break
        pending = nxt
    return out

def findq(d, value):
    """发 findq 命令并解析 sc_findq.txt -> [hit_addr]"""
    try:
        os.remove(FINDQ_FILE)
    except OSError:
        pass
    d.cmd("findq 0x%X" % value, wait=r"findq done", timeout=180)
    if not os.path.exists(FINDQ_FILE):
        return []
    t = open(FINDQ_FILE, "rb").read().decode("utf-8", "ignore")
    return [int(l.split()[1], 16) for l in t.splitlines() if l.startswith("hit ")]



# GWorld 静态槽（.data 内 RVA，游戏进程内固定）
GWORLD_RVA = 0x19C98A00
GWORLD_BASE = 0x140000000
WORLD_LEVEL_OFF = 0x20     # UWorld::PersistentLevel


def _fast_level(d):
    """主流快路径: GWorld 槽 -> UWorld -> +0x20 PersistentLevel"""
    try:
        w = _q(d, GWORLD_BASE + GWORLD_RVA)
        if not (0x10000 < w < 0x7FFFFFFFFFFF0000):
            return 0
        lv = _q(d, w + WORLD_LEVEL_OFF)
        if not (0x10000 < lv < 0x7FFFFFFFFFFF0000):
            return 0
        b = d.read(lv + 0x10, 8)
        if b and struct.unpack("<Q", b)[0] == LEVEL_CLS:
            return lv
    except Exception:
        pass
    return 0



def _find_pc_slot(d, pawn):
    """在 pawn 内存里找指针 v 使 *(v+0x668)==pawn（即 PlayerController）"""
    body = d.read(pawn, 0x4000)
    if not body:
        return None
    cand = []
    for off in range(0, len(body) - 8, 8):
        v = struct.unpack_from("<Q", body, off)[0]
        if 0x10000 < v < 0x7FFFFFFFFFFF0000:
            cand.append((off, v))
    vs = [v for _, v in cand]
    for i in range(0, len(vs), 128):
        chunk = vs[i:i + 128]
        res = d.read_batch([(v + 0x668, 8) for v in chunk])
        for v, b in zip(chunk, res):
            if b and struct.unpack("<Q", b)[0] == pawn:
                for o, vv in cand:
                    if vv == v:
                        return v, o
                return v, 0
    return None


def _relocate_fast(d):
    """GWorld -> UWorld -> Level -> Actors -> Pawn(+0x5F8 PS) -> PC(v+0x668==pawn)
       不依赖类地址，重启后也能用"""
    try:
        w = _q(d, GWORLD_BASE + GWORLD_RVA)
        if not (0x10000 < w < 0x7FFFFFFFFFFF0000):
            return None
        lv = _q(d, w + WORLD_LEVEL_OFF)
        if not (0x10000 < lv < 0x7FFFFFFFFFFF0000):
            return None
        cb = d.read(lv + 0x10, 8)
        if not cb:
            return None
        cls = struct.unpack("<Q", cb)[0]
        if not (0x10000 < cls < 0x7FFFFFFFFFFF0000):
            return None
        ah = d.read(lv + 0xA0, 0x18)
        if not ah:
            return None
        ptr, cnt, cap = struct.unpack_from("<QII", ah, 0)
        if not (0 < cnt < 20000 and ptr):
            return None
        arr = d.read(ptr, cnt * 8)
        if not arr:
            return None
        actors = [a for a in struct.unpack_from("<%dQ" % cnt, arr, 0) if a > 0x10000]

        psr = {}
        for i in range(0, len(actors), 128):
            chunk = actors[i:i + 128]
            res = d.read_batch([(a + 0x5F8, 8) for a in chunk])
            for a, b in zip(chunk, res):
                if b:
                    ps = struct.unpack("<Q", b)[0]
                    if 0x10000 < ps < 0x7FFFFFFFFFFF0000:
                        psr[a] = ps
        for pawn in psr:
            r = _find_pc_slot(d, pawn)
            if r:
                return pawn, r[0], r[1]
    except Exception:
        pass
    return None


def relocate(esp, timeout_s=150.0, log=None):
    d = esp.d
    t0 = time.time()

    r = _relocate_fast(d)
    if r:
        pawn, pc, slot = r
        esp.lp = pawn + slot - 0x30
        if esp.refresh():
            if log:
                log("relocate(fast) ok: pawn=0x%X pc=0x%X slot=+0x%X lp=0x%X (%.2fs)"
                    % (pawn, pc, slot, esp.lp, time.time() - t0))
            return True

    ensure_anchors(esp, log=log or print)

    levels = []
    lv0 = _fast_level(d)
    if lv0:
        levels = [lv0]
    else:
        hits = findq(d, LEVEL_CLS)
        if not hits:
            return False
        for h in hits:
            o = h - 0x10
            if _valid_obj(d, o):
                levels.append(o)
    actors = set()
    for L in levels:
        b = d.read(L + 0xA0, 0x18)
        if not b:
            continue
        ptr, cnt, cap = struct.unpack_from("<QII", b, 0)
        if 0 < cnt < 20000 and ptr:
            arr = d.read(ptr, cnt * 8)
            if arr:
                for i in range(cnt):
                    actors.add(struct.unpack_from("<Q", arr, i * 8)[0])

    al = [a for a in actors if a]
    classes = {}
    for i in range(0, len(al), 128):
        chunk = al[i:i + 128]
        res = d.read_batch([(a + 0x10, 8) for a in chunk])
        for a, b in zip(chunk, res):
            if b:
                c = struct.unpack("<Q", b)[0]
                classes.setdefault(c, []).append(a)

    sup = {}
    derived = _walk_sup(d, list(classes.keys()), SPC_CLS, sup)

    pawns = [a for c in derived for a in classes.get(c, [])]
    if not pawns:
        return False

    # 本地 Pawn: PlayerState(+0x5F8) 非 0
    lp = 0
    for a in pawns:
        ps = _q(d, a + 0x5F8)
        if 0x10000 < ps < 0x00007FFFFFFF0000:
            lp = a
            break
    if not lp:
        return False

    # 在 Pawn 内存里找指向 PlayerController 派生类的指针槽
    body = d.read(lp, 0x4000)
    if not body:
        return False

    def is_pc(c):
        cur = c
        for _ in range(24):
            if cur == PC_CLS:
                return True
            nx = gs(cur)
            if not nx or nx == cur:
                return False
            cur = nx
        return False

    slot = 0
    pc = 0
    cand = []
    for off in range(0, len(body) - 8, 8):
        v = struct.unpack_from("<Q", body, off)[0]
        if 0x10000 < v < 0x00007FFFFFFF0000:
            cand.append((off, v))
    # 批量读每个候选指针的 Class 指针（代替逐个 d.read 往返）
    cls_of = {}
    vs = [v for _, v in cand]
    for i in range(0, len(vs), 128):
        chunk = vs[i:i + 128]
        res = d.read_batch([(v + 0x10, 8) for v in chunk])
        for v, b in zip(chunk, res):
            if b:
                cls_of[v] = struct.unpack("<Q", b)[0]
    pcset = _walk_sup(d, list(set(cls_of.values())), PC_CLS, sup)
    for off, v in cand:
        c = cls_of.get(v, 0)
        if c in pcset:
            slot = off
            pc = v
            break
    if not slot or not pc:
        return False

    esp.lp = lp + slot - 0x30
    ok = esp.refresh()
    if log and ok:
        log("relocate ok: pawn=0x%X pc=0x%X slot=+0x%X lp=0x%X (%.1fs)"
            % (lp, pc, slot, esp.lp, time.time() - t0))
    return bool(ok)

# ============ 自动类地址解析（游戏重启后类地址会变） ============
import json as _json

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CK = os.path.join(_ROOT, "logs", "class_cache.json")


def _load_ck():
    try:
        return _json.load(open(_CK, encoding="utf-8"))
    except Exception:
        return {}


def _save_ck(z):
    try:
        _json.dump(z, open(_CK, "w"), indent=1)
    except Exception:
        pass


def _probe_cls_by_ue(d, ue, vt_hint=0):
    for h in findq(d, ue):
        o = h - 0x18
        b = d.read(o, 0x30)
        if not b:
            continue
        v, = struct.unpack_from("<Q", b, 0)
        fl, ix = struct.unpack_from("<II", b, 8)
        ni = struct.unpack_from("<I", b, 0x18)[0]
        if ni != ue or ix <= 0 or ix >= 4000000:
            continue
        if vt_hint and v != vt_hint:
            continue
        return o, v
    return 0, 0


def _ue_by_hexname(d, name):
    pat = "00" + name.encode("ascii").hex() + "00"
    try:
        os.remove(r"C:\ProgramData\sc_findstr.txt")
    except OSError:
        pass
    d.cmd("findstr 0x" + pat, wait=r"findstr done", timeout=300)
    try:
        t = open(r"C:\ProgramData\sc_findstr.txt", "rb").read().decode("utf-8", "ignore")
    except OSError:
        return 0
    for l in t.splitlines():
        if not l.startswith("hit "):
            continue
        h = int(l.split()[1], 16)
        raw = d.read(h - 3, 4 + len(name) + 1)
        if not raw or len(raw) < 4 + len(name) + 1:
            continue
        idx = struct.unpack_from("<i", raw, 0)[0]
        if raw[4:4 + len(name)] == name.encode("ascii") and raw[4 + len(name)] == 0:
            if 0 <= idx < 8_000_000:
                return idx // 2
    return 0


def _cls_from_json(ue):
    try:
        z = _json.load(open(os.path.join(_ROOT, "logs", "uobj_classes.json"), encoding="utf-8", errors="ignore"))
    except Exception:
        return 0
    for k, rec in z.items():
        if int(rec.get("nameIdx", -1)) == ue:
            return int(k)
    return 0


def _game_pid():
    import re as _re
    try:
        t = open(r"C:\ProgramData\kmaplog.txt", "rb").read().decode("utf-8", "ignore")
        m = _re.findall(r"game pid=(\d+)", t)
        return int(m[-1]) if m else 0
    except Exception:
        return 0


def ensure_anchors(esp, log=print):
    global LEVEL_CLS, PC_CLS, SPC_CLS
    d = esp.d
    ck = _load_ck()
    lvl_ue = ck.get("level_ue", 0); spc_ue = ck.get("spc_ue", 0); pc_ue = ck.get("pc_ue", 0)
    vt = ck.get("cls_vt", 0)

    def valid(o, ue):
        b = d.read(o, 0x30)
        if not b:
            return False
        v, = struct.unpack_from("<Q", b, 0)
        fl, ix = struct.unpack_from("<II", b, 8)
        ni = struct.unpack_from("<I", b, 0x18)[0]
        return (0 < ix < 4000000) and (not ue or ni == ue) and (not vt or v == vt)

    if valid(LEVEL_CLS, lvl_ue) and valid(SPC_CLS, spc_ue) and valid(PC_CLS, pc_ue):
        return True

    if vt and spc_ue and pc_ue and lvl_ue:
        l = _probe_cls_by_ue(d, lvl_ue, vt)[0]
        s = _probe_cls_by_ue(d, spc_ue, vt)[0]
        p = _probe_cls_by_ue(d, pc_ue, vt)[0]
        if l and s and p:
            LEVEL_CLS, SPC_CLS, PC_CLS = l, s, p
            log("anchors from ue cache: level=0x%X spc=0x%X pc=0x%X" % (l, s, p))
            return True

    log("bootstrap: 类地址失效，开始区域扫描（可能耗时数分钟）")
    try:
        from tools import uobj_scan_regions as usr, uobj_scan as us
        import sys as _sys
        pid = _game_pid()
        old = _sys.argv
        _sys.argv = ["x", "--pid", str(pid)]
        try:
            usr.main()
        finally:
            _sys.argv = old
        us.cmd_classes(None)
    except Exception as e:
        log("bootstrap scan fail: %r" % (e,))
        return False

    lvl_ue = _ue_by_hexname(d, "Level")
    spc_ue = _ue_by_hexname(d, "STExtraPlayerCharacter")
    pc_ue = _ue_by_hexname(d, "STExtraPlayerController")
    l = _cls_from_json(lvl_ue); s = _cls_from_json(spc_ue); p = _cls_from_json(pc_ue)
    if not (l and s and p):
        log("bootstrap name resolve fail: ues=%s classes=%s" % ((lvl_ue, spc_ue, pc_ue), (l, s, p)))
        return False
    b = d.read(s, 0x30)
    vt = struct.unpack_from("<Q", b, 0)[0] if b else 0
    LEVEL_CLS, SPC_CLS, PC_CLS = l, s, p
    _save_ck({"level_ue": lvl_ue, "spc_ue": spc_ue, "pc_ue": pc_ue, "cls_vt": vt,
              "level": l, "spc": s, "pc": p})
    log("bootstrap ok: level=0x%X spc=0x%X pc=0x%X vt=0x%X" % (l, s, p, vt))
    return True

