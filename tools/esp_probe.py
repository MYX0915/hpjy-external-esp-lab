# -*- coding: utf-8 -*-
"""
探测 + 喂数据：读实体 → 算距离 → 写 sc_feed.bin（overlay 只负责画）

数据流（和 inject-kit 的分层一致，逻辑全在用户态）：

    drv.py(rdm)  →  UWorld → PersistentLevel → Actors[]  →  每个 Actor 取 origin/hp/team
                                ↓
                        sc_feed.bin（84B 头 + N*48B）
                                ↓
                        esp/overlay.exe（分层窗口，60fps，零拷贝读）

offsets.json 里没有的偏移会跳过对应字段，overlay 只画拿到的部分——
这样在偏移逐步定位的过程中，画面是渐进变完整的。

用法：
  python tools\\esp_probe.py                      # 默认 60Hz
  python tools\\esp_probe.py --hz 30 --range 300
  python tools\\esp_probe.py --local 0x1F3A2C0010  # 手工指定本地 Actor
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                       # noqa: E402
from lib import pe as pemod                      # noqa: E402
from lib import ue4                              # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS_PATH = os.path.join(HERE, "offsets.json")
FEED = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "sc_feed.bin")
FEED_TMP = FEED + ".tmp"

FEED_MAGIC = b"EF01"
FEED_VERSION = 2
HEADER = struct.Struct("<4sIIII16f")          # 4+4+4+4+4+64 = 84
ENTITY_V1 = struct.Struct("<3f3fi i16s")      # 48  (旧格式，overlay 仍兼容)
# v2: 前 48 字节与 v1 相同布局，追加 boneMask + 8 根骨骼世界坐标
ENTITY_V2 = struct.Struct("<3f3fi iI16s24f")  # 48 + 4 + 96 = 148

# 骨骼槽位顺序必须和 overlay.cpp / tools\skeleton.py 完全一致
BONE_SLOTS = ("head", "chest", "pelvis", "lhand", "rhand", "lfoot", "rfoot", "root")


def load_offsets():
    with open(OFFSETS_PATH, "r", encoding="utf-8-sig") as f:
        return json.load(f)


class Probe:
    def __init__(self, args):
        self.args = args
        self.off = load_offsets()
        self.drv = Driver()
        if not self.drv.alive():
            raise SystemExit("驱动不在线")
        self.base = self.drv.module_base(refresh=True)
        self.pe = pemod.from_memory(self.drv, self.base)
        self.local = int(args.local, 0) if args.local else None
        self.frame = 0

    # ---------------- 读世界
    def uworld(self):
        """优先走 base+RVA 的静态槽；没有 RVA 时退回上次扫描到的那次会话地址。"""
        off = self.off
        if off.get("gworld_rva") is not None:
            return self.drv.ptr(self.base + off["gworld_rva"])
        if off.get("_slot_va"):
            return self.drv.ptr(off["_slot_va"])
        return off.get("gworld_va") or None

    def actors(self):
        off = self.off
        w = self.uworld()
        if not w:
            return []
        pl_off = off["uworld"]["PersistentLevel"]
        a_off = off["ulevel"]["Actors"]
        if pl_off is None or a_off is None:
            return []
        level = self.drv.ptr(w + pl_off)
        if not level:
            return []
        data, num, _ = ue4.read_tarray(self.drv, level + a_off)
        if not data:
            return []
        n = min(num, self.args.max_actors)
        blob = self.drv.read(data, 8 * n)
        if not blob:
            return []
        out = []
        for i in range(len(blob) // 8):
            p, = struct.unpack_from("<Q", blob, i * 8)
            if ue4.plausible_heap_ptr(p):
                out.append(p)
        return out

    # ---------------- 读字段（批量，一次 rdm 拼多段）
    def fields(self, ptrs):
        off = self.off["actor"]
        o_off = off.get("Origin")
        hp_off = off.get("Health")
        hpm_off = off.get("HealthMax")
        team_off = off.get("Team")
        dead_off = off.get("Dead")
        ops, plan = [], []
        for p in ptrs:
            seg = []
            if o_off is not None:
                seg.append(("origin", len(ops)))
                ops.append((p + o_off, 12))
            if hp_off is not None:
                seg.append(("hp", len(ops)))
                ops.append((p + hp_off, 4))
            if hpm_off is not None:
                seg.append(("hpmax", len(ops)))
                ops.append((p + hpm_off, 4))
            if team_off is not None:
                seg.append(("team", len(ops)))
                ops.append((p + team_off, 4))
            if dead_off is not None:
                seg.append(("dead", len(ops)))
                ops.append((p + dead_off, 1))
            plan.append((p, dict(seg)))
        res = []
        for i in range(0, len(ops), 128):
            res.extend(self.drv.read_batch(ops[i:i + 128]))
        out = []
        for idx, (p, seg) in enumerate(plan):
            ent = {"addr": p, "origin": None, "hp": None, "hpmax": None,
                   "team": None, "dead": False}
            for key, oi in seg.items():
                b = res[oi] if oi < len(res) else None
                if not b:
                    continue
                if key == "origin":
                    ent["origin"] = struct.unpack("<3f", b)
                elif key == "hp":
                    ent["hp"], = struct.unpack("<i", b)
                elif key == "hpmax":
                    ent["hpmax"], = struct.unpack("<i", b)
                elif key == "team":
                    ent["team"], = struct.unpack("<i", b)
                elif key == "dead":
                    ent["dead"] = b[0] != 0
            out.append(ent)
        return out

    # ---------------- 本地玩家
    def pick_local(self, ents):
        if self.local:
            for e in ents:
                if e["addr"] == self.local:
                    return e
        cand = [e for e in ents
                if e["origin"] and (e["hp"] is None or e["hp"] > 0)]
        if not cand:
            return None
        cam_off = self.off["camera"].get("Origin")
        if cam_off is not None:
            c = self.drv.vec3(cand[0]["addr"] + cam_off)
            if c:
                cand.sort(key=lambda e: ue4.dist3(e["origin"], c))
                self.local = cand[0]["addr"]
                return cand[0]
        self.local = cand[0]["addr"]
        return cand[0]

    # ---------------- 相机
    def matrix(self):
        m_off = self.off["camera"].get("Matrix")
        owner = self.off["camera"].get("Manager")
        if m_off is None or not owner:
            return None
        blob = self.drv.read(owner + m_off, 64)
        return ue4.matrix_from_bytes(blob) if blob else None

    # ---------------- 骨骼（可选：offsets.json 里有 skeleton 配置才启用）
    def bones(self, ptrs):
        """
        三趟批量读拿 8 根关键骨骼的世界坐标：
          ① actor + Mesh      → component
          ② comp + ToWorld    → ComponentToWorld 矩阵；comp + Transforms → 数组头
          ③ 每根骨骼 comp/array + idx*0x30 → FTransform → 乘 CTW 得世界坐标
        返回 {actor: [(x,y,z) × 8]}
        """
        sk = self.off.get("skeleton") or {}
        slots = sk.get("BoneSlots") or {}
        if not sk.get("Mesh") or not sk.get("Transforms"):
            return {}
        m_off = sk["Mesh"]
        t_off = sk["Transforms"]
        to_off = sk.get("ComponentToWorld") or 0x1F0
        tarray = sk.get("TransformsMode") == "tarray"

        want = [p for p in ptrs][: self.args.bone_actors]
        if not want:
            return {}

        # ① component
        comps = []
        for i in range(0, len(want), 128):
            comps.extend(self.drv.read_batch([(p + m_off, 8) for p in want[i:i + 128]]))
        comp_of = {}
        for p, b in zip(want, comps):
            if not b:
                continue
            c, = struct.unpack("<Q", b)
            if ue4.plausible_heap_ptr(c):
                comp_of[p] = c
        if not comp_of:
            return {}

        # ② CTW + 数组头
        ops, keys = [], []
        for p, c in comp_of.items():
            ops.append((c + to_off, 0x30))
            keys.append(("ctw", p))
            ops.append((c + t_off, 0x10))
            keys.append(("arr", p))
        res = []
        for i in range(0, len(ops), 128):
            res.extend(self.drv.read_batch(ops[i:i + 128]))
        ctw_of, arr_of = {}, {}
        for (kind, p), b in zip(keys, res):
            if not b:
                continue
            if kind == "ctw":
                ctw_of[p] = self._ctw_matrix(b)
            else:
                data, num, mx = struct.unpack("<Qii", b)
                if tarray and ue4.plausible_heap_ptr(data) and data:
                    arr_of[p] = (data, min(num, 300))
                else:
                    arr_of[p] = (comp_of[p] + t_off, None)

        # ③ 逐骨骼取 FTransform
        ops, keys = [], []
        for p, (base, num) in arr_of.items():
            ctw = ctw_of.get(p)
            if not ctw or not ue4.plausible_heap_ptr(base):
                continue
            for slot in BONE_SLOTS:
                idx = slots.get(slot)
                if idx is None:
                    continue
                if num is not None and idx >= num:
                    continue
                ops.append((base + idx * 0x30, 0x30))
                keys.append((p, slot))
        if not ops:
            # 没有槽位映射时退回"只读 root"之外的原始索引 0..7，便于调试
            for p, (base, num) in arr_of.items():
                if not ctw_of.get(p) or not ue4.plausible_heap_ptr(base):
                    continue
                for i in range(8):
                    if num is not None and i >= num:
                        break
                    ops.append((base + i * 0x30, 0x30))
                    keys.append((p, BONE_SLOTS[i]))
        res = []
        for i in range(0, len(ops), 128):
            res.extend(self.drv.read_batch(ops[i:i + 128]))

        out = {p: [None] * 8 for p in arr_of}
        for (p, slot), b in zip(keys, res):
            if not b or p not in ctw_of:
                continue
            w = self._transform_world(ctw_of[p], b)
            if w:
                out[p][BONE_SLOTS.index(slot)] = w
        return out

    @staticmethod
    def _ctw_matrix(blob):
        qx, qy, qz, qw = struct.unpack_from("<4f", blob, 0)
        tx, ty, tz = struct.unpack_from("<3f", blob, 0x10)
        sx, sy, sz = struct.unpack_from("<3f", blob, 0x20)
        n = (qx * qx + qy * qy + qz * qz + qw * qw) ** 0.5
        if abs(n - 1.0) > 0.2:
            return None
        return [
            (1 - 2 * (qy * qy + qz * qz)) * sx, 2 * (qx * qy - qw * qz) * sx, 2 * (qx * qz + qw * qy) * sx, 0.0,
            2 * (qx * qy + qw * qz) * sy, (1 - 2 * (qx * qx + qz * qz)) * sy, 2 * (qy * qz - qw * qx) * sy, 0.0,
            2 * (qx * qz - qw * qy) * sz, 2 * (qy * qz + qw * qx) * sz, (1 - 2 * (qx * qx + qy * qy)) * sz, 0.0,
            tx, ty, tz, 1.0,
        ]

    @staticmethod
    def _transform_world(ctw, blob):
        qx, qy, qz, qw = struct.unpack_from("<4f", blob, 0)
        n = (qx * qx + qy * qy + qz * qz + qw * qw) ** 0.5
        if abs(n - 1.0) > 0.2:
            return None
        tx, ty, tz = struct.unpack_from("<3f", blob, 0x10)
        sx, sy, sz = struct.unpack_from("<3f", blob, 0x20)
        local = [
            (1 - 2 * (qy * qy + qz * qz)) * sx, 2 * (qx * qy - qw * qz) * sx, 2 * (qx * qz + qw * qy) * sx, 0.0,
            2 * (qx * qy + qw * qz) * sy, (1 - 2 * (qx * qx + qz * qz)) * sy, 2 * (qy * qz - qw * qx) * sy, 0.0,
            2 * (qx * qz - qw * qy) * sz, 2 * (qy * qz + qw * qx) * sz, (1 - 2 * (qx * qx + qy * qy)) * sz, 0.0,
            tx, ty, tz, 1.0,
        ]
        w = ue4.transform_mul(ctw, local)
        return (w[12], w[13], w[14])

    # ---------------- 写 feed
    def write_feed(self, w, h, matrix, rows):
        hdr = HEADER.pack(FEED_MAGIC, FEED_VERSION, len(rows), w, h,
                          *([matrix[i] for i in range(16)] if matrix else [0.0] * 16))
        buf = bytearray(hdr)
        for r in rows:
            name = str(r.get("name", ""))[:15].encode("utf-8", "replace")
            bones = r.get("bones") or [None] * 8
            mask = 1 if any(bones) else 0
            flat = []
            for b in bones:
                flat.extend(b if b else (0.0, 0.0, 0.0))
            buf += ENTITY_V2.pack(r["x"], r["y"], r["z"],
                                  float(r.get("hp") or 0), float(r.get("hpmax") or 0),
                                  r.get("dist", 0.0), int(r.get("team") or 0),
                                  int(r.get("flags") or 0), mask, name.ljust(16, b"\0"),
                                  *flat)
        with open(FEED_TMP, "wb") as f:
            f.write(buf)
        os.replace(FEED_TMP, FEED)

    # ---------------- 主循环
    def run(self):
        a = self.args
        period = 1.0 / max(1, a.hz)
        print("probe 启动：base=0x%X  %.0fHz  范围 %.0fm" % (self.base, a.hz, a.range))
        last_stat = 0.0
        stat = {"tick": 0, "actors": 0, "drawn": 0}
        while True:
            t0 = time.perf_counter()
            ptrs = self.actors()
            ents = self.fields(ptrs) if ptrs else []
            local = self.pick_local(ents) if ents else None
            matrix = self.matrix()
            rows = []
            if local and local["origin"]:
                lp = local["origin"]
                for e in ents:
                    if e["addr"] == local["addr"] or not e["origin"]:
                        continue
                    if e["dead"]:
                        continue
                    if e["hp"] is not None and e["hp"] <= 0:
                        continue
                    if a.enemy_only and e["team"] is not None and local["team"] is not None \
                            and e["team"] == local["team"]:
                        continue
                    dist = ue4.dist3(lp, e["origin"])
                    if dist > a.range:
                        continue
                    rows.append({
                        "_addr": e["addr"],
                        "x": e["origin"][0], "y": e["origin"][1], "z": e["origin"][2],
                        "hp": e["hp"], "hpmax": e["hpmax"],
                        "team": e["team"], "dist": dist,
                        "flags": 1 if (e["team"] is not None and local["team"] is not None
                                       and e["team"] != local["team"]) else 0,
                    })
            # 骨骼：只对最近的 N 个目标读，控制带宽（每帧 3 次批量读）
            if a.bones and rows:
                rows.sort(key=lambda r: r["dist"])
                sub = rows[:a.bone_actors]
                bmap = self.bones([r["_addr"] for r in sub])
                for r in sub:
                    r["bones"] = bmap.get(r["_addr"])
            self.write_feed(a.w, a.h, matrix, rows)

            stat["tick"] += 1
            stat["actors"] = len(ents)
            stat["drawn"] = len(rows)
            now = time.perf_counter()
            if now - last_stat > 1.0:
                print("tick=%d actors=%d drawn=%d local=%s loop=%.1fms"
                      % (stat["tick"], stat["actors"], stat["drawn"],
                         ("0x%X" % local["addr"]) if local else "-",
                         (now - t0) * 1000))
                last_stat = now
            sleep = period - (time.perf_counter() - t0)
            if sleep > 0:
                time.sleep(sleep)
            else:
                self.frame += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hz", type=float, default=60)
    ap.add_argument("--range", type=float, default=400.0, help="绘制/输出距离（游戏单位 uu）")
    ap.add_argument("--w", type=int, default=1920)
    ap.add_argument("--h", type=int, default=1080)
    ap.add_argument("--max-actors", type=int, default=512)
    ap.add_argument("--local", default=None)
    ap.add_argument("--enemy-only", action="store_true", default=True)
    ap.add_argument("--all", dest="enemy_only", action="store_false")
    ap.add_argument("--bones", action="store_true", default=False,
                    help="启用骨骼（需要 offsets.json 里已有 skeleton 配置）")
    ap.add_argument("--bone-actors", type=int, default=12, help="每帧读骨骼的目标数上限")
    Probe(ap.parse_args()).run()


if __name__ == "__main__":
    main()
