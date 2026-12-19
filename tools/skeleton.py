# -*- coding: utf-8 -*-
r"""
骨骼链定位：Actor → USkeletalMeshComponent → FTransform[] → 世界坐标

UE4.18 的骨骼链路（外部只读版）：

    AActor
      └─ Mesh (USkeletalMeshComponent*)          ← 派生类里的指针，偏移要现场定
           ├─ ComponentToWorld (FTransform, 4x4) ← 组件自身世界变换
           └─ CachedComponentSpaceTransforms     ← FTransform[]，每骨骼 0x30 字节
                世界坐标 = ComponentToWorld × BoneTransform

两个坑（本工具就是为它们写的）：

1. **组件指针偏移不是 AActor 的标准成员**。ACharacter 有 `Mesh`，但腾讯在
   `STExtraPlayerCharacter` 里可能又存了一份/包了一层，所以不能只试 0x320。
   这里的做法是：候选组 + **结构校验**（组件解引用后的 ComponentToWorld 平移
   必须 ≈ Actor 世界坐标，误差 < 5uu），不靠"猜中某个值"。

2. **骨骼索引 → 骨骼名**在外部没有反射表。做法是：在组件窗口里找
   `TArray<FName>`，用 FNamePool 解出名字，命中 head/hand_l/foot_r 这类关键词
   就认为找到了骨骼名表，建立 索引→槽位 映射（head/chest/pelvis/lhand/rhand/lfoot/rfoot）。

用法：
    python tools\skeleton.py find                 # 找组件 + 变换数组偏移（写 offsets.json）
    python tools\skeleton.py find --self 0x...    # 只对本人做（更快更准）
    python tools\skeleton.py bones                # 打印前 20 根骨骼的世界坐标
    python tools\skeleton.py names                # 尝试建立 索引→骨骼名 映射
    python tools\skeleton.py verify               # 交叉验证：队友/敌人骨架高度是否 150~200uu
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver          # noqa: E402
from lib import pe as pemod          # noqa: E402
from lib import ue4                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS_PATH = os.path.join(HERE, "offsets.json")

# UE4.18 候选（docs\04 / sdk\ue4_layout.py）
CAND_MESH_PTR   = (0x320, 0x318, 0x330, 0x328, 0x300, 0x2F8, 0x340, 0x1D0)
CAND_TRANSFORMS = (0x744, 0x738, 0x750, 0x928, 0x758)   # CachedComponentSpaceTransforms
CAND_TOWORLD    = (0x1F0, 0x220, 0x1E0)                  # USceneComponent::ComponentToWorld

# 骨骼槽位（overlay 画线用固定顺序）
SLOT_NAMES = ("head", "chest", "pelvis", "lhand", "rhand", "lfoot", "rfoot", "root")
SLOT_PATTERNS = {
    "head":  ("head",),
    "chest": ("spine_02", "spine_03", "spine2", "spine3", "chest", "upperchest"),
    "pelvis": ("pelvis", "hips", "bip001_pelvis", "root"),
    "lhand": ("hand_l", "l_hand", "bip001_l_hand", "lowerarm_l"),
    "rhand": ("hand_r", "r_hand", "bip001_r_hand", "lowerarm_r"),
    "lfoot": ("foot_l", "l_foot", "ball_l", "calf_l"),
    "rfoot": ("foot_r", "r_foot", "ball_r", "calf_r"),
}

BONE_KEYWORDS = ("head", "neck", "spine", "pelvis", "hips", "hand", "foot",
                 "arm", "leg", "clavicle", "thigh", "calf")


def load_offsets():
    with open(OFFSETS_PATH, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def save_offsets(off):
    with open(OFFSETS_PATH, "w", encoding="utf-8") as f:
        json.dump(off, f, indent=2, ensure_ascii=False)
    print("[offsets] 已更新 %s" % OFFSETS_PATH)


class Skel:
    def __init__(self, args):
        self.args = args
        self.off = load_offsets()
        self.drv = Driver()
        if not self.drv.alive():
            raise SystemExit("驱动不在线")
        self.base = self.drv.module_base(refresh=True)
        self.pe = pemod.from_memory(self.drv, self.base)
        self.pool = None

    # ---------------- 目标
    def actors(self, limit=64):
        w = None
        if self.off.get("gworld_rva") is not None:
            w = self.drv.ptr(self.base + self.off["gworld_rva"])
        if not w:
            w = self.off.get("gworld_va")
        if not w:
            return []
        level = self.drv.ptr(w + self.off["uworld"]["PersistentLevel"])
        data, num, _ = ue4.read_tarray(self.drv, level + self.off["ulevel"]["Actors"])
        if not data:
            return []
        blob = self.drv.read(data, 8 * min(num, limit)) or b""
        return [struct.unpack_from("<Q", blob, i * 8)[0]
                for i in range(len(blob) // 8)
                if ue4.plausible_heap_ptr(struct.unpack_from("<Q", blob, i * 8)[0])]

    def origin_of(self, actor):
        o = self.off["actor"].get("Origin")
        return self.drv.vec3(actor + o) if o is not None else None

    # ---------------- 组件校验
    def component_is_valid(self, actor, comp):
        """
        结构校验（不看类名就够硬）：
          * comp 是堆指针，且 [comp] 是映像 .rdata 里的 vtable
          * comp 里某个候选 Transform 偏移处的矩阵，其平移 ≈ actor 世界坐标（<5uu）
        """
        if not ue4.plausible_heap_ptr(comp) or self.pe.in_image(comp):
            return None
        vt = self.drv.ptr(comp)
        if not vt or not self.pe.is_vtable_candidate(vt):
            return None
        actor_pos = self.origin_of(actor)
        if not actor_pos:
            return None
        for toff in CAND_TOWORLD:
            m = ue4.read_transform(self.drv, comp + toff)
            if not m:
                continue
            t = (m[12], m[13], m[14])
            if ue4.dist3(t, actor_pos) < 5.0:
                return {"vtable": vt, "toworld_off": toff, "pos": t}
        return None

    # ---------------- 变换数组
    def probe_transforms(self, comp, actor_pos):
        """
        CachedComponentSpaceTransforms：可能是 FTransform[] 内联，也可能是 TArray。
        判据：连续若干元素的四元数模长 ≈ 1（FTransform 首 16 字节是 FQuat）。
        """
        for toff in CAND_TRANSFORMS:
            for mode in ("inline", "tarray"):
                base = comp + toff
                count = 0
                if mode == "tarray":
                    data, num, mx = ue4.read_tarray(self.drv, base)
                    if not data or not (10 <= num <= 400):
                        continue
                    base = data
                    count = min(num, 8)
                else:
                    count = 8
                good = 0
                for i in range(count):
                    q = self.drv.read(base + i * 0x30, 16)
                    if not q:
                        break
                    qx, qy, qz, qw = struct.unpack("<4f", q)
                    n = (qx * qx + qy * qy + qz * qz + qw * qw) ** 0.5
                    if abs(n - 1.0) < 0.05:
                        good += 1
                if good >= max(4, count - 1):
                    return {"transforms_off": toff, "mode": mode, "good": good}
        return None

    def find(self):
        actors = [int(self.args.self, 0)] if self.args.self else self.actors()
        if not actors:
            print("拿不到 Actor：先跑 discover.py uworld / origin")
            return
        print("在 %d 个 Actor 上试组件候选偏移 %s" % (len(actors), CAND_MESH_PTR))
        hits = {}
        for a in actors[:12]:
            pos = self.origin_of(a)
            if not pos:
                continue
            for moff in CAND_MESH_PTR:
                comp = self.drv.ptr(a + moff)
                info = self.component_is_valid(a, comp)
                if not info:
                    continue
                tf = self.probe_transforms(comp, pos)
                key = (moff, info["toworld_off"], tf["transforms_off"] if tf else None,
                       tf["mode"] if tf else None)
                hits[key] = hits.get(key, 0) + 1
                if tf:
                    print("  Actor=0x%X  Mesh+0x%X → comp=0x%X  校验通过 "
                          "(toWorld+0x%X)  变换+0x%X(%s) %d/8"
                          % (a, moff, comp, info["toworld_off"],
                             tf["transforms_off"], tf["mode"], tf["good"]))
        if not hits:
            print("\n没有命中。排查：")
            print("  1) 目标必须在对局里且模型已加载（训练场最好）")
            print("  2) actor.Origin 必须已定稿（docs\\02 步骤 4）")
            print("  3) 加大候选组：CAND_MESH_PTR / CAND_TRANSFORMS")
            return
        best = max(hits.items(), key=lambda kv: kv[1])[0]
        print("\n最佳组合：Mesh+0x%X  toWorld+0x%X  transforms+0x%X(%s)  命中 %d 个 Actor"
              % (best[0], best[1], best[2], best[3], hits[best]))
        o = load_offsets()
        o["actor"]["Mesh"] = best[0]
        o["skeleton"] = {
            "Mesh": best[0],
            "ComponentToWorld": best[1],
            "Transforms": best[2],
            "TransformsMode": best[3],
            "BoneSlots": {},
        }
        save_offsets(o)
        print("下一步：python tools\\skeleton.py names   # 建 索引→槽位 映射")

    # ---------------- 骨骼名映射
    def names(self):
        sk = self.off.get("skeleton") or {}
        if not sk.get("Mesh"):
            print("先跑 skeleton.py find")
            return
        pool = ue4.FNamePool.locate(self.drv)
        if not pool:
            print("FNamePool 不可用，无法解骨骼名")
            return
        self.pool = pool
        actors = [int(self.args.self, 0)] if self.args.self else self.actors(16)
        target = None
        for a in actors:
            comp = self.drv.ptr(a + sk["Mesh"])
            if ue4.plausible_heap_ptr(comp) and self.component_is_valid(a, comp):
                target = (a, comp)
                break
        if not target:
            print("找不到有效组件")
            return
        a, comp = target
        print("在组件 0x%X 的窗口里找 TArray<FName>（骨骼名表）" % comp)
        best = None
        for off in range(0, 0x400, 8):
            data, num, mx = ue4.read_tarray(self.drv, comp + off)
            if not data or not (20 <= num <= 400):
                continue
            blob = self.drv.read(data, 8 * min(num, 40))
            if not blob:
                continue
            names = []
            for i in range(len(blob) // 8):
                idx, numr = struct.unpack_from("<II", blob, i * 8)
                names.append(pool.name(idx, numr))
            decent = [n for n in names if n and all(32 <= ord(c) < 127 for c in n)]
            hits = [n for n in decent if any(k in n.lower() for k in BONE_KEYWORDS)]
            if len(hits) >= 3 and len(decent) >= max(6, len(names) // 2):
                print("  候选 +0x%X: num=%d 可解码 %d 命中关键词 %d  例: %s"
                      % (off, num, len(decent), len(hits), hits[:6]))
                if best is None or len(hits) > best[1]:
                    best = (off, len(hits), num, names)
        if not best:
            print("没找到骨骼名表：可能被 strip（这版客户端常见）。")
            print("替代方案：用骨骼数量 + 层级（父子索引）推断，或直接从 SkeletalMesh 资产里找。")
            return
        off, nhits, num, names = best
        slots = {}
        for i, n in enumerate(names):
            if not n:
                continue
            low = n.lower()
            for slot, pats in SLOT_PATTERNS.items():
                if slot in slots:
                    continue
                if any(p in low for p in pats):
                    slots[slot] = i
        print("\n骨骼名表偏移 +0x%X，共 %d 根，槽位映射：" % (off, num))
        for s in SLOT_NAMES:
            if s in slots:
                print("   %-7s idx=%-3d (%s)" % (s, slots[s], names[slots[s]]))
        o = load_offsets()
        o.setdefault("skeleton", {})
        o["skeleton"]["NameArray"] = off
        o["skeleton"]["BoneCount"] = num
        o["skeleton"]["BoneSlots"] = slots
        save_offsets(o)

    # ---------------- 打印骨骼世界坐标
    def bones(self):
        sk = self.off.get("skeleton") or {}
        if not sk.get("Transforms"):
            print("先跑 skeleton.py find")
            return
        actor = int(self.args.self, 0) if self.args.self else None
        if not actor:
            lst = self.actors(8)
            actor = lst[0] if lst else None
        if not actor:
            print("拿不到 Actor")
            return
        world = read_bone_world(self.drv, actor, sk)
        if not world:
            print("骨骼读取失败")
            return
        print("Actor=0x%X  骨骼 %d 根" % (actor, len(world)))
        for i, w in enumerate(world[:20]):
            print("   [%2d] (%.1f, %.1f, %.1f)" % (i, w[0], w[1], w[2]))
        if len(world) > 1:
            # 骨架高度自检：最高与最低骨骼的 Z 差应在 120~220uu（1.2~2.2m）
            zs = [w[2] for w in world]
            print("   Z 范围 %.1f ~ %.1f  (高差 %.1f uu)" % (min(zs), max(zs), max(zs) - min(zs)))

    def verify(self):
        sk = self.off.get("skeleton") or {}
        if not sk.get("Transforms"):
            print("先跑 skeleton.py find")
            return
        actors = self.actors(16)
        print("对 %d 个 Actor 做骨架高度自检（120~220uu 为合理）" % len(actors))
        ok = 0
        for a in actors:
            world = read_bone_world(self.drv, a, sk)
            if not world:
                continue
            zs = [w[2] for w in world]
            h = max(zs) - min(zs)
            flag = "OK" if 120 <= h <= 220 else "??"
            print("   Actor=0x%X bones=%d 高差=%.1f %s" % (a, len(world), h, flag))
            ok += 1 if 120 <= h <= 220 else 0
        print("合理 %d / %d" % (ok, len(actors)))


def read_bone_world(drv, actor, sk):
    """按 offsets.json 的 skeleton 配置读出一整条骨架的世界坐标"""
    comp = drv.ptr(actor + sk["Mesh"])
    if not ue4.plausible_heap_ptr(comp):
        return None
    toff = sk.get("ComponentToWorld") or 0x1F0
    ctw = ue4.read_transform(drv, comp + toff)
    if not ctw:
        return None
    base = comp + sk["Transforms"]
    count = 0
    if sk.get("TransformsMode") == "tarray":
        data, num, _ = ue4.read_tarray(drv, base)
        if not data:
            return None
        base = data
        count = min(num, 300)
    else:
        count = sk.get("BoneCount") or 128
    blob = drv.read(base, 0x30 * count)
    if not blob:
        return None
    out = []
    for i in range(len(blob) // 0x30):
        qx, qy, qz, qw = struct.unpack_from("<4f", blob, i * 0x30)
        tx, ty, tz = struct.unpack_from("<3f", blob, i * 0x30 + 0x10)
        sx, sy, sz = struct.unpack_from("<3f", blob, i * 0x30 + 0x20)
        n = (qx * qx + qy * qy + qz * qz + qw * qw) ** 0.5
        if abs(n - 1.0) > 0.2:
            continue
        local = [
            (1 - 2 * (qy * qy + qz * qz)) * sx, 2 * (qx * qy - qw * qz) * sx, 2 * (qx * qz + qw * qy) * sx, 0.0,
            2 * (qx * qy + qw * qz) * sy, (1 - 2 * (qx * qx + qz * qz)) * sy, 2 * (qy * qz - qw * qx) * sy, 0.0,
            2 * (qx * qz - qw * qy) * sz, 2 * (qy * qz + qw * qx) * sz, (1 - 2 * (qx * qx + qy * qy)) * sz, 0.0,
            tx, ty, tz, 1.0,
        ]
        w = ue4.transform_mul(ctw, local)
        out.append((w[12], w[13], w[14]))
    return out or None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["find", "bones", "names", "verify"])
    ap.add_argument("--self", default=None)
    args = ap.parse_args()
    s = Skel(args)
    {"find": s.find, "bones": s.bones, "names": s.names, "verify": s.verify}[args.mode]()


if __name__ == "__main__":
    main()
