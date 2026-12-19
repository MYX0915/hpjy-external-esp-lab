# -*- coding: utf-8 -*-
r"""
SDK → offsets.json 桥接：把 Dumper-7 导出的头文件解析成我们探针要的偏移

为什么需要它：Dumper-7 输出的是 C++ 头（成员声明顺序 + 部分带 `// 0x0030` 注释），
而我们的工具链要的是 offsets.json 里的数字。手工抄 20 个偏移容易错，
这个脚本做三件事：

  ① 解析指定类的成员偏移（优先用 `// 0x..` 注释；没有就按类型大小累加）
  ② 把关心的成员映射成 offsets.json 的字段（UWorld/ULevel/AActor/相机/骨骼/游戏类）
  ③ 解析不了的类/成员**明确报错并跳过**，绝不写猜测值

支持的类型大小（UE4.18 常见）：
    uint8/int8/char/bool=1  uint16=2  uint32/int32/float=4  uint64/int64/double=8
    指针=8  TArray/TSet/TMap=16  FName=8  FString=16  FVector=12  FVector2D=8
    FQuat=16  FRotator=12  FTransform=0x30  TWeakObjectPtr=8

用法：
    python tools\sdk_bridge.py --sdk "D:\Dumper7\Generated\CppSDK\SDK"
    python tools\sdk_bridge.py --sdk ... --json logs\sdk_parsed.json
    python tools\sdk_bridge.py --sdk ... --apply      # 写入 offsets.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFSETS = os.path.join(HERE, "offsets.json")

TYPE_SIZES = {
    "uint8": 1, "int8": 1, "char": 1, "unsigned char": 1, "bool": 1,
    "uint16": 2, "int16": 2, "short": 2,
    "uint32": 4, "int32": 4, "int": 4, "unsigned int": 4, "float": 4,
    "uint64": 8, "int64": 8, "double": 8, "size_t": 8,
    "FName": 8, "FString": 16, "FVector": 12, "FVector2D": 8, "FVector4": 16,
    "FQuat": 16, "FRotator": 12, "FTransform": 0x30, "FLinearColor": 16,
    "FColor": 4, "FGuid": 16, "FSoftObjectPath": 16, "FWeakObjectPtr": 8,
    "TWeakObjectPtr": 8, "FScriptDelegate": 16, "FMulticastScriptDelegate": 16,
}

FIELD_MAP = {
    # offsets.json 路径 -> (类名匹配, 成员名匹配)
    ("uworld", "PersistentLevel"): ("UWorld", r"^PersistentLevel$"),
    ("uworld", "Levels"): ("UWorld", r"^Levels$"),
    ("ulevel", "Actors"): ("ULevel", r"^Actors$"),
    ("actor", "RootComponent"): ("AActor", r"^RootComponent$"),
    ("camera", "Manager"): ("APlayerController", r"^PlayerCameraManager$"),
    ("camera", "Cache"): ("APlayerCameraManager", r"^CameraCache"),
    ("skeleton", "Mesh"): ("ACharacter", r"^(Mesh|SkeletalMesh)$"),
    ("skeleton", "Transforms"): ("USkeletalMeshComponent", r"CachedComponentSpaceTransforms"),
    ("skeleton", "ComponentToWorld"): ("USceneComponent", r"^ComponentToWorld$"),
}


def load_class(text, cls):
    """取出 `class <cls> ... { ... };` 的成员声明行"""
    m = re.search(r"class\s+%s\b[^{]*\{" % re.escape(cls), text)
    if not m:
        return None
    i = m.end()
    depth = 1
    j = i
    while j < len(text) and depth:
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
        j += 1
    body = text[i:j - 1]
    return body.splitlines()


def type_size(decl):
    d = decl.strip().rstrip(";")
    # 去掉数组维度
    arr = re.search(r"\[(\d+)\]", d)
    mult = int(arr.group(1)) if arr else 1
    base = re.sub(r"\[.*?\]", "", d)
    base = base.replace("const ", "").strip()
    if "*" in base:
        return 8 * mult
    if base.startswith("TArray<") or base.startswith("TSet<") or base.startswith("TMap<"):
        return 16 * mult
    # 取最后一个标识符作类型名（去掉 struct/class 前缀）
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_:<>]*", base)
    if not tokens:
        return None
    t = tokens[-1]
    t = t.split("::")[-1]
    if t in TYPE_SIZES:
        return TYPE_SIZES[t] * mult
    return None


def parse_members(lines, verbose=False):
    """返回 [(name, offset, size_or_None)]；遇到未知类型即停止累加并标注"""
    out = []
    off = 0
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("//") or s.startswith("public:") or s.startswith("private:") \
                or s.startswith("protected:") or s.startswith("using ") or s.startswith("friend "):
            continue
        # 只跳过"类型定义行"（含 { 或以 final/冒号结尾），不要跳过 `class ULevel* PersistentLevel;` 这种成员
        if "{" in s or re.match(r"^(class|struct|enum)\s+\w+\s*(final\b|:|\{|$)", s) or s.startswith("template"):
            continue
        # 显式偏移注释
        mcom = re.search(r"//\s*0x([0-9A-Fa-f]+)", s)
        decl = s.split("//")[0].strip()
        if not decl.endswith(";"):
            continue
        decl = decl[:-1].strip()
        name_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[.*?\])?\s*$", decl)
        if not name_m:
            continue
        name = name_m.group(1)
        if mcom:
            o = int(mcom.group(1), 16)
            sz = type_size(decl)
            out.append((name, o, sz))
            if sz:
                off = o + sz
            continue
        sz = type_size(decl)
        if sz is None:
            if verbose:
                print("        [skip] 未知类型，停止累加: %s" % decl)
            out.append((name, None, None))
            off = None
            continue
        if off is None:
            out.append((name, None, sz))
            continue
        out.append((name, off, sz))
        off += sz
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True, help="Dumper-7 的 SDK 目录（含 *.hpp）")
    ap.add_argument("--json", default=os.path.join(HERE, "logs", "sdk_parsed.json"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if not os.path.isdir(args.sdk):
        sys.exit("目录不存在：%s" % args.sdk)
    files = [os.path.join(args.sdk, f) for f in os.listdir(args.sdk) if f.lower().endswith(".hpp")]
    if not files:
        sys.exit("目录里没有 .hpp（Dumper-7 的 SDK 头）")
    print("[sdk] %d 个头文件" % len(files))

    texts = {}
    for p in files:
        try:
            texts[p] = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            pass

    # 找出所有可解析的类
    classes = {}
    for cls in {c for c, _ in FIELD_MAP.values()} | {"STExtraPlayerCharacter", "UObject"}:
        for p, t in texts.items():
            lines = load_class(t, cls)
            if lines:
                classes[cls] = parse_members(lines, args.verbose)
                break
    print("[sdk] 解析到类: %s" % ", ".join(sorted(classes.keys())))

    parsed = {c: {n: o for n, o, _ in ms} for c, ms in classes.items()}
    os.makedirs(os.path.dirname(args.json), exist_ok=True)
    json.dump(parsed, open(args.json, "w", encoding="utf-8"), indent=2)
    print("[sdk] 明细写入 %s" % args.json)

    # 映射到 offsets.json 字段
    updates = {}
    for (sect, key), (cls, pat) in FIELD_MAP.items():
        members = parsed.get(cls) or {}
        found = {n: o for n, o in members.items() if re.search(pat, n) and o is not None}
        if not found:
            print("  [--] %s.%s : 类 %s 里没找到 /%s/" % (sect, key, cls, pat))
            continue
        name, off = sorted(found.items(), key=lambda kv: kv[1])[0]
        updates.setdefault(sect, {})[key] = off
        print("  [OK] %s.%s = 0x%X  (from %s.%s)" % (sect, key, off, cls, name))

    # 游戏类字段：按名字猜 health/team
    gcls = None
    for c in parsed:
        if "STExtraPlayerCharacter" in c or c.endswith("BaseCharacter") or c == "STExtraCharacter":
            gcls = c
            break
    if gcls:
        members = parsed[gcls]
        for key, pat in (("Health", r"(?i)^(health|hp|currenthealth)$"),
                         ("HealthMax", r"(?i)^(healthmax|maxhealth)$"),
                         ("Team", r"(?i)^(teamid|team|teamnum)$"),
                         ("Dead", r"(?i)^(lifestate|bdead|isdead)$")):
            hit = {n: o for n, o in members.items() if re.search(pat, n) and o is not None}
            if hit:
                n, o = sorted(hit.items(), key=lambda kv: kv[1])[0]
                updates.setdefault("actor", {})[key] = o
                print("  [OK] actor.%s = 0x%X  (from %s.%s)" % (key, o, gcls, n))
            else:
                print("  [--] actor.%s : %s 里没有匹配成员" % (key, gcls))

    # Transforms 的形态：TArray 还是内联数组（skeleton.py 要用）
    if "skeleton" in updates and "Transforms" in updates["skeleton"]:
        body = ""
        for _p, _t in texts.items():
            if re.search(r"class\s+USkeletalMeshComponent\b", _t):
                body = _t
                break
        mode = "tarray" if re.search(r"TArray<[^>]*>\s*\w*CachedComponentSpaceTransforms", body) else "inline"
        updates["skeleton"]["TransformsMode"] = mode
        print("  [OK] skeleton.TransformsMode = %s" % mode)

    if not updates:
        sys.exit("没有可用映射（SDK 可能 parse 失败，用 --verbose 看原因）")

    if args.apply:
        try:
            off_j = json.load(open(OFFSETS, encoding="utf-8-sig"))
        except Exception:
            off_j = {}
        for sect, kv in updates.items():
            off_j.setdefault(sect, {}).update(kv)
        off_j["_sdk_source"] = args.sdk
        json.dump(off_j, open(OFFSETS, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print("\n[sdk] 已写入 offsets.json")
    else:
        print("\n[sdk] 预览模式（加 --apply 才写 offsets.json）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
