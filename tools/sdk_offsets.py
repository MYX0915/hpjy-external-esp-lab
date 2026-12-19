# -*- coding: utf-8 -*-
r"""
解析 SDK dump（Class.cpp / Struct.cpp）→ 完整偏移表 JSON

格式（这份 dump 的写法）：
    class FPlayerCameraManager : public FActor
    {
        FCameraCacheEntry   CameraCache;      // 0x0640(0x06B0)
        ...
    };

    struct FMinimalViewInfo
    {
        FVector Location;                     // 0x0000(0x000C)
        ...
    };

用法：
    python tools\sdk_offsets.py
输出：
    sdk\offsets_sdk.json        完整偏移表（class + struct）
    sdk\offsets_key.md          关键类速查（相机/角色/骨骼/实体相关）
"""

from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUMP = os.path.join(HERE, "sdk", "dump", "和平")
OUT_JSON = os.path.join(HERE, "sdk", "offsets_sdk.json")
OUT_MD = os.path.join(HERE, "sdk", "offsets_key.md")

RE_CLASS = re.compile(r"^(class|struct)\s+(F\w+)\s*(?::\s*public\s+(F\w+))?")
RE_MEMBER = re.compile(r"^\s*([A-Za-z_][\w:<>*,\s]*?)\s+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;\s*//\s*0x([0-9A-Fa-f]+)\(0x([0-9A-Fa-f]+)\)")

KEY_CLASSES = [
    "FPlayerCameraManager", "FSTPlayerCameraManager", "FCameraCacheEntry",
    "FMinimalViewInfo", "FPlayerController", "FController", "FPawn", "FActor",
    "FCharacter", "FSTExtraBaseCharacter", "FSTExtraPlayerCharacter",
    "FSkeletalMeshComponent", "FSceneComponent", "FActorComponent",
    "FPlayerState", "FSTExtraPlayerState", "FGameStateBase", "FWorld",
    "FLevel", "FTArray", "FTransform", "FVector", "FRotator", "FQuat",
]
KEY_STRUCTS = ["FMinimalViewInfo", "FCameraCacheEntry", "FTransform", "FVector",
               "FRotator", "FQuat", "FVector2D", "FMatrix"]


def parse_file(path, kind, out):
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = RE_CLASS.match(line.strip())
            if m:
                _, name, parent = m.groups()
                cur = {"kind": kind, "parent": parent or None, "members": {}}
                out[name] = cur
                continue
            if cur is None:
                continue
            if line.strip().startswith("}"):
                cur = None
                continue
            mm = RE_MEMBER.match(line)
            if mm:
                typ, nm, off, size = mm.groups()
                cur["members"][nm] = {"offset": int(off, 16), "size": int(size, 16),
                                      "type": " ".join(typ.split())}
    return out


def main():
    table = {}
    for fn, kind in (("Class.cpp", "class"), ("Struct.cpp", "struct")):
        p = os.path.join(DUMP, fn)
        if not os.path.exists(p):
            sys.exit("缺文件：%s" % p)
        before = len(table)
        parse_file(p, kind, table)
        print("[sdk] %s → 新增 %d 个定义（累计 %d）" % (fn, len(table) - before, len(table)))

    # Struct.cpp 里的 struct 会被 Class.cpp 的同名覆盖，这里做一次去重标注
    json.dump(table, open(OUT_JSON, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[sdk] 完整表：%s（%d 个类/结构）" % (OUT_JSON, len(table)))

    # 关键类速查
    lines = ["# SDK 关键偏移速查（自动生成，勿手改）", "",
             "数据源：`sdk/dump/和平/{Class,Struct}.cpp`（和平精英 SDK dump）", ""]
    for name in KEY_CLASSES + KEY_STRUCTS:
        d = table.get(name)
        if not d:
            continue
        lines.append("## %s%s" % (name, ("  (继承 %s)" % d["parent"]) if d.get("parent") else ""))
        lines.append("")
        lines.append("| 成员 | 偏移 | 大小 | 类型 |")
        lines.append("|---|---|---|---|")
        for nm, info in sorted(d["members"].items(), key=lambda kv: kv[1]["offset"]):
            lines.append("| %s | 0x%04X | 0x%X | %s |"
                         % (nm, info["offset"], info["size"], info["type"].replace("|", "\\|")))
        lines.append("")
    open(OUT_MD, "w", encoding="utf-8").write("\n".join(lines))
    print("[sdk] 速查表：%s" % OUT_MD)

    # 打印相机链路，便于核对
    for name, members in (("FPlayerCameraManager", ["CameraCache", "LastFrameCameraCache", "CachedViewPOV"]),
                          ("FPlayerController", ["PlayerCameraManager"]),
                          ("FPawn", ["Controller", "PlayerState", "Mesh"])):
        d = table.get(name)
        if not d:
            continue
        for m in members:
            if m in d["members"]:
                info = d["members"][m]
                print("  %s::%s = 0x%X (0x%X)  %s"
                      % (name, m, info["offset"], info["size"], info["type"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
