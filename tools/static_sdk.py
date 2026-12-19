# -*- coding: utf-8 -*-
r"""
静态 SDK 侦察（只读磁盘文件，不需要游戏运行、不碰反作弊）

产出三样东西：
  1. 引擎版本判定       —— 决定所有 UE4 类内偏移该查哪张表
  2. 工程类名清单       —— 从编译期调试字符串里恢复（Source\ShadowTrackerExtra\*.cpp）
  3. 候选偏移表         —— 按版本给出的"候选值 + 校验方式"，写进 sdk\ue4_layout.py

核心事实（本机实测）：wgprojectm.exe 里嵌着 `++UE4+Release-4.18`，
说明这个客户端是 **UE4.18** 分支（和平精英/PUBG Mobile 同源）。
这意味着：
  * UObject / UWorld / ULevel / AActor / USceneComponent / APlayerController
    这些**引擎类**的成员相对偏移由 UE4.18 头文件决定，和社区 PUBGM 4.18 值应一致；
  * 而 Health / TeamID / 骨骼数组这些**游戏类**字段在 ShadowTrackerExtra 的派生类里，
    必须运行时定位（本工程用差分法，见 tools\discover.py origin）。

用法：
    python tools\static_sdk.py
    python tools\static_sdk.py --bin "D:\...\Binaries\Win64"
"""

from __future__ import annotations

import argparse
import os
import re
import sys

DEFAULT_BIN = r"D:\WeGameApps\rail_apps\wgprojectm(2002291)\ShadowTrackerExtra\Binaries\Win64"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SDK_DIR = os.path.join(HERE, "sdk")

# ---------------------------------------------------------------- UE4.18 候选表
# 说明：偏移是"候选"，每一项都必须被运行时结构校验确认后才写进 offsets.json。
#   verify: 校验方法（discover.py 里对应的子命令）
CAND_418 = [
    # (类, 成员, 候选偏移[], 依据, 校验方式)
    ("UObject", "vptr",        [0x00], "UE4.18 UObjectBase", "vtable 落在映像 .rdata"),
    ("UObject", "ClassPrivate", [0x10], "UE4.18 UObjectBase", "指向对象自身 Class，且 Class->Name 可解"),
    ("UObject", "NamePrivate", [0x18], "UE4.18 UObjectBase", "FName 解码出可打印字符串"),
    ("UObject", "OuterPrivate", [0x20], "UE4.18 UObjectBase", "Outer 链最终到 UPackage"),
    ("UWorld", "PersistentLevel", [0x30], "UE4.18 UWorld 首成员组", "Level 的 Actors[].Outer == Level"),
    ("UWorld", "Levels",       [0x150, 0x158], "4.18 版本间有位移", "TArray[0] == PersistentLevel"),
    ("ULevel", "Actors",       [0xA0, 0x1F0], "PUBGM 4.18 社区值", "TArray<AActor*>，元素 vtable 合法且 Outer==Level"),
    ("AActor", "RootComponent", [0x150, 0x1D0], "PUBGM 4.18 社区值", "指向 USceneComponent，其 ComponentToWorld 含合理坐标"),
    ("USceneComponent", "ComponentToWorld", [0x1F0, 0x220], "PUBGM 4.18 社区值", "4x4 矩阵，平移行 ≈ Actor 世界坐标"),
    ("APlayerController", "PlayerCameraManager", [0x340, 0x348], "PUBGM 4.18 社区值", "指向对象里有 CameraCache"),
    ("APlayerCameraManager", "CameraCache", [0x350], "PUBGM 4.18 社区值", "POV.ProjectionMatrix 能把自身投影到准星"),
    ("USkeletalMeshComponent", "CachedComponentSpaceTransforms", [0x744, 0x928], "PUBGM 4.18 社区值", "FTransform 数组，元素四元数模长≈1"),
    # 游戏类字段：不同项目派生不同，只给"待定位"
    ("<game>AActor", "Health",   [], "ShadowTrackerExtra 派生", "受击差分：i32 100→87"),
    ("<game>AActor", "TeamID",   [], "ShadowTrackerExtra 派生", "组队差分：同队两 Actor 同值"),
    ("<game>AActor", "bIsAI",    [], "ShadowTrackerExtra 派生", "训练场假人 vs 真人对比"),
]

VER_RE = re.compile(rb"\+\+UE4\+Release-(\d+)\.(\d+)")


def scan_version(data: bytes):
    hits = sorted({m.group(0).decode() for m in VER_RE.finditer(data)})
    return hits


def scan_source_classes(data: bytes, limit=400):
    r"""从编译期调试字符串恢复类名：…\Source\ShadowTrackerExtra\Path\Foo.cpp"""
    out = set()
    pat = re.compile(rb"Source\\ShadowTrackerExtra\\[^\x00]{3,120}?\.(?:cpp|h)")
    for m in pat.finditer(data):
        s = m.group(0).decode("latin1", "replace")
        base = os.path.basename(s)
        if base and len(base) > 3:
            out.add(base)
        if len(out) >= limit:
            break
    return sorted(out)


def scan_script_packages(data: bytes, limit=40):
    """UTF-16 的 /Script/<Package> 串，统计出现次数（反射系统的包名）"""
    counts = {}
    pat = re.compile(re.escape("/Script/".encode("utf-16-le")) +
                     rb"((?:[A-Za-z0-9_]\x00){3,40})")
    for m in pat.finditer(data):
        name = m.group(1).decode("utf-16-le", "replace")
        counts[name] = counts.get(name, 0) + 1
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--exe", default="wgprojectm.exe")
    args = ap.parse_args()

    path = os.path.join(args.bin, args.exe)
    if not os.path.exists(path):
        sys.exit("找不到 %s" % path)
    with open(path, "rb") as f:
        data = f.read()
    print("文件: %s  (%.1f MB)" % (path, len(data) / 1048576))

    vers = scan_version(data)
    print("\n[1] 引擎版本")
    if vers:
        for v in vers:
            print("    %s   ← 结论：按 UE4.%s 布局查表" % (v, v.split("-")[-1].split(".")[1]))
    else:
        print("    未命中 ++UE4+Release-x.y（可能被 strip），只能靠结构探测")

    print("\n[2] 反射包名（UTF-16，出现次数）")
    for name, cnt in scan_script_packages(data):
        print("    /Script/%-32s %6d" % (name, cnt))

    print("\n[3] 工程源码类名（编译期调试串，前 40 个）")
    classes = scan_source_classes(data)
    print("    共恢复 %d 个类文件名" % len(classes))
    for c in classes[:40]:
        print("      %s" % c)

    # 写 SDK 常量文件，供 discover.py / 排障时引用
    os.makedirs(SDK_DIR, exist_ok=True)
    out = os.path.join(SDK_DIR, "ue4_layout.py")
    with open(out, "w", encoding="utf-8") as f:
        f.write("# -*- coding: utf-8 -*-\n")
        f.write('"""自动生成：python tools\\\\static_sdk.py\n\n')
        f.write("引擎版本: %s\n" % (", ".join(vers) if vers else "未知"))
        f.write("候选偏移均为「候选」，必须经 tools\\\\discover.py 的运行时校验后才可信。\n")
        f.write('"""\n\n')
        f.write("CANDIDATES = {\n")
        for cls, member, offs, why, verify in CAND_418:
            f.write("    (%r, %r): {\n" % (cls, member))
            f.write("        'offsets': %r,\n" % (offs or [],))
            f.write("        'why': %r,\n" % (why,))
            f.write("        'verify': %r,\n" % (verify,))
            f.write("    },\n")
        f.write("}\n\n")
        f.write("GAME_CLASSES = %r\n" % (classes[:200],))
    print("\n[4] 已写出 %s（%d 条候选偏移 + 类名清单）" % (out, len(CAND_418)))

    print("\n[5] 下一步")
    print("    python tools\\memcheck.py        # 验收：驱动能不能真的读到这个进程")
    print("    python tools\\discover.py uworld # 结构谓词定位 UWorld（会优先试 0x30 候选）")


if __name__ == "__main__":
    main()
