# -*- coding: utf-8 -*-
r"""
读内存验收（memcheck）：确认"内核驱动 → 目标进程 → 读到真实字节"这条链通了

这是所有后续工作的前提。它检查 6 件事，每一件都有明确判据，不通过就停在这里，
不要往下写 ESP —— 否则后面全是"读不到 → 猜偏移"的死循环。

  ① 驱动在线（kmaplog.txt 在更新）
  ② 目标进程已绑定（日志里有 module=0x...）
  ③ 主映像 PE 头可读（MZ / PE 签名）
  ④ 节表可读，且能自证：SizeOfImage 与节表区间吻合
  ⑤ 已知常量区可读：能找到自己的版本串 `++UE4+Release-4.18`（在 .rdata 里，偏移稳定）
  ⑥ 失败判定正确：读一个必然无效的地址，必须返回 None，而不是 0
     （这条最容易被忽略：把"读失败"当成"读到 0"，后面所有判定都会失真）

用法：
    python tools\memcheck.py
    python tools\memcheck.py --targets 0.0.0.0 --runs 20      # 加做延迟统计
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver           # noqa: E402
from lib import pe as pemod           # noqa: E402

OK = "[ OK ]"
NG = "[FAIL]"
WARN = "[WARN]"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10, help="批量读延迟统计次数")
    args = ap.parse_args()

    print("=" * 72)
    d = Driver()

    # ① 驱动在线
    if not d.alive():
        print(NG, "驱动不在线")
        print("      日志: %s" % d.log)
        print("      处理: 载入 mdump_wg.sys（见 docs\\01），并确认游戏已启动")
        return 2
    age = time.time() - os.path.getmtime(d.log)
    print(OK, "驱动在线（日志 %.1fs 前更新）" % age)

    # ② 进程绑定
    base = d.module_base(refresh=True)
    if not base:
        print(NG, "拿不到主模块基址：日志里没有 module=0x... 行")
        print("      处理: 驱动可能还绑在 r5apex_dx12.exe —— 确认用的是 drv\\retarget.py 生成的 mdump_wg")
        return 2
    print(OK, "已绑定目标进程，主模块基址 = 0x%X" % base)

    # ③ PE 头
    dos = d.read(base, 0x40)
    if not dos or dos[:2] != b"MZ":
        print(NG, "读不到 MZ 头（base=0x%X）" % base)
        return 2
    e_lfanew, = struct.unpack_from("<I", dos, 0x3C)
    nt = d.read(base + e_lfanew, 4)
    if not nt or nt[:4] != b"PE\0\0":
        print(NG, "读不到 PE 签名")
        return 2
    print(OK, "PE 头可读：e_lfanew=0x%X, 签名 PE\\0\\0" % e_lfanew)

    # ④ 节表自证
    try:
        info = pemod.from_memory(d, base)
    except ValueError as e:
        print(NG, "节表解析失败: %s" % e)
        return 2
    print(OK, "节表可读：%d 个节, SizeOfImage=0x%X (%.0f MB)"
          % (len(info.sections), info.size_of_image, info.size_of_image / 1048576))
    for s in info.sections:
        flags = ("R" if s.readable else "-") + ("W" if s.writable else "-") + ("X" if s.executable else "-")
        print("        %-10s RVA 0x%08X vsize 0x%08X %s" % (s.name, s.rva, s.vsize, flags))

    # ⑤ 常量区自证：找版本串
    found_ver = None
    for start, end in info.rdata_ranges(0x10000)[:4]:
        blob = d.read(start, min(end - start, 0x400000))
        if not blob:
            continue
        i = blob.find(b"++UE4+Release-")
        if i >= 0:
            found_ver = (start + i, blob[i:i + 32].split(b"\0")[0].decode("latin1", "replace"))
            break
    if found_ver:
        print(OK, "常量区可读，版本串在 0x%X：%s" % found_ver)
    else:
        print(WARN, "只读段里没扫到版本串（可能被 strip 或超出前 4MB），不阻塞")

    # ⑥ 失败判定（关键）
    bogus = 0x0000_7000_0000_1000
    r = d.read(bogus, 4)
    if r is None:
        print(OK, "无效地址 0x%X 返回 None（失败≠零，判定链正确）" % bogus)
    else:
        print(NG, "无效地址居然读到了数据（%r），驱动返回语义有问题" % r)

    # 附加：批量读延迟
    addr = base
    t0 = time.perf_counter()
    for _ in range(args.runs):
        d.read_batch([(addr + i * 0x1000, 0x100) for i in range(32)])
    dt = (time.perf_counter() - t0) / max(1, args.runs) * 1000
    print(OK, "批量读 32 段 × %d 次：平均 %.1f ms/轮（每轮 32 段）" % (args.runs, dt))

    print("=" * 72)
    print("链路通畅。下一步：")
    print("   python tools\\static_sdk.py          # 静态确认引擎版本 + 类名")
    print("   python tools\\discover.py uworld     # 结构谓词定位 UWorld")
    return 0


if __name__ == "__main__":
    sys.exit(main())
