# -*- coding: utf-8 -*-
r"""
自带"数值搜索"（CE 的替代品，但走内核驱动读内存，ACE 拦不住）

为什么不用 CE：
    CE 用 OpenProcess + ReadProcessMemory。ACE 用 ObRegisterCallbacks 会把
    PROCESS_VM_READ 从句柄里剥掉 → 你截图里那个
    "Failed opening process. Likely due to lack of admin rights" 就算以管理员运行也大概率还在。
    我们的 mdump_hot.sys 走 MmCopyVirtualMemory，不需要句柄，所以能读。

工作流（和 CE 一样，但全自动）：
    # 1. 记下当前数值（比如弹匣 30），先扫一遍
    python tools\scan_value.py init --value 30
    # 2. 打一枪（30 → 29），再筛一遍
    python tools\scan_value.py refine --value 29
    # 3. 再打一枪（29 → 28）
    python tools\scan_value.py refine --value 28
    # 4. 看剩下几个候选
    python tools\scan_value.py list

    支持 int32 / float / int16；默认扫堆区 0x02000000~0x40000000（可用 --lo/--hi 改）

状态文件：logs\value_scan.pkl（含候选地址列表，refine 时只重读这些地址，很快）
"""

from __future__ import annotations

import argparse
import os
import pickle
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.drv import Driver                  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(HERE, "logs", "value_scan.pkl")
MB = 1048576
CHUNK = 0x200000
MAX_CAND = 400000


def load_state():
    try:
        return pickle.load(open(STATE, "rb"))
    except Exception:
        return None


def save_state(st):
    pickle.dump(st, open(STATE, "wb"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["init", "refine", "list", "reset"])
    ap.add_argument("--value", required=False)
    ap.add_argument("--type", default="i32", choices=["i32", "f32", "i16"])
    ap.add_argument("--lo", type=lambda s: int(s, 0), default=0x02000000)
    ap.add_argument("--hi", type=lambda s: int(s, 0), default=0x40000000)
    ap.add_argument("--max", type=int, default=MAX_CAND)
    ap.add_argument("--tol", type=float, default=0.0, help="容差（f32 用，例如 0.6 覆盖取整误差）")
    args = ap.parse_args()

    if args.cmd == "reset":
        try:
            os.remove(STATE)
        except OSError:
            pass
        print("[scan] 状态已清空")
        return 0

    if args.cmd == "list":
        st = load_state()
        if not st:
            sys.exit("没有状态：先 init")
        addrs = st["addrs"]
        print("[scan] 类型=%s  上次值=%s  候选 %d 个" % (st["type"], st["value"], len(addrs)))
        # 按 1MB 分桶，看聚集区
        if isinstance(addrs, np.ndarray) and addrs.size:
            buckets = {}
            for a in addrs[:20000]:
                b = int(a) >> 20
                buckets[b] = buckets.get(b, 0) + 1
            top = sorted(buckets.items(), key=lambda kv: -kv[1])[:10]
            print("      候选聚集区（1MB 桶 → 数量）：")
            for b, c in top:
                print("        0x%08X_00000  %d" % (b, c))
            print("      前 10 个候选地址：")
            for a in addrs[:10]:
                print("        0x%X" % int(a))
        return 0

    drv = Driver()
    if not drv.alive():
        sys.exit("驱动不在线（游戏要开着）")

    if args.value is None:
        sys.exit("需要 --value")

    if args.type == "i32":
        val = int(args.value)
        pack = lambda v: struct.pack("<i", v)
        npdt = np.int32
    elif args.type == "f32":
        val = float(args.value)
        pack = lambda v: struct.pack("<f", v)
        npdt = np.float32
    else:
        val = int(args.value)
        pack = lambda v: struct.pack("<h", v)
        npdt = np.int16

    if args.cmd == "init":
        hits = []
        lo = args.lo
        rd, bad = 0, 0
        while lo < args.hi:
            b = drv.read_batch([(lo, CHUNK)], timeout=1.0)[0]
            if not b:
                bad += 1
                lo += CHUNK
                continue
            rd += 1
            arr = np.frombuffer(b, dtype=npdt)
            idx = np.nonzero(arr == val)[0]
            if idx.size:
                base = np.uint64(lo)
                step = np.uint64(arr.itemsize)
                hits.append(base + idx.astype(np.uint64) * step)
            lo += CHUNK
            if (rd + bad) % 32 == 0:
                n = sum(int(x.size) for x in hits)
                print("    扫描到 0x%X  读到 %d 块 / 失败 %d  候选 %d" % (lo, rd, bad, n), flush=True)
            if sum(int(x.size) for x in hits) > args.max:
                print("    候选过多（>%d），停止。建议缩小 --lo/--hi 或换更有特征的数值" % args.max)
                break
        addrs = np.concatenate(hits) if hits else np.zeros(0, dtype=np.uint64)
        print("[scan] init 完成：读到 %d 块、失败 %d 块，候选 %d 个" % (rd, bad, addrs.size))
        if addrs.size == 0:
            sys.exit("没有候选：数值/类型/范围不对")
        save_state({"type": args.type, "value": val, "addrs": addrs, "range": (args.lo, args.hi)})
        print("[scan] 状态已保存。现在让数值变化，然后：")
        print("       python tools\\scan_value.py refine --value <新值>")
        return 0

    # refine
    st = load_state()
    if not st:
        sys.exit("没有状态：先 init")
    addrs = st["addrs"]
    keep = []
    pat = pack(val)
    for i in range(0, len(addrs), 128):
        chunk = addrs[i:i + 128]
        res = drv.read_batch([(int(a), len(pat)) for a in chunk], timeout=2.0)
        for a, b in zip(chunk, res):
            if b == pat:
                keep.append(int(a))
        if i and i % 12800 == 0:
            print("    已筛 %d/%d，剩 %d" % (i, len(addrs), len(keep)), flush=True)
    addrs = np.array(keep, dtype=np.uint64)
    if addrs.size == 0:
        print("[scan] ⚠ 这次筛到 0 个 —— 保留上一次的 %d 个候选（不覆盖），检查数值是否填错" % len(st["addrs"]))
        return 2
    st["addrs"] = addrs
    st["value"] = val
    save_state(st)
    print("[scan] refine 完成：候选 %d 个（值=%s）" % (addrs.size, val))
    if addrs.size <= 20:
        print("      候选已经很少，用 list 看地址")
    return 0


if __name__ == "__main__":
    sys.exit(main())
