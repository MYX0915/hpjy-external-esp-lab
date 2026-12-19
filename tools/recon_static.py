# -*- coding: utf-8 -*-
"""静态侦察：PE 节表 + UE4 反射名锚点。只读文件，不碰游戏进程。"""
import struct, sys, os, re

BIN = r"D:\WeGameApps\rail_apps\wgprojectm(2002291)\ShadowTrackerExtra\Binaries\Win64"


def sections(path):
    with open(path, "rb") as f:
        data = f.read(0x400)
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        f.seek(e_lfanew)
        nt = f.read(0x108)
    nsec = struct.unpack_from("<H", nt, 6)[0]
    optsz = struct.unpack_from("<H", nt, 20)[0]
    imagebase = struct.unpack_from("<Q", nt, 24 + 24)[0]
    out = []
    base = e_lfanew + 24 + optsz
    with open(path, "rb") as f:
        for i in range(nsec):
            f.seek(base + i * 40)
            sh = f.read(40)
            name = sh[:8].rstrip(b"\0").decode("latin1")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", sh, 8)
            out.append(dict(name=name, vaddr=vaddr, vsize=vsize, raddr=raddr, rsize=rsize))
    return imagebase, out


def scan_strings(path, needles, limit=3):
    """返回 needle 在文件中的命中：文件偏移 + 前后 32 字节上下文"""
    hits = {n: [] for n in needles}
    with open(path, "rb") as f:
        data = f.read()
    for n in needles:
        nb = n.encode()
        start = 0
        while len(hits[n]) < limit:
            i = data.find(nb, start)
            if i < 0:
                break
            ctx = data[max(0, i - 24):i + len(nb) + 16]
            hits[n].append((i, ctx))
            start = i + 1
    return hits


def main():
    for exe in ("wgprojectm.exe", "wgprojectmBase.dll"):
        p = os.path.join(BIN, exe)
        print("=" * 70)
        print(exe, "%.1f MB" % (os.path.getsize(p) / 1048576))
        ib, secs = sections(p)
        print("ImageBase 0x%X, %d sections" % (ib, len(secs)))
        for s in secs:
            print("  %-10s RVA 0x%08X  vsize 0x%08X  raw 0x%08X (%.1f MB)"
                  % (s["name"], s["vaddr"], s["vsize"], s["raddr"], s["rsize"] / 1048576))
        # UE4 反射/全局名锚点
        needles = ["ByteProperty", "PersistentLevel", "IntProperty", "StructProperty",
                   "ObjectProperty", "UnrealNames", "GWorld", "WorldSettings"]
        hits = scan_strings(p, needles, 3)
        print("-- 锚点命中 --")
        for k, v in hits.items():
            print("  %-18s %d" % (k, len(v)))
            for off, ctx in v[:2]:
                print("      file 0x%08X  %s" % (off, ctx.hex(" ")))
                print("                    %r" % (ctx,))
    print("=" * 70)


if __name__ == "__main__":
    main()
