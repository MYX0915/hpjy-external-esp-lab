# -*- coding: utf-8 -*-
"""分块下载（绕开单次响应体限制）：每块独立文件，最后合并

用法: python tools/dl_ranges.py --url <url> --out <file> --chunk 1000000
"""
import argparse
import os
import sys
import urllib.request


def head_len(url, proxy=None):
    req = urllib.request.Request(url, method="HEAD")
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {}))
    with op.open(req, timeout=30) as r:
        return int(r.headers.get("Content-Length") or 0)


def get_range(url, a, b, proxy=None):
    req = urllib.request.Request(url)
    req.add_header("Range", "bytes=%d-%d" % (a, b))
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {}))
    with op.open(req, timeout=90) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--chunk", type=int, default=1000000)
    ap.add_argument("--proxy", default=None)
    args = ap.parse_args()

    total = head_len(args.url, args.proxy)
    print("[dl] 总长度 %s" % (total or "未知"))
    if not total:
        print("[dl] 无法获取长度，退出")
        return 1

    tmpdir = args.out + ".parts"
    os.makedirs(tmpdir, exist_ok=True)
    parts = []
    got = 0
    i = 0
    a = 0
    while a < total:
        b = min(a + args.chunk - 1, total - 1)
        for attempt in range(3):
            try:
                data = get_range(args.url, a, b, args.proxy)
                if len(data) != b - a + 1:
                    raise IOError("短读 %d/%d" % (len(data), b - a + 1))
                break
            except Exception as e:
                print("[dl] 块 %d 失败(%s)，重试" % (i, e))
                data = None
        if not data:
            return 1
        p = os.path.join(tmpdir, "%05d.bin" % i)
        open(p, "wb").write(data)
        parts.append(p)
        got += len(data)
        print("[dl] 块 %d: %d~%d（累计 %d/%d）" % (i, a, b, got, total), flush=True)
        a = b + 1
        i += 1

    with open(args.out, "wb") as f:
        for p in parts:
            f.write(open(p, "rb").read())
    print("[dl] 合并完成: %s (%d 字节)" % (args.out, os.path.getsize(args.out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
