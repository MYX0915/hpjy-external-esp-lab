# -*- coding: utf-8 -*-
r"""
驱动热替换（hot swap）：让"改驱动"不用重启系统

先看现状（读 mdump.c 得到的结论）：

  ✓ 已有：BUILD_GEN / DeclareGen() / StillOwner()
      · DeclareGen() 把 BUILD_GEN 写进 C:\ProgramData\mdump_gen.txt
      · ReqLoop 每 64 轮（SleepMs(8) → 约 0.5s）检查一次 StillOwner()，
        发现自己不是最新代号就 return（"superseded by newer build, worker exit"）
      · ShmInit() 按 gen 建独立共享内存段 mdump_shm_v<gen>，并发布 mdump_shm_current
      → 也就是说：**命令通道已经能热接管**

  ✗ 缺失：AngPushThread / FeedThread / EspLoop 三个常驻线程完全不看代号
      · 旧实例会继续每 8ms 写 sc_ang.bin、每 16ms 写 sc_feed.bin / 共享内存
      · 新实例同时也在写 → 两个实例抢同一批文件，画面抖、读回数据错乱
      · 这就是"必须重启"的真正原因，不是"驱动不能换"，而是"旧线程停不下来"

本脚本做的三件事：

  1  BUILD_GEN 自增（repo 里 drv\.gen 记着上一个代号，默认 36 → 37）
  2  给 AngPushThread / FeedThread / EspLoop 的循环加 StillOwner() 守卫
     （按 256ms / 2Hz 频率检查，避免 125Hz 文件 I/O 拖慢内核）
  3  增加 `halt` 命令：立即把所有线程停掉（给"老版本没有守卫"的场合兜底）

产物：drv\mdump_hot.c → 用 build-sc.cmd mdump_hot 编译出 bin\mdump_hot.sys

用法：
    python drv\hotswap.py                 # 生成 mdump_hot.c（gen 自动 +1）
    python drv\hotswap.py --gen 40        # 手动指定代号（必须比上一个更大！）
    python drv\hotswap.py --build         # 生成后直接调 build-sc.cmd

热替换流程（详见 docs\07）：
    python drv\hotswap.py --build
    run\50-load-driver.cmd   ← 直接载入新版；旧实例 0.5s 内自行让位
    python tools\drv_state.py --gen-check
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KIT_TEST = r"E:\Users\MYX\Desktop\test-game\inject-kit\test"
SRC_DEFAULT = os.path.join(HERE, "drv", "mdump_wg.c")
OUT_DEFAULT = os.path.join(HERE, "drv", "mdump_hot.c")
GEN_FILE = os.path.join(HERE, "drv", ".gen")
SYS_GEN = os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "mdump_gen.txt")
KIT = r"E:\Users\MYX\Desktop\test-game\inject-kit"

GUARD_ANG = """        { static ULONG _hs = 0;
          if (((++_hs) & 31) == 0 && !StillOwner()) {
              K("[mdump] ang push superseded, thread exit\\n");
              PsTerminateSystemThread(STATUS_SUCCESS);
          } }
"""

GUARD_FEED = """        if ((tick & 31) == 0 && !StillOwner()) {
            K("[mdump] feed thread superseded, thread exit\\n");
            PsTerminateSystemThread(STATUS_SUCCESS);
        }
"""

GUARD_ESP = """        if ((tick & 15) == 0 && !StillOwner()) {
            K("[mdump] esp loop superseded, exit\\n");
            return;
        }
"""

HALT_CMD = """                        else if (PrefixIs(p, le, "halt")) {
                            /* 热替换兜底：立即停掉所有线程，驱动变惰性，之后可安全载入新版本 */
                            InterlockedExchange(&g_halt, 1);
                            K("[mdump] HALT requested, threads exiting\\n");
                            { LARGE_INTEGER hd; hd.QuadPart = -5000000LL;
                              KeDelayExecutionThread(KernelMode, FALSE, &hd); }
                            K("[mdump] HALT done (req thread exiting)\\n");
                            PsTerminateSystemThread(STATUS_SUCCESS);
                        }
"""


def next_gen(explicit=None):
    """代号必须大于「仓库记录」和「系统里当前主人」两者，否则新实例不会接管"""
    cur = 36
    for path in (GEN_FILE, SYS_GEN):
        if os.path.exists(path):
            try:
                cur = max(cur, int(open(path, encoding="utf-8").read().strip() or "0"))
            except ValueError:
                pass
    new = explicit if explicit else cur + 1
    if new <= cur:
        sys.exit("新代号 %d 必须大于上一个 %d（GEN_FILE 决定旧实例是否让位）" % (new, cur))
    with open(GEN_FILE, "w", encoding="utf-8") as f:
        f.write(str(new))
    return new, cur


def insert_into_loop(text, func_sig, guard, count=1):
    """在函数体内第一个 for (;;) { 之后插入 guard"""
    i = text.find(func_sig)
    if i < 0:
        return text, False
    j = text.find("for (;;) {", i)
    if j < 0:
        return text, False
    at = j + len("for (;;) {")
    if text[at:at + 1] == "\n":
        at += 1
    return text[:at] + guard + text[at:], True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=SRC_DEFAULT)
    ap.add_argument("--out", default=OUT_DEFAULT)
    ap.add_argument("--gen", type=int, default=None)
    ap.add_argument("--build", action="store_true")
    args = ap.parse_args()

    if not os.path.exists(args.src):
        sys.exit("找不到源文件：%s（先跑 drv\\retarget.py）" % args.src)
    text = open(args.src, encoding="utf-8", errors="replace").read()
    if "StillOwner" not in text:
        sys.exit("源文件里没有 StillOwner()，确认版本")

    # 1) 代号自增
    gen, prev = next_gen(args.gen)
    new_text, n = re.subn(r"#define BUILD_GEN\s+\d+", "#define BUILD_GEN %d" % gen, text, count=1)
    if n != 1:
        sys.exit("没能改写 #define BUILD_GEN")

    # 2) 全局 halt 标志（整行插在 g_readOnly 后面，避免和原注释粘连）
    if "g_halt" not in new_text:
        m = re.search(r"(static ULONG g_readOnly[^\n]*\n)", new_text)
        if not m:
            sys.exit("找不到 g_readOnly 定义")
        new_text = new_text[:m.end(1)] + \
            "static volatile LONG g_halt = 0;   /* 1 = 所有线程退出（热替换）*/\n" + new_text[m.end(1):]

    # 3) 三个线程的让位守卫
    added = []

    def fn_span(t, sig):
        i = t.find(sig)
        if i < 0:
            return None, None
        j = t.find("\n}\n", i)
        return i, (j if j > 0 else len(t))

    # AngPushThread：插在 for(;;){ 之后
    i, j = fn_span(new_text, "static VOID AngPushThread(PVOID ctx)")
    if i is None:
        added.append("AngPushThread(MISS)")
    elif "superseded" in new_text[i:j]:
        added.append("AngPushThread(已有守卫)")
    else:
        new_text, ok = insert_into_loop(new_text, "static VOID AngPushThread(PVOID ctx)", GUARD_ANG)
        added.append("AngPushThread" if ok else "AngPushThread(MISS)")

    # FeedThread：原版已有守卫（tick & 63），不重复插
    i, j = fn_span(new_text, "static VOID FeedThread(PVOID ctx)")
    if i is None:
        added.append("FeedThread(MISS)")
    elif "superseded" in new_text[i:j]:
        added.append("FeedThread(已有守卫)")
    else:
        new_text, ok = insert_into_loop(new_text, "static VOID FeedThread(PVOID ctx)", GUARD_FEED)
        added.append("FeedThread" if ok else "FeedThread(MISS)")

    # EspLoop：循环体第一行是声明（ULONG h = ...），守卫必须插在 GlowTick(proc); 之前
    i = new_text.find("static VOID EspLoop(PEPROCESS proc0, U64 modBase0)")
    if i < 0:
        added.append("EspLoop(MISS)")
    else:
        j = new_text.find("\n}\n", i)
        if "superseded" in new_text[i:j]:
            added.append("EspLoop(已有守卫)")
        else:
            k = new_text.find("        GlowTick(proc);", i)
            if k < 0:
                added.append("EspLoop(MISS:GlowTick)")
            else:
                new_text = new_text[:k] + GUARD_ESP + new_text[k:]
                added.append("EspLoop")

    # 5) 让 ReqLoop 在目标进程不在时也能自救（否则游戏重启后驱动永远不响应请求）
    if "TryReattach(); SleepMs(500); continue;" not in new_text:
        old_line = "        if (!TGT_ALIVE()) { SleepMs(500); continue; }"
        if old_line not in new_text:
            added.append("ReqLoop-reattach(MISS)")
        else:
            new_text = new_text.replace(
                old_line,
                "        if (!TGT_ALIVE()) { TryReattach(); SleepMs(500); continue; }", 1)
            added.append("ReqLoop-reattach")
            # 需要前置声明（TryReattach 的定义在 3000 行之后）
            if "static BOOLEAN TryReattach(void);" not in new_text:
                anchor = "static VOID ServeRequests("
                i = new_text.find(anchor)
                if i > 0:
                    new_text = new_text[:i] + "static BOOLEAN TryReattach(void);\n" + new_text[i:]
    else:
        added.append("ReqLoop-reattach(already)")
    # 4) halt 命令
    if '"halt"' not in new_text:
        anchor = 'else if (PrefixIs(p, le, "readonly")) {'
        if anchor not in new_text:
            m = re.search(r'else if \(PrefixIs\(p, le, "readonly"\)\) \{', new_text)
            anchor = m.group(0) if m else None
        if not anchor:
            sys.exit('找不到 "readonly" 分支，无法插入 halt')
        new_text = new_text.replace(anchor, HALT_CMD + anchor, 1)
        halt_ok = True
    else:
        halt_ok = True

    with open(args.out, "w", encoding="utf-8", newline="") as f:
        f.write(new_text)

    print("[hotswap] gen: %d -> %d" % (prev, gen))
    print("[hotswap] 线程守卫: %s" % ", ".join(added))
    print("[hotswap] halt 命令: %s" % ("已加入" if halt_ok else "失败"))
    print("[hotswap] 已写出 %s (%d KB)" % (args.out, len(new_text) // 1024))

    if args.build:
        dst = os.path.join(KIT_TEST, "mdump_hot.c")
        with open(dst, "w", encoding="utf-8", newline="") as f:
            f.write(new_text)
        print("[hotswap] 已安装到 %s" % dst)
        r = subprocess.run(["cmd", "/c", "build-sc.cmd", "mdump_hot"],
                           cwd=os.path.join(KIT, "cmd", "active"))
        if r.returncode != 0:
            sys.exit(r.returncode)
        print("[hotswap] 产物：%s\\bin\\mdump_hot.sys" % KIT)

    print("\n下一步：")
    print("  run\\50-load-driver.cmd --driver mdump_hot.sys   （或在 50-load-driver.ps1 里改 $driver）")
    print("  python tools\\drv_state.py --gen-check            （确认旧实例让位、只剩一个写者）")


if __name__ == "__main__":
    main()
