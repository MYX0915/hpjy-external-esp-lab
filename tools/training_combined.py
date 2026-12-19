# -*- coding: utf-8 -*-
"""训练场组合验证（需管理员）：
1) 复查大厅阶段定位的渲染内存：0x52864BE0 的 vptr、swapchain vtable 槽；
2) patch dxgi+0xB3E0 -> trampoline -> EspStart，10 秒观测 MXCSR 槽 / 日志 / 进程存活；
3) 15 秒线程寄存器采样：game+0x1A3665E 调用点窗口与 dxgi/d3d11 命中时 rcx 的 vptr。
结果写 logs\training_combined.out"""
import ctypes
import ctypes.wintypes as wt
import os
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy\tools')
from lib.drv import Driver  # noqa
import hijack_dll as H  # noqa
import capstone
from poc_patch2 import find_pid, klog_text, build_tramp

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'
TGT = 0x7FFC8DB1B3E0
OBJ = 0x52864BE0
VT = 0x7FFC8DBE32A0
CALL_LO, CALL_HI = 0x141A36650, 0x141A36670
DXGI = (0x7FFC8DB10000, 0x7FFC8DB10000 + 0x300000)
D3D11 = (0x7FFC8D8A0000, 0x7FFC8D8D0000)

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]


class TE(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ThreadID', wt.DWORD),
                ('th32OwnerProcessID', wt.DWORD), ('tpBasePri', wt.LONG),
                ('tpDeltaPri', wt.LONG), ('dwFlags', wt.DWORD)]


def threads(pid):
    h = k32.CreateToolhelp32Snapshot(4, 0)
    t = TE(); t.dwSize = ctypes.sizeof(t)
    out = []
    if k32.Thread32First(h, ctypes.byref(t)):
        while True:
            if t.th32OwnerProcessID == pid:
                out.append(t.th32ThreadID)
            if not k32.Thread32Next(h, ctypes.byref(t)):
                break
    k32.CloseHandle(h)
    return out


def alive(pid):
    try:
        out = subprocess.check_output(['tasklist', '/FI', 'PID eq %d' % pid, '/NH'],
                                      text=True, errors='ignore')
        return str(pid) in out
    except Exception:
        return False


def main():
    pid = find_pid()
    print('pid', pid, flush=True)
    if not pid:
        print('game not running', flush=True); return
    d = Driver()

    # 1) 复查大厅阶段渲染内存
    v = d.read(OBJ, 8)
    print('obj 0x%X vptr=' % OBJ, hex(struct.unpack('<Q', v)[0]) if v and len(v) == 8 else None, flush=True)
    vs = d.read(VT + 8 * 8, 8)
    print('vtable+0x40 (slot8)=', hex(struct.unpack('<Q', vs)[0]) if vs and len(vs) == 8 else None, flush=True)

    # 2) map + patch
    info = H.pe_info(DLL)
    before = klog_text().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in DLL.encode('ascii') + b'\0')
    d.cmd('mapdll ' + hx, wait=None)
    base = stub_page = None
    t0 = time.time()
    while time.time() - t0 < 10:
        time.sleep(0.5)
        txt = klog_text()
        if txt.count('[mmap] mapped at') > before:
            idx = txt.rfind('[mmap] mapped at')
            block = txt[idx:]
            mb = re.search(r'mapped at 0x([0-9A-Fa-f]+)', block)
            sb = re.search(r'stub=([0-9A-Fa-f]+) tls=', block)
            if mb and sb:
                base = int(mb.group(1), 16); stub_page = int(sb.group(1), 16)
                break
    if not base or not stub_page:
        print('map failed', flush=True); return
    es = base + info['exports']['EspStart']
    print('mapped 0x%X stub_page 0x%X es 0x%X' % (base, stub_page, es), flush=True)

    code = d.read(TGT, 64)
    if not code:
        print('read target fail', flush=True); return
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = []; total = 0
    for ins in md.disasm(code, TGT):
        if total >= 14:
            break
        insns.append(ins); total += ins.size
    tramp = build_tramp(es, insns, TGT + total, stub_page + 0x800)
    chunks = [tramp[i:i + 64] for i in range(0, len(tramp), 64)]
    n0 = klog_text().count('[wpw] wrote')
    for i, ch in enumerate(chunks):
        d.cmd('wpw %X %s' % (stub_page + i * 64, ch.hex()), wait=None)
    t0 = time.time()
    while time.time() - t0 < 6:
        if klog_text().count('[wpw] wrote') >= n0 + len(chunks):
            break
        time.sleep(0.2)
    patch = b'\xFF\x25\x00\x00\x00\x00' + struct.pack('<Q', stub_page)
    d.cmd('wpw %X %s' % (TGT, patch.hex()), wait=None)
    print('patched, observe 10s', flush=True)
    ts = time.time()
    for i in range(20):
        time.sleep(0.5)
        mb = d.read(stub_page + 0x800, 4)
        a = alive(pid)
        print('t+%.1fs alive=%s mxcsr=%s' % (time.time() - ts, a, mb.hex() if mb else None), flush=True)
        if mb and mb != b'\x00\x00\x00\x00':
            print('HIT mxcsr', mb.hex(), flush=True)
        if not a:
            print('process gone', flush=True)
            break
        if time.time() - ts > 10:
            break

    if not alive(pid):
        return

    # 3) 15 秒寄存器采样
    tids = threads(pid)
    hs = {}
    for t in tids:
        h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, t)
        if h:
            hs[t] = h
    print('sample threads', len(hs), flush=True)
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf); al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    t0 = time.time(); n = 0; ncall = 0; ndx = 0; nd3 = 0
    while time.time() - t0 < 15:
        for t, h in hs.items():
            if k32.SuspendThread(h) == 0xFFFFFFFF:
                continue
            ctypes.memset(al, 0, 0x4D0)
            struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
            ok = k32.GetThreadContext(h, ctx)
            k32.ResumeThread(h)
            if not ok:
                continue
            n += 1
            rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
            if CALL_LO <= rip <= CALL_HI:
                rcx = struct.unpack_from('<Q', buf, al - a0 + 0x80)[0]
                ncall += 1
                vp = d.read(rcx, 8) if rcx else None
                print('CALLSITE tid %d rip=0x%X rcx=0x%X vptr=%s' % (
                    t, rip, rcx, hex(struct.unpack('<Q', vp)[0]) if vp else None), flush=True)
            elif DXGI[0] <= rip < DXGI[1]:
                rcx = struct.unpack_from('<Q', buf, al - a0 + 0x80)[0]
                ndx += 1
                print('DXGI tid %d rip=0x%X rcx=0x%X' % (t, rip, rcx), flush=True)
            elif D3D11[0] <= rip < D3D11[1]:
                nd3 += 1
    print('samples', n, 'callsite', ncall, 'dxgi', ndx, 'd3d11', nd3, flush=True)

    logp = r'C:\ProgramData\esp_hpjy_%d.log' % pid
    if os.path.exists(logp):
        print('LOG:', open(logp, 'r', errors='replace').read()[-1000:], flush=True)


if __name__ == '__main__':
    main()
