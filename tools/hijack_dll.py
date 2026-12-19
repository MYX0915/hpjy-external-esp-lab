# -*- coding: utf-8 -*-
"""手动映射 + 线程劫持 加载 esp_hpjy.dll（需管理员运行）"""
import ctypes
import ctypes.wintypes as wt
import os
import re
import struct
import sys
import time

sys.path.insert(0, r'E:\Users\MYX\Desktop\hpjy')
from lib.drv import Driver  # noqa

DLL = r'E:\Users\MYX\Desktop\test-game\inject-kit\bin\esp_hpjy.dll'
PID = 7808
LOG = r'C:\ProgramData\esp_hpjy.log'

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.SetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG),
                ("tpDeltaPri", wt.LONG), ("dwFlags", wt.DWORD)]


def list_threads(pid):
    h = k32.CreateToolhelp32Snapshot(4, 0)
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    out = []
    if k32.Thread32First(h, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                out.append(te.th32ThreadID)
            if not k32.Thread32Next(h, ctypes.byref(te)):
                break
    k32.CloseHandle(h)
    return out


def pe_info(path):
    b = open(path, 'rb').read()
    pe = struct.unpack_from('<I', b, 0x3C)[0]
    opt = pe + 24
    nsec = struct.unpack_from('<H', b, pe + 6)[0]
    sizeimg = struct.unpack_from('<I', b, opt + 56)[0]
    entry = struct.unpack_from('<I', b, opt + 16)[0]
    secoff = pe + 24 + struct.unpack_from('<H', b, pe + 20)[0]

    def rva2off(rva):
        for i in range(nsec):
            o = secoff + i * 40
            vs, va, rs, pr = struct.unpack_from('<IIII', b, o + 8)
            if va <= rva < va + max(vs, rs):
                return pr + (rva - va)
        return None

    exp_rva = struct.unpack_from('<I', b, opt + 112)[0]
    tls_rva = struct.unpack_from('<I', b, opt + 112 + 9 * 8)[0]
    exports = {}
    if exp_rva:
        eo = rva2off(exp_rva)
        num = struct.unpack_from('<I', b, eo + 0x18)[0]
        funcs = struct.unpack_from('<I', b, eo + 0x1C)[0]
        names = struct.unpack_from('<I', b, eo + 0x20)[0]
        ords = struct.unpack_from('<I', b, eo + 0x24)[0]
        for i in range(num):
            nr = struct.unpack_from('<I', b, rva2off(names) + i * 4)[0]
            no = rva2off(nr)
            nm = b[no:b.index(b'\0', no)].decode('ascii', 'ignore')
            o = struct.unpack_from('<H', b, rva2off(ords) + i * 2)[0]
            fr = struct.unpack_from('<I', b, rva2off(funcs) + o * 4)[0]
            exports[nm] = fr
    return dict(entry=entry, sizeimg=sizeimg, exports=exports, tls_rva=tls_rva)


def build_stub(hinst, entry, esp_start, cb_list, orig_rip, marker=0):
    def wm(v):
        if not marker:
            return b''
        return b'\x48\xB8' + struct.pack('<Q', marker) + b'\xC6\x00' + bytes([v])

    b = bytearray()
    b += b'\x9C'
    for op in (0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57):
        b.append(op)
    for op in range(0x50, 0x58):
        b += bytes([0x41, op])
    b += b'\x48\x89\xE5'
    b += b'\x48\x83\xE4\xF0'
    b += b'\x48\x81\xEC\x20\x01\x00\x00'      # sub rsp,0x120 (xmm + mxcsr)
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x11' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    b += b'\x0F\xAE\x9C\x24' + struct.pack('<i', 0x100)   # stmxcsr [rsp+0x100]
    b += b'\x48\x83\xEC\x20'                  # shadow space
    b += wm(0x40)

    # unrolled TLS callbacks + DllMainCRTStartup (entry=0 时跳过，用于测试直接调导出)
    if entry:
        for cb in cb_list:
            b += b'\x48\xB9' + struct.pack('<Q', hinst)
            b += b'\xBA\x01\x00\x00\x00'
            b += b'\x45\x31\xC0'
            b += b'\x48\xB8' + struct.pack('<Q', cb)
            b += b'\xFF\xD0'

        # DllMainCRTStartup(hinst,1,0)
        b += b'\x48\xB9' + struct.pack('<Q', hinst)
        b += b'\xBA\x01\x00\x00\x00'
        b += b'\x45\x31\xC0'
        b += b'\x48\xB8' + struct.pack('<Q', entry)
        b += b'\xFF\xD0'
        b += wm(0x42)

    # EspStart()
    if esp_start:
        b += b'\x48\xB8' + struct.pack('<Q', esp_start)
        b += b'\xFF\xD0'
        b += wm(0x43)

    b += b'\x48\x83\xC4\x20'
    b += b'\x0F\xAE\x94\x24' + struct.pack('<i', 0x100)   # ldmxcsr
    for i in range(16):
        rex = b'\x44' if i >= 8 else b''
        b += rex + b'\x0F\x10' + bytes([0x84 | ((i & 7) << 3)]) + b'\x24' + struct.pack('<i', i * 16)
    b += b'\x48\x89\xEC'
    for op in range(0x5F, 0x57, -1):
        b += bytes([0x41, op])
    for op in (0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58):
        b.append(op)
    b += b'\x9D'
    b += b'\xFF\x25\x00\x00\x00\x00'
    b += struct.pack('<Q', orig_rip)
    return bytes(b)


def main():
    import subprocess
    out = subprocess.check_output(['tasklist', '/FI', 'IMAGENAME eq wgprojectm.exe', '/FO', 'CSV', '/NH'],
                                  text=True, errors='ignore')
    global PID
    for line in out.splitlines():
        if 'wgprojectm' in line.lower():
            try:
                PID = int(line.split(',')[1].strip('"'))
            except Exception:
                pass
    global LOG
    LOG = r'C:\ProgramData\esp_hpjy_%d.log' % PID
    print('pid', PID, 'responding', k32.OpenProcess(0x1000, False, PID) != 0)
    dllpath = sys.argv[1] if len(sys.argv) > 1 else DLL
    info = pe_info(dllpath)
    print('entry=0x%X espstart=0x%X' % (info['entry'], info['exports'].get('EspStart', 0)))

    def read_klog():
        try:
            return open(r'C:\ProgramData\kmaplog.txt', 'rb').read().decode('utf-8', 'ignore')
        except OSError:
            return ''

    d = Driver()
    before = read_klog().count('[mmap] mapped at')
    hx = ''.join('%02X' % c for c in dllpath.encode('ascii') + b'\0')
    d.cmd('mapdll ' + hx, wait=None)
    base = stub_page = cb_va = None
    t0 = time.time()
    while time.time() - t0 < 8:
        time.sleep(0.5)
        txt = read_klog()
        if txt.count('[mmap] mapped at') > before:
            ms = re.findall(r'\[mmap\] mapped at 0x([0-9A-Fa-f]+)', txt)
            ss = re.findall(r'\[mmap\] stub=([0-9A-Fa-f]+) tls=0x([0-9A-Fa-f]+)', txt)
            if ms and ss:
                base = int(ms[-1], 16)
                stub_page = int(ss[-1][0], 16)
                cb_va = int(ss[-1][1], 16)
                break
    if not base or not stub_page:
        print('map failed'); return
    print('mapped base=0x%X stub_page=0x%X cbva=0x%X' % (base, stub_page, cb_va))

    cb_list = []
    if cb_va:
        arr = d.read(cb_va, 8 * 16) or b''
        seen = False
        for i in range(len(arr) // 8):
            v = struct.unpack_from('<Q', arr, i * 8)[0]
            if v == 0:
                if seen:
                    break
                continue
            seen = True
            cb_list.append(v)
    no_tls = len(sys.argv) > 2 and sys.argv[2] == 'notls'
    direct = len(sys.argv) > 2 and sys.argv[2] == 'direct'
    if no_tls or direct:
        cb_list = []
    print('tls cb_va=0x%X count=%d %s' % (cb_va, len(cb_list), [hex(x) for x in cb_list]))

    # 选一个正在游戏 exe 里执行(不在阻塞等待)的线程；多轮采样，等它出现
    EXE_LO, EXE_HI = 0x140000000, 0x15BB89000
    pb = (ctypes.c_ubyte * 0x600)()
    pa0 = ctypes.addressof(pb)
    pal = (pa0 + 15) & ~15
    pctx = ctypes.c_void_p(pal)
    tid = None
    for rnd in range(40):
        tids = list_threads(PID)
        for cand in tids:
            hh = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, cand)
            if not hh:
                continue
            k32.SuspendThread(hh)
            ctypes.memset(pal, 0, 0x4D0)
            struct.pack_into('<I', pb, pal - pa0 + 0x30, 0x0010001F)
            ok = k32.GetThreadContext(hh, pctx)
            k32.ResumeThread(hh)
            if ok:
                r = struct.unpack_from('<Q', pb, pal - pa0 + 0xF8)[0]
                if EXE_LO <= r < EXE_HI:
                    tid = cand
                    k32.CloseHandle(hh)
                    print('picked tid', cand, 'rip 0x%X round %d' % (r, rnd))
                    break
            k32.CloseHandle(hh)
        if tid is not None:
            break
        time.sleep(0.25)
    if tid is None:
        print('no thread running in game exe (threads=%d)' % len(list_threads(PID))); return
    h = k32.OpenThread(0x0002 | 0x0008 | 0x0010, False, tid)
    if not h:
        print('reopen fail'); return
    buf = (ctypes.c_ubyte * 0x600)()
    a0 = ctypes.addressof(buf)
    al = (a0 + 15) & ~15
    ctx = ctypes.c_void_p(al)
    prev = k32.SuspendThread(h)
    try:
        ctypes.memset(al, 0, 0x4D0)
        struct.pack_into('<I', buf, al - a0 + 0x30, 0x0010001F)
        if not k32.GetThreadContext(h, ctx):
            print('GetThreadContext fail', ctypes.get_last_error()); return
        rip = struct.unpack_from('<Q', buf, al - a0 + 0xF8)[0]
        es = base + info['exports']['EspStart'] if 'EspStart' in info['exports'] else 0
        ent = 0 if direct else base + info['entry']
        stub = build_stub(base, ent, es, cb_list, rip, stub_page + 0xF00)
        print('stub len', len(stub))
        if not d.write(stub_page, stub):
            print('write stub fail'); return
        struct.pack_into('<Q', buf, al - a0 + 0xF8, stub_page)
        ok = k32.SetThreadContext(h, ctx)
        print('SetThreadContext', ok)
    finally:
        k32.ResumeThread(h)
        k32.CloseHandle(h)

    time.sleep(2)
    mk = d.read(stub_page + 0xF00, 1)
    print('marker:', mk.hex() if mk else None)
    if os.path.exists(LOG):
        print(open(LOG, 'r', errors='replace').read()[-800:])
    else:
        print('no esp_hpjy.log')


if __name__ == '__main__':
    main()
