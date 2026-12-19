# -*- coding: utf-8 -*-
import io
p = r'E:\Users\MYX\Desktop\hpjy\drv\mdump_wg.c'
s = open(p, encoding='utf-8', errors='replace').read()

if 'WriteProtected' in s:
    print('already')
    raise SystemExit

proto = "static VOID ManualMapDll(PEPROCESS proc, const UCHAR* s, ULONG n);"
assert proto in s
s = s.replace(proto, proto + "\nstatic VOID WriteProtected(PEPROCESS proc, UCHAR* p, UCHAR* le);", 1)

handler = '                        else if (PrefixIs(p, le, "wrm ")) {\n                            MultiWrite(proc, p, le);\n                        }'
assert handler in s
s = s.replace(handler, handler + '\n                        else if (PrefixIs(p, le, "wpw ")) {\n                            WriteProtected(proc, p, le);\n                        }', 1)

anchor = 'static VOID MultiWrite(PEPROCESS proc, UCHAR* p, UCHAR* le)'
assert anchor in s
impl = r'''
/* wpw <addr_hex> <hexbytes> : 临时改页权限写目标内存（用于函数入口 patch） */
static VOID WriteProtected(PEPROCESS proc, UCHAR* p, UCHAR* le)
{
    UCHAR* q = p; U64 va = 0; UCHAR bytes[64]; ULONG n = 0;
    KAPC_STATE apc; NTSTATUS st; SIZE_T sz; ULONG oldp = 0;

    while (q < le && *q != ' ') q++;
    while (q < le && *q == ' ') q++;
    while (q < le) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
        else break;
        va = va * 16 + d; q++;
    }
    while (q < le && *q == ' ') q++;
    while (q + 1 < le && n < sizeof(bytes)) {
        int hi = HexNibInj(*q), lo;
        if (hi < 0) break;
        lo = HexNibInj(q[1]);
        if (lo < 0) break;
        bytes[n++] = (UCHAR)((hi << 4) | lo);
        q += 2;
    }
    if (!va || !n) { K("[wpw] bad args\n"); return; }
    KeStackAttachProcess(proc, &apc);
    {
        PVOID b = (PVOID)(ULONG_PTR)va;
        sz = n;
        st = ZwProtectVirtualMemory(ZwCurrentProcess(), &b, &sz, PAGE_EXECUTE_READWRITE, &oldp);
        if (NT_SUCCESS(st)) {
            RtlCopyMemory((PVOID)(ULONG_PTR)va, bytes, n);
            {
                PVOID b2 = (PVOID)(ULONG_PTR)va; SIZE_T s2 = n; ULONG o2 = 0;
                ZwProtectVirtualMemory(ZwCurrentProcess(), &b2, &s2, oldp, &o2);
            }
            KF("[wpw] wrote %lu at 0x%llX oldp=0x%X\n", n, va, oldp);
        } else {
            KF("[wpw] protect fail 0x%X at 0x%llX\n", (ULONG)st, va);
        }
    }
    KeUnstackDetachProcess(&apc);
}

'''
s = s.replace(anchor, impl + anchor, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print('ok')
