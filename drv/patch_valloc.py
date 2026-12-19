# -*- coding: utf-8 -*-
p = r'E:\Users\MYX\Desktop\hpjy\drv\mdump_wg.c'
s = open(p, encoding='utf-8', errors='replace').read()

if 'AllocAt' in s:
    print('already'); raise SystemExit

proto = "static VOID WriteProtected(PEPROCESS proc, UCHAR* p, UCHAR* le);"
assert proto in s
s = s.replace(proto, proto + "\nstatic VOID AllocAt(PEPROCESS proc, UCHAR* p, UCHAR* le);", 1)

handler = '                        else if (PrefixIs(p, le, "wpw ")) {\n                            WriteProtected(proc, p, le);\n                        }'
assert handler in s
s = s.replace(handler, handler + '\n                        else if (PrefixIs(p, le, "valloc ")) {\n                            AllocAt(proc, p, le);\n                        }', 1)

anchor = 'static VOID WriteProtected(PEPROCESS proc, UCHAR* p, UCHAR* le)\n{'
assert anchor in s
impl = r'''
/* valloc <hint_hex> <size_hex> : 带地址提示的 ZwAllocateVirtualMemory(RWX) */
static VOID AllocAt(PEPROCESS proc, UCHAR* p, UCHAR* le)
{
    UCHAR* q = p; U64 hint = 0, size = 0;
    KAPC_STATE apc; PVOID base; SIZE_T sz; NTSTATUS st;

    while (q < le && *q != ' ') q++;
    while (q < le && *q == ' ') q++;
    while (q < le) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
        else break;
        hint = hint * 16 + d; q++;
    }
    while (q < le && *q == ' ') q++;
    while (q < le) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
        else break;
        size = size * 16 + d; q++;
    }
    if (!hint || !size || size > 0x1000000) { K("[valloc] bad args\n"); return; }
    base = (PVOID)(ULONG_PTR)hint;
    sz = (SIZE_T)size;
    KeStackAttachProcess(proc, &apc);
    st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    KeUnstackDetachProcess(&apc);
    if (NT_SUCCESS(st)) KF("[valloc] base=%p size=0x%llX hint=0x%llX\n", base, (U64)sz, hint);
    else KF("[valloc] fail st=0x%X hint=0x%llX\n", (ULONG)st, hint);
}

'''
s = s.replace(anchor, impl + anchor, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print('ok')
