# -*- coding: utf-8 -*-
p = r'E:\Users\MYX\Desktop\hpjy\drv\mdump_wg.c'
s = open(p, encoding='utf-8', errors='replace').read()

a = "static ULONG MMStub(PUCHAR out, U64 cbVA, U64 entryVA)"
b = "static ULONG MMStub(PUCHAR out, U64 cbVA, U64 entryVA, U64 markerVA)"
assert a in s
s = s.replace(a, b, 1)

a = "    out[c++] = 0x48; out[c++] = 0x89; out[c++] = 0xCB; /* mov rbx,rcx */\n"
assert a in s
s = s.replace(a, a + """    if (markerVA) {
        out[c++] = 0x48; out[c++] = 0xB8; *(U64*)(out + c) = markerVA; c += 8;
        out[c++] = 0xC6; out[c++] = 0x00; out[c++] = 0x77;   /* mov byte [rax],0x77 */
    }
""", 1)

a = "    U64 pbase = 0;\n    HANDLE mmThread = NULL;"
assert a in s
s = s.replace(a, "    U64 pbase = 0, mpage = 0;\n    HANDLE mmThread = NULL;", 1)

a = "                UCHAR stub[192]; ULONG slen;\n                PVOID spage = NULL; SIZE_T ssz = 0x1000;\n                slen = MMStub(stub, cbVA, pbase + entryRva);"
b = """                UCHAR stub[192]; ULONG slen;
                PVOID spage = NULL; SIZE_T ssz = 0x1000;
                PVOID mp = NULL; SIZE_T msz = 0x1000;
                ZwAllocateVirtualMemory(ZwCurrentProcess(), &mp, 0, &msz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                mpage = (U64)mp;
                if (mp) *(volatile UCHAR*)mp = 0;
                slen = MMStub(stub, cbVA, pbase + entryRva, mpage);"""
assert a in s
s = s.replace(a, b, 1)

a = "    } else K(\"[mmap] thread null\\n\");\n    ExFreePoolWithTag(fbuf, 'mmpa');"
b = """    } else K("[mmap] thread null\\n");
    if (mpage) {
        KAPC_STATE a2;
        KeStackAttachProcess(proc, &a2);
        KF("[mmap] marker=0x%02X at 0x%llX\\n", *(volatile UCHAR*)mpage, mpage);
        KeUnstackDetachProcess(&a2);
    }
    ExFreePoolWithTag(fbuf, 'mmpa');"""
assert a in s
s = s.replace(a, b, 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print('ok')
