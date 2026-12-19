# -*- coding: utf-8 -*-
p = r'E:\Users\MYX\Desktop\hpjy\drv\mdump_wg.c'
s = open(p, encoding='utf-8', errors='replace').read()

a = "    U64 pbase = 0;\n    UCHAR *b;"
b = "    U64 pbase = 0;\n    HANDLE mmThread = NULL;\n    UCHAR *b;"
assert a in s
s = s.replace(a, b, 1)

a = "                        HANDLE hThread = NULL;\n"
assert a in s
s = s.replace(a, "", 1)

a = "&hThread, NULL);\n                        if (hThread) ZwClose(hThread);\n"
assert a in s
s = s.replace(a, "&mmThread, NULL);\n", 1)

a = "        KeUnstackDetachProcess(&apc);\n    }\n    ExFreePoolWithTag(fbuf, 'mmpa');"
b = """        KeUnstackDetachProcess(&apc);
    }
    if (mmThread) {
        LARGE_INTEGER d; MY_TBI tbi; ULONG rl = 0; NTSTATUS q;
        d.QuadPart = -15000000LL;   /* 1.5s */
        KeDelayExecutionThread(KernelMode, FALSE, &d);
        RtlZeroMemory(&tbi, sizeof(tbi));
        q = ZwQueryInformationThread(mmThread, MY_ThreadBasicInformation, &tbi, sizeof(tbi), &rl);
        KF("[mmap] thread q=0x%X exit=0x%X\\n", (ULONG)q, (ULONG)tbi.ExitStatus);
    } else K("[mmap] thread null\\n");
    ExFreePoolWithTag(fbuf, 'mmpa');"""
assert a in s
s = s.replace(a, b, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print('ok')
