# -*- coding: utf-8 -*-
import re

p = r'E:\Users\MYX\Desktop\hpjy\drv\mdump_wg.c'
s = open(p, encoding='utf-8', errors='replace').read()
snip = open(r'E:\Users\MYX\Desktop\hpjy\drv\mmap_snippet.txt', encoding='utf-8', errors='replace').read()

if 'ManualMapDll' in s:
    print('already patched')
else:
    # 1) prototype
    proto = "static VOID ManualMapDll(PEPROCESS proc, const UCHAR* s, ULONG n);\n"
    anchor = "static VOID LogPeb(PEPROCESS proc);\n"
    assert anchor in s
    s = s.replace(anchor, anchor + proto, 1)

    # 2) implementation before GlowSearch prototype
    anchor2 = "static VOID GlowSearch(PEPROCESS proc, U64 modBase);"
    assert anchor2 in s
    s = s.replace(anchor2, snip + "\n" + anchor2, 1)

    # 3) command branch
    anchor3 = 'else K("[injlla] usage injlla <lla_hex> <path_hex>\\n");'
    i = s.find(anchor3)
    assert i >= 0
    j = s.find('\n', i)
    # find the closing brace line of this else-if block
    k = s.find('}', j)
    # guesstimate: next line after closing brace
    ins = ('\n                        else if (PrefixIs(p, le, "mapdll")) {\n'
           '                            const UCHAR* qm = p + 6;\n'
           '                            while (qm < le && *qm == \' \') qm++;\n'
           '                            ManualMapDll(proc, qm, (ULONG)(le - qm));\n'
           '                        }')
    s = s[:k+1] + ins + s[k+1:]

    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('patched ok')
