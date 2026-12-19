// mdump.sys -- two-pass memory dumper for offline analysis
//   pass 1: module .data/.rdata + RW private heap regions -> C:\ProgramData\scdump\p1_*.bin
//   (user rotates/moves for 8s)
//   pass 2: same regions -> p2_*.bin
//   manifest: C:\ProgramData\scdump\manifest.txt  (va size file)
#include <ntifs.h>
#include <ntstrsafe.h>
#include <string.h>

#define FEED_MAX_ENT 24
static PEPROCESS g_espProc = NULL;
static float g_punch[3] = { 0, 0, 0 };
static ULONG g_recoilOk = 0;
static ULONG g_entCount = 0;
static float g_entList[FEED_MAX_ENT][3];
#define TGT_ALIVE() (g_espProc && PsGetProcessExitStatus(g_espProc) == STATUS_PENDING)
static CHAR* AppendFmt(CHAR* p, CHAR* end, const CHAR* fmt, ...);
static CHAR* AppendFmtV(CHAR* p, CHAR* end, const CHAR* fmt, va_list ap);
static VOID  F2S(float v, int dec, CHAR* out, int outLen);



#define LOG_FILE L"\\??\\C:\\ProgramData\\kmaplog.txt"
#define OUT_DIR  L"\\??\\C:\\ProgramData\\scdump\\"
#define BUILD_GEN 36
#define GEN_FILE L"\\??\\C:\\ProgramData\\mdump_gen.txt"

typedef unsigned __int64 U64;

static U64   g_entAddr[64];
static ULONG g_entAddrCount = 0;
static ULONG g_espMode = 1;   /* 0=????? vtable?  1=???? */

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
NTSYSAPI NTSTATUS NTAPI ZwQueryVirtualMemory(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS, PVOID, PEPROCESS, PVOID, SIZE_T, KPROCESSOR_MODE, PSIZE_T);

/* 统一安全封装：只允许用户态地址作为被拷贝一侧，防止内核/非法指针触发 0x50 */
static NTSTATUS SafeMmCopyVirtualMemory(PEPROCESS srcProc, PVOID srcVa, PEPROCESS dstProc, PVOID dstVa,
                                         SIZE_T len, KPROCESSOR_MODE mode, PSIZE_T done)
{
    PEPROCESS cur = PsGetCurrentProcess();
    ULONG_PTR target = (srcProc == cur) ? (ULONG_PTR)dstVa : (ULONG_PTR)srcVa;
    if (target < 0x10000 || target >= 0x00007FFFFFFF0000ULL) return STATUS_ACCESS_VIOLATION;
    return MmCopyVirtualMemory(srcProc, srcVa, dstProc, dstVa, len, mode, done);
}

NTSYSAPI PVOID NTAPI PsGetProcessPeb(PEPROCESS);
NTSYSAPI NTSTATUS NTAPI MmMapViewInSystemSpace(PVOID Section, PVOID* MappedBase, PSIZE_T ViewSize);
NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE, ACCESS_MASK, POBJECT_TYPE, KPROCESSOR_MODE, PVOID*, POBJECT_HANDLE_INFORMATION);
NTSYSAPI NTSTATUS NTAPI ZwAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
NTSYSAPI NTSTATUS NTAPI RtlCreateUserThread(HANDLE, PSECURITY_DESCRIPTOR, BOOLEAN, ULONG,
                                            PULONG, PULONG, PVOID, PVOID, PHANDLE, PCLIENT_ID);
NTSYSAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS);
NTSYSAPI PVOID NTAPI MmGetSystemRoutineAddress(PUNICODE_STRING);

typedef struct _SPID { ULONG Next; ULONG Threads; LARGE_INTEGER W; ULONG HF; ULONG HW;
    ULONGLONG CT; LARGE_INTEGER Cr; LARGE_INTEGER U; LARGE_INTEGER K; UNICODE_STRING ImageName;
    LONG BP; HANDLE PID; } SPID, *PSPID;

typedef struct _MBINF { PVOID Base; PVOID AllocBase; ULONG AllocProt; ULONG Pad0; SIZE_T Size;
    ULONG State; ULONG Protect; ULONG Type; ULONG Pad1; } MBINF;

#define DUMP_CHUNK 0x00800000u   /* 8MB: every copy is capped to this */
typedef struct _REG { U64 Base; U64 Size; } REG;
#define MAX_REG 2000

static FAST_MUTEX g_ioMutex;
static HANDLE g_feedHandle = NULL;

static VOID WA(PCWSTR f2, PCSTR t, ULONG len){ UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
    RtlInitUnicodeString(&p,f2); InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    {
        LARGE_INTEGER t0; t0.QuadPart = 0;
        if(NT_SUCCESS(ZwCreateFile(&h,FILE_APPEND_DATA|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_OPEN_IF,FILE_SYNCHRONOUS_IO_NONALERT,NULL,0))) {
            ZwWriteFile(h,NULL,NULL,NULL,&io,(PVOID)t,len,NULL,NULL); ZwClose(h);   /* 不再每写必 Flush：原 ZwFlushBuffersFile 会阻塞刷盘，是 rd 15ms 的主因 */
        }
        (void)t0;
    } }
static VOID K(PCSTR t){ size_t n=0; RtlStringCchLengthA(t,2048,&n); WA(LOG_FILE,t,(ULONG)n); }
static VOID KF(PCSTR f,...){ CHAR b[512]; va_list ap; b[0]=0;
    va_start(ap,f); AppendFmtV(b, b+sizeof(b)-1, f, ap); va_end(ap); K(b); }

static ULONG FindPid(PCWSTR name, LARGE_INTEGER* oc)
{
    ULONG size=1<<20,ret=0,res=0; PVOID buf; NTSTATUS st; UNICODE_STRING want;
    buf=ExAllocatePool2(POOL_FLAG_NON_PAGED,size,'pmiK'); if(!buf) return 0;
    st=ZwQuerySystemInformation(5,buf,size,&ret);
    if(st==STATUS_INFO_LENGTH_MISMATCH&&ret>size){ ExFreePoolWithTag(buf,'pmiK'); size=ret+0x1000;
        buf=ExAllocatePool2(POOL_FLAG_NON_PAGED,size,'pmiK'); if(!buf) return 0;
        st=ZwQuerySystemInformation(5,buf,size,&ret); }
    if(!NT_SUCCESS(st)){ ExFreePoolWithTag(buf,'pmiK'); return 0; }
    RtlInitUnicodeString(&want,name);
    { PUCHAR p=(PUCHAR)buf;
      for(;;){ PSPID e=(PSPID)p;
        if(e->ImageName.Buffer&&e->ImageName.Length){ UNICODE_STRING u=e->ImageName;
            if(RtlEqualUnicodeString(&u,&want,TRUE)){ res=(ULONG)(ULONG_PTR)e->PID; if(oc)*oc=e->Cr; break; } }
        if(!e->Next) break; p+=e->Next; } }
    ExFreePoolWithTag(buf,'pmiK'); return res;
}

static void SleepMs(ULONG ms){ LARGE_INTEGER d; d.QuadPart = -((LONGLONG)ms*10000LL); KeDelayExecutionThread(KernelMode,FALSE,&d); }

/* ===== kdump: read-only dump of a loaded kernel module image ===== */
static VOID WriteFileAt(PCWSTR path, PVOID buf, ULONG len);
typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    PVOID Section; PVOID MappedBase; PVOID ImageBase;
    ULONG ImageSize; ULONG Flags;
    USHORT LoadOrderIndex; USHORT InitOrderIndex;
    USHORT LoadCount; USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;
typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

static BOOLEAN KdumpContains(const CHAR* hay, const CHAR* needle)
{
    ULONG hl = 0, nl = 0, i, j;
    if (!hay || !needle || !needle[0]) return FALSE;
    while (hay[hl]) hl++;
    while (needle[nl]) nl++;
    if (nl > hl) return FALSE;
    for (i = 0; i + nl <= hl; i++) {
        for (j = 0; j < nl; j++) {
            CHAR a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (CHAR)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (CHAR)(b + 32);
            if (a != b) break;
        }
        if (j == nl) return TRUE;
    }
    return FALSE;
}

static VOID KdumpModule(const UCHAR* s, ULONG n)
{
    CHAR want[96];
    ULONG wl = 0, i, ret = 0, ok = 0, bad = 0, found = 0, fsize = 0;
    PVOID fbase = 0;
    PVOID buf = NULL, out = NULL;
    PRTL_PROCESS_MODULES mods;
    NTSTATUS st;
    PVOID firstBase = 0, firstSize = 0;
    CHAR firstName[96];

    want[0] = 0;
    while (wl < n && s[wl] == ' ') wl++;
    i = 0;
    while (wl < n && s[wl] != '\r' && s[wl] != '\n' && i < sizeof(want) - 1)
        want[i++] = (CHAR)s[wl++];
    want[i] = 0;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'kdqS');
    if (!buf) { K("[kdump] alloc fail\n"); return; }
    st = ZwQuerySystemInformation(11 /*SystemModuleInformation*/, buf, 0x40000, &ret);
    if (!NT_SUCCESS(st) || ret > 0x40000) {
        ExFreePoolWithTag(buf, 'kdqS');
        if (ret == 0) { K("[kdump] query fail\n"); return; }
        buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, ret + 0x10000, 'kdqS');
        if (!buf) { K("[kdump] alloc2 fail\n"); return; }
        st = ZwQuerySystemInformation(11, buf, ret + 0x10000, &ret);
        if (!NT_SUCCESS(st)) { ExFreePoolWithTag(buf, 'kdqS'); K("[kdump] query2 fail\n"); return; }
    }
    mods = (PRTL_PROCESS_MODULES)buf;
    KF("[kdump] query ok modules=%lu want='%s'\n", mods->NumberOfModules, want);

    if (!want[0]) {
        for (i = 0; i < mods->NumberOfModules && i < 400; i++) {
            PRTL_PROCESS_MODULE_INFORMATION m = &mods->Modules[i];
            KF("[kdump] %lu base=%p size=0x%X %s\n", i, m->ImageBase, m->ImageSize,
               (const char*)m->FullPathName + m->OffsetToFileName);
        }
        ExFreePoolWithTag(buf, 'kdqS');
        return;
    }

    for (i = 0; i < mods->NumberOfModules; i++) {
        PRTL_PROCESS_MODULE_INFORMATION m = &mods->Modules[i];
        const CHAR* fn = (const CHAR*)m->FullPathName + m->OffsetToFileName;
        if (!firstBase) {
            firstBase = m->ImageBase; firstSize = (PVOID)(ULONG_PTR)m->ImageSize;
            { ULONG k = 0; while (fn[k] && k < sizeof(firstName) - 1) { firstName[k] = fn[k]; k++; } firstName[k] = 0; }
        }
        if (KdumpContains(fn, want)) {
            found = 1; fbase = m->ImageBase; fsize = m->ImageSize;
            KF("[kdump] FOUND %s base=%p size=0x%X full=%s\n", fn, fbase, fsize,
               (const char*)m->FullPathName);
            break;
        }
    }
    if (!found) {
        KF("[kdump] not found; first module=%s base=%p size=0x%X\n", firstName, firstBase, firstSize);
        ExFreePoolWithTag(buf, 'kdqS');
        return;
    }
    ExFreePoolWithTag(buf, 'kdqS');

    {
        UNICODE_STRING up; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
        LARGE_INTEGER off; ULONG CH = 0x200000, n, j;
        RtlZeroMemory(&off, sizeof(off));
        RtlInitUnicodeString(&up, L"\\??\\C:\\ProgramData\\ace_game_live.bin");
        InitializeObjectAttributes(&oa, &up, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (!NT_SUCCESS(ZwCreateFile(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                     FILE_SHARE_READ, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
            K("[kdump] create file fail\n"); return;
        }
        out = ExAllocatePool2(POOL_FLAG_NON_PAGED, CH, 'kdqD');
        if (!out) { ZwClose(h); K("[kdump] chunk alloc fail\n"); return; }
        for (i = 0; i < fsize; i += CH) {
            n = (fsize - i < CH) ? (fsize - i) : CH;
            for (j = 0; j < n; j += 0x1000) {
                ULONG chunk = (n - j < 0x1000) ? (n - j) : 0x1000;
                __try {
                    RtlCopyMemory((PUCHAR)out + j, (PUCHAR)fbase + i + j, chunk);
                    ok++;
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    RtlZeroMemory((PUCHAR)out + j, chunk);
                    bad++;
                }
            }
            ZwWriteFile(h, NULL, NULL, NULL, &io, out, n, &off, NULL);
            off.QuadPart += n;
        }
        ZwClose(h);
        KF("[kdump] read base=%p size=0x%X ok_pages=%lu bad_pages=%lu -> C:\\ProgramData\\ace_game_live.bin\n",
           fbase, fsize, ok, bad);
        ExFreePoolWithTag(out, 'kdqD');
    }
}

/* ===== rdtest: attach 状态下 内核直读 vs MmCopyVirtualMemory 对照 + rdtsc 计时 ===== */
static VOID RdTest(PEPROCESS proc, const UCHAR* s, ULONG n)
{
    U64 va = 0;
    ULONG cnt = 8, i;
    const UCHAR* q = s;
    const UCHAR* end = s + n;
    while (q < end && *q == ' ') q++;
    if (q + 1 < end && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
    while (q < end) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (UCHAR)((c | 0x20) - 'a' + 10);
        else break;
        va = (va << 4) | d; q++;
    }
    while (q < end && *q == ' ') q++;
    { ULONG v = 0; BOOLEAN got = FALSE;
      while (q < end) { if (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); got = TRUE; } else break; q++; }
      if (got && v > 0 && v <= 64) cnt = v; }
    if (!va) { K("[rdtest] usage rdtest <va_hex> [count]\n"); return; }

    KF("[rdtest] va=0x%llX count=%lu\n", va, cnt);
    {
        for (i = 0; i < cnt; i++) {
            U64 t0 = 0, t1 = 0, t2 = 0, t3 = 0, v1 = 0, mv = 0, v3 = 0;
            SIZE_T got = 0;
            NTSTATUS st1 = STATUS_UNSUCCESSFUL;
            KAPC_STATE apc1, apc2;
            KeStackAttachProcess(proc, &apc1);
            if (!MmIsAddressValid((PVOID)(ULONG_PTR)va)) {
                K("[rdtest] invalid address in target context\n");
                KeUnstackDetachProcess(&apc1);
                return;
            }
            __try {
                t0 = (U64)__rdtsc();
                v1 = *(volatile U64*)(ULONG_PTR)va;
            } __except (EXCEPTION_EXECUTE_HANDLER) { v1 = 0; }
            t1 = (U64)__rdtsc();
            KeUnstackDetachProcess(&apc1);
            st1 = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)va, PsGetCurrentProcess(),
                                      &mv, 8, KernelMode, &got);
            t2 = (U64)__rdtsc();
            KeStackAttachProcess(proc, &apc2);
            __try {
                v3 = *(volatile U64*)(ULONG_PTR)va;
            } __except (EXCEPTION_EXECUTE_HANDLER) { v3 = 0; }
            t3 = (U64)__rdtsc();
            KeUnstackDetachProcess(&apc2);
            KF("[rdtest] %lu direct=0x%llX dt1=%llu mm=0x%llX st=0x%X got=%lu dt2=%llu direct2=0x%llX dt3=%llu\n",
               i, v1, (t1 - t0), mv, (ULONG)st1, (ULONG)got, (t2 - t1), v3, (t3 - t2));
            if (i + 1 < cnt) SleepMs(1);
        }
    }
}

static VOID WriteFileAt(PCWSTR path, PVOID buf, ULONG len)
{
    UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
    RtlInitUnicodeString(&p,path);
    InitializeObjectAttributes(&oa,&p,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    if(!NT_SUCCESS(ZwCreateFile(&h,GENERIC_WRITE|SYNCHRONIZE,&oa,&io,NULL,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,FILE_OVERWRITE_IF,FILE_SYNCHRONOUS_IO_NONALERT,NULL,0))) return;
    ZwWriteFile(h,NULL,NULL,NULL,&io,buf,len,NULL,NULL);
    ZwClose(h);
}


/* copy [va, va+len) into path in DUMP_CHUNK pieces -- buffer stays 8MB, region can be big */
#define REGION_CAP 0x04000000u   /* 64MB per region */
static ULONG DumpRegionToFile(PEPROCESS proc, U64 va, ULONG len, PUCHAR buf, PCWSTR path)
{
    UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
    UNICODE_STRING mp; OBJECT_ATTRIBUTES moa; IO_STATUS_BLOCK mio; HANDLE mh = NULL;
    WCHAR metaPath[160];
    ULONG done_total = 0, okChunks = 0, badChunks = 0, firstBad = 0xFFFFFFFF;

    if (len > REGION_CAP) len = REGION_CAP;
    RtlInitUnicodeString(&p, path);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                 FILE_SHARE_READ, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0)))
        return 0;

    /* ---- sidecar status file: <path>.meta ---- */
    {
        ULONG i = 0;
        while (path[i] && i < 140) { metaPath[i] = path[i]; i++; }
        metaPath[i++] = L'.'; metaPath[i++] = L'm'; metaPath[i++] = L'e';
        metaPath[i++] = L't'; metaPath[i++] = L'a'; metaPath[i] = 0;
        RtlInitUnicodeString(&mp, metaPath);
        InitializeObjectAttributes(&moa, &mp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (!NT_SUCCESS(ZwCreateFile(&mh, GENERIC_WRITE | SYNCHRONIZE, &moa, &mio, NULL, FILE_ATTRIBUTE_NORMAL,
                                     FILE_SHARE_READ, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0)))
            mh = NULL;
        if (mh) {
            CHAR* hdr = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x200, 'dpMH');
            if (hdr) {
                CHAR* w = AppendFmt(hdr, hdr + 0x200,
                    "#!/ mdump meta\nva=0x%llX len=0x%X\n#chunk_off status got want\n", va, len);
                ZwWriteFile(mh, NULL, NULL, NULL, &mio, hdr, (ULONG)(w - hdr), NULL, NULL);
                ExFreePoolWithTag(hdr, 'dpMH');
            }
        }
    }

    while (done_total < len) {
        ULONG chunk = len - done_total;
        SIZE_T got = 0;
        NTSTATUS st;
        if (chunk > 0x10000) chunk = 0x10000;      /* 64KB steps: one bad page never kills the range */
        RtlZeroMemory(buf, chunk);
        st = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(va + done_total), PsGetCurrentProcess(),
                                 buf, chunk, KernelMode, &got);
        if (!NT_SUCCESS(st) || got != chunk) {
            /* keep zeros in the data file, but record the truth in the meta sidecar */
            badChunks++;
            if (firstBad == 0xFFFFFFFF) firstBad = done_total;
        } else {
            okChunks++;
        }
        if (mh) {
            CHAR* ln = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100, 'dpML');
            if (ln) {
                CHAR* w = AppendFmt(ln, ln + 0x100, "0x%X 0x%X %lu %lu\n",
                                    done_total, st, (ULONG)got, chunk);
                ZwWriteFile(mh, NULL, NULL, NULL, &mio, ln, (ULONG)(w - ln), NULL, NULL);
                ExFreePoolWithTag(ln, 'dpML');
            }
        }
        if (!NT_SUCCESS(ZwWriteFile(h, NULL, NULL, NULL, &io, buf, chunk, NULL, NULL)))
            break;
        done_total += chunk;
    }
    if (mh) {
        CHAR* sum = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x200, 'dpMS');
        if (sum) {
            CHAR* w = AppendFmt(sum, sum + 0x200,
                "#summary wrote=0x%X ok=%lu bad=%lu firstBadOff=0x%X verdict=%s\n",
                done_total, okChunks, badChunks, firstBad,
                (badChunks == 0) ? "COMPLETE" : (okChunks ? "PARTIAL" : "FAILED"));
            ZwWriteFile(mh, NULL, NULL, NULL, &mio, sum, (ULONG)(w - sum), NULL, NULL);
            ExFreePoolWithTag(sum, 'dpMS');
        }
        ZwClose(mh);
    }
    ZwClose(h);
    return done_total;
}

static VOID DumpPass(PEPROCESS proc, PUCHAR buf, REG* regs, ULONG nreg, ULONG pass, PULONG writtenMb)
{
    ULONG i;
    for (i = 0; i < nreg; i++) {
        WCHAR path[128];
        SIZE_T done = 0;
        ULONG len = (ULONG)regs[i].Size;
        ULONG wrote;
        WCHAR tag = (pass == 1) ? L'1' : L'2';
        if (*writtenMb > 800) break;
        RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%ws%c%lu_%08llX.bin", OUT_DIR, tag, i, regs[i].Base);
        wrote = DumpRegionToFile(proc, regs[i].Base, len, buf, path);
        if (wrote == 0) { KF("[mdump] dump FAIL va=0x%llX len=0x%X\n", regs[i].Base, len); continue; }
        len = wrote;
        { CHAR line[160];
          RtlStringCchPrintfA(line, RTL_NUMBER_OF(line), "p%lu va=0x%llX size=0x%IX idx=%lu\n", pass, regs[i].Base, len, i);
          K(line); }
        *writtenMb += len / (1024*1024);
    }
    KF("[mdump] pass %lu done, total=%lu MB\n", pass, *writtenMb);
}

static VOID Run(PEPROCESS proc)
{
    REG* regs;
    PUCHAR buf;
    ULONG count = 0, n = 0;
    U64 addr = 0x10000;
    KAPC_STATE apc;
    ULONG writtenMb = 0;

    regs = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(REG) * MAX_REG, 'regS');
    buf  = ExAllocatePool2(POOL_FLAG_NON_PAGED, DUMP_CHUNK, 'dmpS');
    if (!regs || !buf) { if(regs) ExFreePoolWithTag(regs,'regS'); if(buf) ExFreePoolWithTag(buf,'dmpS'); return; }

    KeStackAttachProcess(proc, &apc);
    while (addr < 0x00007FFFFFFF0000ULL && count < MAX_REG) {
        MBINF m; SIZE_T r = 0;
        RtlZeroMemory(&m, sizeof(m));
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &r)) || !m.Size) {
            addr += 0x10000; continue;
        }
        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04 && m.Type == 0x20000 &&
            m.Size >= 0x10000) {
            regs[count].Base = (U64)m.Base;
            regs[count].Size = m.Size;
            count++;
        }
        addr = (U64)m.Base + m.Size;
    }
    KeUnstackDetachProcess(&apc);
    KF("[mdump] regions=%lu\n", count);

    /* module .data / .rdata first: globals live here */
    {
        U64 base = 0, nt = 0;
        KAPC_STATE apc2;
        ULONG nsec, so, i;
        KeStackAttachProcess(proc, &apc2);
        base = 0;
        {   /* find the exe base via PEB */
            PPEB peb = (PPEB)PsGetProcessPeb(proc);
            if (peb) {
                PVOID ldr = *(PVOID*)((PUCHAR)peb + 0x18);
                if (ldr) {
                    LIST_ENTRY* head = (LIST_ENTRY*)((PUCHAR)ldr + 0x10);
                    LIST_ENTRY* cur;
                    UNICODE_STRING want;
                    RtlInitUnicodeString(&want, L"wgprojectm.exe");
                    for (cur = head->Flink; cur != head && cur; cur = cur->Flink) {
                        PUCHAR e = (PUCHAR)cur;
                        UNICODE_STRING bn;
                        bn.Length = *(USHORT*)(e + 0x58); bn.MaximumLength = bn.Length;
                        bn.Buffer = *(PWCH*)(e + 0x60);
                        if (bn.Buffer && bn.Length && RtlEqualUnicodeString(&bn, &want, TRUE)) {
                            base = *(U64*)(e + 0x30); break;
                        }
                    }
                }
            }
        }
        if (base) {
            U64 secs[8]; U64 secsz[8]; ULONG nsecs = 0;
            nt = base + *(ULONG*)(ULONG_PTR)(base + 0x3C);
            nsec = *(USHORT*)(ULONG_PTR)(nt + 6);
            so = *(USHORT*)(ULONG_PTR)(nt + 20);
            for (i = 0; i < nsec && nsecs < 8; i++) {
                PUCHAR sh = (PUCHAR)(nt + 24 + so + i * 40);
                ULONG vsize = *(ULONG*)(sh + 8), rva = *(ULONG*)(sh + 12);
                if ((sh[0] == '.' && sh[1] == 'd' && sh[2] == 'a' && sh[3] == 't') ||
                    (sh[0] == '.' && sh[1] == 'r' && sh[2] == 'd' && sh[3] == 'a')) {
                    secs[nsecs] = base + rva; secsz[nsecs] = vsize; nsecs++;
                }
            }
            KF("[mdump] module base=0x%llX sections=%lu\n", base, nsecs);
            for (i = 0; i < nsecs; i++) {
                ULONG len = (ULONG)min(secsz[i], (U64)REGION_CAP);
                ULONG wrote;
                WCHAR path[128];
                RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%wsm%lu_%08llX.bin", OUT_DIR, i, secs[i]);
                wrote = DumpRegionToFile(proc, secs[i], len, buf, path);
                if (wrote == 0) continue;
                len = wrote;
                { CHAR line[160];
                  RtlStringCchPrintfA(line, RTL_NUMBER_OF(line), "m va=0x%llX size=0x%IX idx=%lu\n", secs[i], len, i);
                  K(line); }
            }
        }
        KeUnstackDetachProcess(&apc2);
    }

    DumpPass(proc, buf, regs, count, 1, &writtenMb);
    K("[mdump] waiting 8s for user movement/rotation\n");
    SleepMs(8000);
    writtenMb = 0;
    DumpPass(proc, buf, regs, count, 2, &writtenMb);
    (void)n;

    ExFreePoolWithTag(regs, 'regS');
    ExFreePoolWithTag(buf, 'dmpS');
}

/* trigger loop: C:\ProgramData\sc_req.txt  ->  dump requested ranges -> sc_done.txt
   request lines:  "mod"  or  "0xVA 0xSIZE"   (up to 16 ranges)
*/
#define REQ_FILE  L"\\??\\C:\\ProgramData\\sc_req.txt"
#define DONE_FILE L"\\??\\C:\\ProgramData\\sc_done.txt"
#define ACK_FILE  L"\\??\\C:\\ProgramData\\sc_ack.txt"

static BOOLEAN FilePresent(PCWSTR path)
{
    UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h; NTSTATUS st;
    RtlInitUnicodeString(&p, path);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateFile(&h, FILE_READ_ATTRIBUTES|SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                      FILE_SHARE_READ|FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) return FALSE;
    ZwClose(h);
    return TRUE;
}

/* read the request and delete it atomically (FILE_DELETE_ON_CLOSE) so the file
   never stays locked and a new request can always be written */
static NTSTATUS ReadAndDropRequest(PVOID buf, ULONG cap, PULONG outLen)
{
    UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
    FILE_STANDARD_INFORMATION fsi; LARGE_INTEGER off;

    RtlInitUnicodeString(&p, REQ_FILE);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ|DELETE|SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                 FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, FILE_OPEN,
                                 FILE_SYNCHRONOUS_IO_NONALERT|FILE_DELETE_ON_CLOSE, NULL, 0)))
        return STATUS_UNSUCCESSFUL;
    if (!NT_SUCCESS(ZwQueryInformationFile(h, &io, &fsi, sizeof(fsi), FileStandardInformation)) ||
        fsi.EndOfFile.QuadPart <= 0 || fsi.EndOfFile.QuadPart > cap) { ZwClose(h); return STATUS_INVALID_PARAMETER; }
    off.QuadPart = 0;
    if (!NT_SUCCESS(ZwReadFile(h, NULL, NULL, NULL, &io, buf, (ULONG)fsi.EndOfFile.QuadPart, &off, NULL))) {
        ZwClose(h); return STATUS_UNSUCCESSFUL;
    }
    ZwClose(h);   /* closes -> file deleted */
    *outLen = (ULONG)fsi.EndOfFile.QuadPart;
    return STATUS_SUCCESS;
}

static NTSTATUS ReadFileAllPath(PCWSTR path, PVOID buf, ULONG cap, PULONG outLen)
{
    UNICODE_STRING p; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
    FILE_STANDARD_INFORMATION fsi; LARGE_INTEGER off;
    RtlInitUnicodeString(&p, path);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ|SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                 FILE_SHARE_READ|FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0)))
        return STATUS_UNSUCCESSFUL;
    if (!NT_SUCCESS(ZwQueryInformationFile(h, &io, &fsi, sizeof(fsi), FileStandardInformation)) ||
        fsi.EndOfFile.QuadPart <= 0 || fsi.EndOfFile.QuadPart > cap) { ZwClose(h); return STATUS_INVALID_PARAMETER; }
    off.QuadPart = 0;
    if (!NT_SUCCESS(ZwReadFile(h, NULL, NULL, NULL, &io, buf, (ULONG)fsi.EndOfFile.QuadPart, &off, NULL))) {
        ZwClose(h); return STATUS_UNSUCCESSFUL;
    }
    ZwClose(h);
    *outLen = (ULONG)fsi.EndOfFile.QuadPart;
    return STATUS_SUCCESS;
}

/* collect big RW private regions, biggest first (for value-based hunting) */
static ULONG CollectRegions(PEPROCESS proc, REG* out, ULONG max, U64 minSz, U64 maxSz)
{
    KAPC_STATE apc; U64 addr = 0x10000; ULONG n = 0, i, j;

    KeStackAttachProcess(proc, &apc);
    while (addr < 0x00007FFFFFFF0000ULL && n < max) {
        MBINF m; SIZE_T r = 0;
        RtlZeroMemory(&m, sizeof(m));
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &r)) || !m.Size) {
            addr += 0x10000; continue;
        }
        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04 && m.Type == 0x20000 &&
            m.Size >= minSz && m.Size <= maxSz) {
            out[n].Base = (U64)m.Base;
            out[n].Size = m.Size;
            n++;
        }
        addr = (U64)m.Base + m.Size;
    }
    KeUnstackDetachProcess(&apc);

    /* biggest first */
    for (i = 0; i + 1 < n; i++)
        for (j = i + 1; j < n; j++)
            if (out[j].Size > out[i].Size) { REG t = out[i]; out[i] = out[j]; out[j] = t; }
    return n;
}

#define RVA_LOCAL_HANDLE 0x3D3DCD0ULL
#define RVA_ENTITY_ARRAY 0x6B515D8ULL
#define RVA_HIGHLIGHT_GLOBAL 0x72BE6C0ULL
/* npc_dummie ???????????????????????:
 *   ?? 0x7FF78F520000 ? ?? 0x7FF792609330  ? 0x30E9330
 *   ?? 0x7FF6ECD60000 ? ?? 0x7FF6EFE49330  ? 0x30E9330 */
#define RVA_VT_NPC_DUMMIE 0x30E9330ULL   /* ?????? */
#define RVA_VT_PLAYER     0x316930ULL    /* ??????????? +0x978? */
static U64 modBaseForNpc = 0;
/* 本地玩家句柄槽 RVA：驱动原先写死 0x3D3DCD0（早期实测）
 * offsets 表给的是 localplayerHandle = 0x3d3a8d0
 * 用 locdump 对比后可用 locsel 切换 */
static U64 g_localHandleRva = 0x3D3DCD0ULL;
/* 实体坐标偏移：0 = 走原有三级回退（默认，行为不变）
 * 非 0 = 先试该偏移，取不到再回退
 * offsets 表给的是 m_vecAbsOrigin = 0x170（正统世界坐标字段） */
/* findlocal / setlocal 得到的本地玩家索引；0xFFFFFFFF = 未设置 */
static ULONG g_localIdx = 0xFFFFFFFFu;
static volatile U64 g_angInst = 0;   /* ang 推送线程用的本地玩家实例 */
/* 直接写视角（目标角度 + 每周期平滑系数）
 * 参考 r5flowstate SDK training_aim.cpp：不走鼠标，直接改视角
 * alpha 以千分比传入（避开内核无 expf 的问题）*/
/* 自动初始化是否附带开启队伍伪装
 * 默认 0：只定位高亮表，不碰 m_iTeamNum
 * 之前默认会自动开 glowsys，导致小队面板、小地图被污染 */
static volatile LONG g_autoSys    = 0;
static ULONG g_loggedInit = 0;
static volatile LONG g_aimOn      = 0;
static float  g_aimPitch   = 0.0f;
static float  g_aimYaw     = 0.0f;
static float  g_aimAlpha   = 0.15f;    /* 每 8ms 消除的误差比例 */
static float  g_aimMaxStep = 6.0f;     /* 单周期最大角度 */

/* ===== 内存写入型 ESP 状态 ===== */
static U64   g_tabBase = 0;          /* 全局样式表基址 */
static ULONG g_sysOn   = 0;          /* glowsys 开关 */
static ULONG g_sysTeam = 0;          /* 我方队伍号（伪装目标） */
static ULONG g_sysPass = 0;          /* 已执行轮次 */
static ULONG g_sysSpoof = 1;
static float g_sysMaxDist = 30000.0f;  /* 只伪装这个距离内的敌人（游戏单位，15000≈150米）*/
static float g_sysSelfPos[3] = {0,0,0};
static ULONG g_userOff = 0;
static ULONG g_feedOn  = 0;
/* ===== 武器 glow ===== */
static U64   g_weaponVt      = 0;        /* 武器实体 vtable，用 cla 找到后 weaponvt 设置 */
static ULONG g_weaponOn      = 0;
static float g_weaponMaxDist = 15000.0f; /* 武器距离限制，0 表示不限 */

#define WP_MAX_PER_PASS 32
typedef struct _WPST { U64 Inst; UCHAR Ctx; UCHAR Used; } WPST;
#define WP_CACHE 192
static WPST g_wpCache[WP_CACHE];
static ULONG g_wpPass = 0;   /* 默认关闭 feed 文件写入（overlay 已弃用）*/      /* 用户手动关闭（glow off）时置 1，自动初始化会跳过 */
static ULONG g_autoTries = 0;         /* 1=伪装 m_iTeamNum（可靠，但敌人会进小队面板）
                                      * 0=改 m_highlightTeamIndex 试试能不能避开 UI */
/* 每实体的行号缓存，用于判断是否需要翻 parity */
#define SYS_MAX 96
/* 高亮行号常量（提前定义，命令处理处也要用）*/
#define ROW_ENEMY   50   /* (1,0,0) 纯红, visibility=2 ALWAYS 穿墙 */  /* 0xC040670F vis=8 模型描边已实测可渲染 */
#define ROW_DOWN    50   /* 与敌人同色：row70 无 postProcess 会回退成蓝色 */   /* 原生红+visibility=2，由 glowsetup 改成金黄 → 穿墙 */
#define ROW_SKIP    0    /* 队友：完全不碰，保持原生 */

/* 可运行时调整，用于靶场校准 */
static float g_grenV0    = 1100.0f;   /* 初速 u/s */
static float g_grenG     = 785.0f;    /* 重力 u/s^2 */
static float g_grenFuse  = 3.0f;      /* 引信秒数 */
#define GREN_U_PER_M 39.37f
#define GREN_SAFE_M  45.0f            /* 推荐距离上限（米） */
#define GREN_EDGE_M  56.0f            /* 极限距离上限（米） */

#define SYS_MAX_PER_PASS 24   /* 单轮最多写多少个实体，避免跳伞期瞬时压力 */
typedef struct _SYSROW { U64 Inst; UCHAR Row; UCHAR Used; UCHAR Team; } SYSROW;
static SYSROW g_sysRow[SYS_MAX];
static ULONG g_localSer = 0;
static ULONG g_posOff = 0;
static ULONG g_posHit[2] = { 0, 0 };   /* [0]=posOff 命中 [1]=回退命中 */
static U64 g_vtExtra  = 0;  /* ??? 1??????? (RVA 0x30E9330) */
static U64 g_vtExtra2 = 0;  /* ??? 2???????? (RVA 0x316930) */
static U64 g_vtExtra3 = 0;  /* vt3 命令设置（如假人类） */
static U64 g_vtExtra4 = 0;  /* vt4 命令设置 */
static ULONG g_vtManual = 0; /* vt2 ??????????? */
/* ---- ??????????????????????? ---- */
static ULONG g_autoGlow  = 0;    /* 默认关闭：本项目为纯只读，不需要写高亮 */
static ULONG g_readOnly  = 1;    /* 1 = 纯只读模式：MemWrite 一律拒绝 */
static ULONG g_wrBlocked = 0;    /* 被拦截的写入次数（校验用，必须恒为 0） */
static ULONG g_wrDone    = 0;    /* 实际成功的写入次数（校验用，必须恒为 0） */
/* ---- 整行高亮样式控制（依据 UC DX12 高亮帖） ---- */
#define GLOW_FLAG_TEAM_AGNOSTIC      0x00008000u
#define GLOW_FLAG_DISABLE_DEATH_FADE 0x00004000u
#define GLOW_VIS_ALWAYS              2u
#define GLOW_DEFAULT_FLAGS  (GLOW_FLAG_TEAM_AGNOSTIC | GLOW_FLAG_DISABLE_DEATH_FADE)
#define GLOW_DEFAULT_VIS    GLOW_VIS_ALWAYS
/* 样式行各字段是否写入（分开关，便于逐项验证语义）
 * param1 : +0x10/+0x14/+0x18 —— 很可能是效果参数而非颜色，默认不写
 * flags  : +0x2C —— 清 REQUIRE 与 LOS 相关位，依据较充分，默认写
 * vis    : +0x30 —— 名称存疑（DrawFunc vs VisibilityType），默认写但需实测 */
static ULONG g_writeParam1 = 0;
static float g_param1[3] = { 0.0f, 0.0f, 0.0f };
static ULONG g_writeFlags = 1;
static ULONG g_writeVis   = 1;

static ULONG g_autoFlags = GLOW_DEFAULT_FLAGS;
/* 实体侧 selector 偏移：不同 build 可能不同，运行时用 glowsel 切换
 * 依据 UC 帖子：渲染器读 selector；只写 contexts[0] 不写 selector 永远不渲染 */
/* 本 build 的权威布局（refs/apex-offsets-latest.txt 的 [DT_HighlightSettings]）：
 *   m_highlightGenericContexts = 0x2a0   contexts[0] 在第一字节，本 build 无独立 selector
 *   m_highlightFocused         = 0x2a8
 *   m_highlightFadeDuration    = 0x2ac
 *   m_highlightFadeParity      = 0x2b4
 *   m_highlightTeamIndex       = 0x1d4
 *   m_highlightTeamBits        = 0x1e4
 * UC 帖的 +0x294 selector 属于另一个 build，本 build 不存在，不要照抄。
 */
static ULONG g_selOff  = 0x2A0;   /* 与 ctx 同字节：无独立 selector */
static ULONG g_ctxOff  = 0x2A0;   /* m_highlightGenericContexts[0] */
static ULONG g_focusOff= 0x2A8;
static ULONG g_parOff  = 0x2B4;
static ULONG g_fadeOff = 0x2AC;
static ULONG g_teamIdxOff  = 0x1D4;
static ULONG g_teamBitsOff = 0x1E4;
static ULONG g_teamIndex = 0xFFFFFFFFu;   /* 0xFFFFFFFF = 不碰 */
static ULONG g_teamBits  = 0xFFFFFFFFu;
static ULONG g_autoVis   = GLOW_DEFAULT_VIS;
static ULONG g_autoRow   = 50;   /* ?????????postProcess=1? */
static U64   g_glowCache[64];
static ULONG g_glowCacheN = 0;
/* ???????????? #39FF14 */
static float g_autoR = 0.22f;
static float g_autoG = 1.00f;
static float g_autoB = 0.08f;

/* one-shot closed loop for NPC hunting:
   read the entity array, pick N instances, dump them, sleep 2s, dump them again.
   the instance pointers never leave this call, so they cannot go stale between requests. */
static ULONG CollectInstances(PEPROCESS proc, U64 arrVa, U64* out, ULONG max, PUCHAR buf)
{
    ULONG cnt = 0;
    U64 off;
    for (off = 0; off < 0x200000 && cnt < max; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        RtlZeroMemory(buf, 0x10000);
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 8 <= 0x10000 && cnt < max; k += 0x20) {
            U64 v = *(U64*)(buf + k);
            ULONG idx = (ULONG)((off + k) / 0x20);
            if (v && idx > 100 && (v >> 47) == 0 && v >= 0x10000) out[cnt++] = v;
        }
    }
    return cnt;
}

static VOID DumpNpcPair(PEPROCESS proc, U64 modBase, PUCHAR buf, ULONG n)
{
    U64 insts[12];
    ULONG cnt, i, pass;
    WCHAR path[128];

    cnt = CollectInstances(proc, modBase + RVA_ENTITY_ARRAY, insts, 12, buf);
    KF("[mdump] npc: instances=%lu\n", cnt);
    if (!cnt) return;

    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < cnt; i++) {
            ULONG wrote;
            RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%wsn%lu_%lu_%llX.bin",
                                OUT_DIR, n, pass, insts[i]);
            wrote = DumpRegionToFile(proc, insts[i], 0x8000, buf, path);
            KF("[mdump] npc %lu inst=0x%llX wrote=0x%X\n", pass, insts[i], wrote);
        }
        if (pass == 0) { K("[mdump] npc: sleeping 2s\n"); SleepMs(2000); }
    }
}

/* "vd 0x<vtable>": scan entity instances, keep the ones whose vtable matches,
   and report their origin (+0x376C) plus dump a small window each. */
/* "p 0x<va>": report whether a read actually succeeds (vs. zeros written on failure) */
static VOID ProbeVa(PEPROCESS proc, U64 va, PUCHAR buf)
{
    SIZE_T got = 0;
    NTSTATUS st;
    RtlZeroMemory(buf, 0x40);
    st = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)va, PsGetCurrentProcess(), buf, 0x40, KernelMode, &got);
    KF("[mdump] probe 0x%llX status=0x%08X got=%Iu first8=%02X %02X %02X %02X %02X %02X %02X %02X\n",
       va, st, got, buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]);
}

static VOID DumpByVtable(PEPROCESS proc, U64 modBase, U64 wantVt, PUCHAR buf, ULONG n)
{
    U64 insts[256];
    ULONG cnt, i, hits = 0;

    cnt = CollectInstances(proc, modBase + RVA_ENTITY_ARRAY, insts, 256, buf);
    KF("[mdump] vd: instances=%lu wantVt=0x%llX\n", cnt, wantVt);

    for (i = 0; i < cnt; i++) {
        U64 vt = 0;
        float pos[3];
        if (!NT_SUCCESS(MemRead(proc, insts[i], &vt, 8))) continue;
        if (vt != wantVt) continue;
        hits++;
        RtlZeroMemory(pos, sizeof(pos));
        MemRead(proc, insts[i] + 0x376C, pos, 12);
        KF("[mdump] vd HIT inst=0x%llX pos=(%.1f, %.1f, %.1f)\n",
           insts[i], pos[0], pos[1], pos[2]);
        {   WCHAR path[128];
            RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%wsvd%lu_%llX.bin", OUT_DIR, n, insts[i]);
            DumpRegionToFile(proc, insts[i], 0x4000, buf, path);
        }
    }
    KF("[mdump] vd: hits=%lu\n", hits);
}


/* ================= player signature scan =================
   DT_BaseEntity ? health / teamNum / squadID / maxHealth ????????????
   +0x00 health(1..1000)  +0x10 team(0..4)  +0x1C squad(0..64)  +0x4C maxHealth
   ??????????????? vtable ????????
*/

/* ???? +0xDD0 ??????????bigdragon46 ???? OFF_BONES? */
static VOID DumpBones(PEPROCESS proc, U64 inst, PUCHAR buf)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'bont');
    U64  p = 0;
    ULONG i;
    CHAR* w;
    if (!txt) return;
    RtlZeroMemory(txt, 0x8000); w = txt; w[0]=0;
    if (!NT_SUCCESS(MemRead(proc, inst + 0xDD0, &p, 8)) || !p || p < 0x10000 || (p >> 47)) {
        w = AppendFmt(w, txt + 0x8000, "no bone pointer at +0xDD0 (raw=0x%llX)\n", p);
        WriteFileAt(L"\\??\\C:\\ProgramData\\sc_bones.txt", txt, (ULONG)(w-txt)+1);
        ExFreePoolWithTag(txt,'bont'); return;
    }
    w = AppendFmt(w, txt + 0x8000, "bone array ptr = 0x%llX\n", p);
    {   ULONG n = 0x30 * 128;
        PUCHAR mb = ExAllocatePool2(POOL_FLAG_NON_PAGED, n, 'bont');
        if (mb) {
            SIZE_T got = 0;
            NTSTATUS st = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)p, PsGetCurrentProcess(), mb, n, KernelMode, &got);
            w = AppendFmt(w, txt + 0x8000, "read status=0x%X got=%Iu\n", st, got);
            if (NT_SUCCESS(st)) {
                for (i = 0; i < 48; i++) {
                    float* m = (float*)(mb + i*0x30);
                    w = AppendFmt(w, txt + 0x8000, "[%02lu] %.2f %.2f %.2f %.2f | t=(%.1f,%.1f,%.1f)\n",
                                  i, m[0],m[1],m[2],m[3], m[3],m[7],m[11]);
                }
            }
            ExFreePoolWithTag(mb,'bont');
        }
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_bones.txt", txt, (ULONG)(w-txt)+1);
    KF("[mdump] bones dumped ptr=0x%llX\n", p);
    ExFreePoolWithTag(txt,'bont');
}

static VOID SigScan(PEPROCESS proc, U64 arrVa, PUCHAR buf, ULONG reqId)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'sigt');
    PUCHAR eb  = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x2000, 'sigb');
    ULONG  off, hits = 0;
    CHAR*  w;
    if (!txt || !eb) { if(txt) ExFreePoolWithTag(txt,'sigt'); if(eb) ExFreePoolWithTag(eb,'sigb'); return; }
    RtlZeroMemory(txt, 0x10000); w = txt; w[0]=0;

    for (off = 0; off < 0x200000; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            ULONG o;
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, eb, 0x2000))) continue;
            for (o = 0x40; o + 0x100 < 0x2000; o += 4) {
                LONG h  = *(LONG*)(eb + o);
                LONG t  = *(LONG*)(eb + o + 0x10);
                LONG sq = *(LONG*)(eb + o + 0x1C);
                LONG mh = *(LONG*)(eb + o + 0x4C);
                float ps[3];
                if (h < 1 || h > 1000) continue;
                if (t < 0 || t > 4) continue;
                if (sq < 0 || sq > 64) continue;
                if (mh < 1 || mh > 2000) continue;
                RtlZeroMemory(ps, sizeof(ps));
                MemRead(proc, inst + 0x978, ps, 12);
                w = AppendFmt(w, txt + 0x10000, "0x%llX hOff=0x%X hp=%ld team=%ld squad=%ld maxhp=%ld pos=%.1f %.1f %.1f\n",
                              inst, o, h, t, sq, mh, ps[0], ps[1], ps[2]);
                hits++;
                break;
            }
            if (hits > 300) break;
        }
        if (hits > 300) break;
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_players.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] sig done hits=%lu\n", hits);
    ExFreePoolWithTag(eb, 'sigb');
    ExFreePoolWithTag(txt, 'sigt');
}

static VOID WriteEntAddrList(void)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'wltx');
    CHAR* w;
    ULONG i;
    if (!txt) return;
    RtlZeroMemory(txt, 0x4000);
    w = txt; w[0] = 0;
    for (i = 0; i < g_entAddrCount && i < 64; i++)
        w = AppendFmt(w, txt + 0x4000, "0x%llX\n", g_entAddr[i]);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_addr.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] wl done count=%lu\n", g_entAddrCount);
    ExFreePoolWithTag(txt, 'wltx');
}

static VOID ClassPass(PEPROCESS proc, U64 arrVa, PUCHAR buf, U64 wantVt, BOOLEAN census);
static VOID SigScan(PEPROCESS proc, U64 arrVa, PUCHAR buf, ULONG reqId);
static VOID DumpBones(PEPROCESS proc, U64 inst, PUCHAR buf);
static NTSTATUS MemRead(PEPROCESS proc, U64 va, PVOID dst, SIZE_T len);
static NTSTATUS MemWrite(PEPROCESS proc, U64 va, PVOID src, SIZE_T len);
static VOID GlowTick(PEPROCESS proc);
static VOID GlowParity(PEPROCESS proc);
static VOID GlowColorRow(PEPROCESS proc, U64 globalVa, ULONG row, float r, float g, float b);
static BOOLEAN PrefixIs(const UCHAR* p, const UCHAR* end, const char* tag);
static float FabsF(float v);
static BOOLEAN TryPosAt(PEPROCESS proc, U64 inst, ULONG off, float* out);
static BOOLEAN TabValid(PEPROCESS proc);
static VOID GlowAuto(PEPROCESS proc, U64 modBase, ULONG team);
static void NearList(PEPROCESS proc, U64 modBase, ULONG maxMeters);
static VOID FindPtrs(PEPROCESS proc, U64 modBase, U64 value);
static NTSTATUS SetRowStyle(PEPROCESS proc, ULONG row, ULONG r, ULONG g, ULONG b, ULONG gr, ULONG gg, ULONG gb, ULONG radius, ULONG throughWall);
static VOID LootColor(PEPROCESS proc, const UCHAR* name, ULONG nameLen, ULONG r, ULONG g, ULONG b, ULONG gr, ULONG gg, ULONG gb);
static VOID GrenadeReport(float d2, float h, U64 target);
static VOID HeldItem(PEPROCESS proc, U64 modBase);
static VOID LogPeb(PEPROCESS proc);
static VOID ManualMapDll(PEPROCESS proc, const UCHAR* s, ULONG n);
static VOID WriteProtected(PEPROCESS proc, UCHAR* p, UCHAR* le);
static VOID AllocAt(PEPROCESS proc, UCHAR* p, UCHAR* le);
static VOID InjectViaLla(PEPROCESS proc, U64 lla, const UCHAR* s, ULONG n);
static VOID NearAll(PEPROCESS proc, U64 modBase, ULONG maxMeters);
static VOID GrenadeCalc(PEPROCESS proc, U64 modBase, ULONG targetIdx);
static VOID FindWeapon(PEPROCESS proc, U64 modBase);
static VOID WeaponProbe(PEPROCESS proc, U64 modBase, U64 vt);
static VOID WeaponTick(PEPROCESS proc, U64 modBase);
static VOID WpCacheClear(VOID);
static VOID GlowAutoTick(PEPROCESS proc, U64 modBase);
static VOID DumpBlk(PEPROCESS proc, U64 addr, ULONG len);
static VOID GlowColor(PEPROCESS proc, ULONG r, ULONG g, ULONG b);
static VOID GlowSetup(PEPROCESS proc);
static VOID GlowSysTick(PEPROCESS proc, U64 modBase);
static VOID SysRowClear(VOID);
static VOID SysRestoreAll(PEPROCESS proc);
static VOID EntRestore(PEPROCESS proc);
static VOID EntBackupInfo(PROCESSOR_NUMBER* dummy);
static VOID GlowHit(PEPROCESS proc, U64 ent, ULONG row);
static VOID ByteBackup(PEPROCESS proc, U64 addr, ULONG len);
static VOID ByteRestore(PEPROCESS proc);
static VOID ByteBackupInfo(VOID);
static VOID Scan32(PEPROCESS proc, ULONG value);
static VOID ScanI32Snap(PEPROCESS proc, ULONG value, U64 lo, U64 hi);
static VOID ScanI32Diff(PEPROCESS proc, ULONG newValue);
static VOID ScanF3(PEPROCESS proc, float flo, float fhi, U64 lo, U64 hi);
static VOID ScanFT(PEPROCESS proc, U64 lo, U64 hi);
static VOID ScanMtx(PEPROCESS proc, float px, float py, float pz, U64 lo, U64 hi);
static float g_mtxSX = -1.0f, g_mtxSY = -1.0f;
static ULONG g_mtxW = 1536, g_mtxH = 864;
static VOID ScanCam(PEPROCESS proc, float px, float py, float pz, U64 lo, U64 hi);
static VOID ScanAng(PEPROCESS proc, U64 lo, U64 hi);
static VOID ScanPov(PEPROCESS proc, float px, float py, float pz, U64 lo, U64 hi);
static VOID ScanPtrIn(PEPROCESS proc, U64 tlo, U64 thi, U64 lo, U64 hi);
static VOID ScanMat(PEPROCESS proc, ULONG minCount, float eps);
static VOID ScanPtr(PEPROCESS proc, U64 target);
static VOID FindVal(PEPROCESS proc, U64 value, int bits);
static VOID FindStr(PEPROCESS proc, const UCHAR* pat, ULONG patLen);
static VOID FindQ(PEPROCESS proc, U64 value);
static VOID FindSig(PEPROCESS proc, U64 base, U64 size, const UCHAR* pat, const UCHAR* mask, ULONG patLen);
static VOID AngFast(PEPROCESS proc, ULONG nonce, U64 inst);
static VOID MultiRead(PEPROCESS proc, UCHAR* p, UCHAR* le);

/* wpw <addr_hex> <hexbytes> : 临时改页权限写目标内存（用于函数入口 patch） */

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

static VOID MultiWrite(PEPROCESS proc, UCHAR* p, UCHAR* le);

/* ===== 找视图矩阵 =====
 * 视图矩阵特征：
 *   3x3 部分正交归一（每行长度 1，两两垂直）
 *   第 4 行（或第 4 列）是 (0,0,0,1)
 *   平移分量非零但量级正常
 * 模块里满足这些的块很少，扫出来再按相机角度人工确认。
 */
static VOID VmFind(PEPROCESS proc, U64 modBase)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'vmtx');
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'vmbf');
    CHAR* w;
    ULONG hits = 0;
    U64 off;

    if (!txt || !buf) { if (txt) ExFreePoolWithTag(txt, 'vmtx'); if (buf) ExFreePoolWithTag(buf, 'vmbf'); return; }
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "vmfind base=0x%llX\n", modBase);

    for (off = 0; off < 0xE000000ULL && hits < 40; off += 0xFF0) {
        ULONG k;
        if (!NT_SUCCESS(MemRead(proc, modBase + off, buf, 0x1000))) continue;
        for (k = 0; k + 64 <= 0x1000 && hits < 40; k += 4) {
            float m[16];
            float r0[3], r1[3], r2[3], r3[3];
            float l0, l1, l2, d01, d02, d12;
            RtlCopyMemory(m, buf + k, 64);
            /* 第 4 行必须是 (0,0,0,1) */
            if (m[12] != 0.0f || m[13] != 0.0f || m[14] != 0.0f || m[15] != 1.0f) continue;
            r0[0] = m[0]; r0[1] = m[1]; r0[2] = m[2];
            r1[0] = m[4]; r1[1] = m[5]; r1[2] = m[6];
            r2[0] = m[8]; r2[1] = m[9]; r2[2] = m[10];
            r3[0] = m[3]; r3[1] = m[7]; r3[2] = m[11];
            l0 = sqrtf(r0[0]*r0[0] + r0[1]*r0[1] + r0[2]*r0[2]);
            l1 = sqrtf(r1[0]*r1[0] + r1[1]*r1[1] + r1[2]*r1[2]);
            l2 = sqrtf(r2[0]*r2[0] + r2[1]*r2[1] + r2[2]*r2[2]);
            if (l0 < 0.98f || l0 > 1.02f) continue;
            if (l1 < 0.98f || l1 > 1.02f) continue;
            if (l2 < 0.98f || l2 > 1.02f) continue;
            d01 = r0[0]*r1[0] + r0[1]*r1[1] + r0[2]*r1[2];
            d02 = r0[0]*r2[0] + r0[1]*r2[1] + r0[2]*r2[2];
            d12 = r1[0]*r2[0] + r1[1]*r2[1] + r1[2]*r2[2];
            if (FabsF(d01) > 0.03f || FabsF(d02) > 0.03f || FabsF(d12) > 0.03f) continue;
            /* 平移分量要有意义 */
            if (FabsF(r3[0]) < 0.5f && FabsF(r3[1]) < 0.5f && FabsF(r3[2]) < 0.5f) continue;
            if (FabsF(r3[0]) > 500000.0f || FabsF(r3[1]) > 500000.0f || FabsF(r3[2]) > 500000.0f) continue;

            w = AppendFmt(w, txt + 0x4000,
                "HIT 0x%llX  R=(%.4f %.4f %.4f)(%.4f %.4f %.4f)(%.4f %.4f %.4f) T=(%.1f %.1f %.1f)\n",
                modBase + off + (U64)k,
                r0[0], r0[1], r0[2], r1[0], r1[1], r1[2], r2[0], r2[1], r2[2],
                r3[0], r3[1], r3[2]);
            hits++;
        }
    }
    w = AppendFmt(w, txt + 0x4000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_vmfind.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] vmfind done hits=%lu\n", hits);
    ExFreePoolWithTag(txt, 'vmtx');
    ExFreePoolWithTag(buf, 'vmbf');
}

static VOID FindTeam(PEPROCESS proc, U64 arrVa, int wantTeam);
static VOID FindLocal(PEPROCESS proc, U64 arrVa);
/* ================= 进程内代码注入 ================= */

static int HexNibInj(CHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static VOID LogPeb(PEPROCESS proc)
{
    PVOID peb = PsGetProcessPeb(proc);
    KF("[inject] peb=0x%llX\n", (U64)(ULONG_PTR)peb);
}

typedef struct _MY_TBI {
    LONG  ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    LONG  Priority;
    LONG  BasePriority;
} MY_TBI;
#define MY_ThreadBasicInformation 0

/* ACG 兼容：分配 RW 写入 DLL 路径，把 LoadLibraryA 当线程入口 */
static VOID InjectViaLla(PEPROCESS proc, U64 lla, const UCHAR* s, ULONG n)
{
    UCHAR  buf[2048];
    ULONG  bl = 0, i = 0;
    KAPC_STATE apc;
    PVOID  base = NULL;
    PVOID  pbase = NULL;
    SIZE_T sz;
    HANDLE hThread = NULL;
    NTSTATUS stA = STATUS_UNSUCCESSFUL, stT = STATUS_UNSUCCESSFUL;

    if (lla < 0x10000) { K("[injlla] bad lla\n"); return; }

    while (i < n && bl < sizeof(buf) - 1) {
        CHAR c = (CHAR)s[i];
        int hi, lo;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
        hi = HexNibInj(c);
        if (hi < 0 || (i + 1) >= n) break;
        lo = HexNibInj((CHAR)s[i + 1]);
        if (lo < 0) break;
        buf[bl++] = (UCHAR)((hi << 4) | lo);
        i += 2;
    }
    if (bl == 0) { K("[injlla] empty path\n"); return; }
    buf[bl] = 0;

    KeStackAttachProcess(proc, &apc);
    sz = (SIZE_T)(((bl + 1 + 0xFFFu) & ~0xFFFu));
    pbase = NULL;
    stA = ZwAllocateVirtualMemory(ZwCurrentProcess(), &pbase, 0, &sz,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (NT_SUCCESS(stA) && pbase) {
        RtlCopyMemory(pbase, buf, bl + 1);
        stT = RtlCreateUserThread(ZwCurrentProcess(), NULL, FALSE, 0,
                                  NULL, NULL, (PVOID)(ULONG_PTR)lla, pbase,
                                  &hThread, NULL);
        if (!NT_SUCCESS(stT)) {
            ULONG stkRes = 0x100000, stkCommit = 0x1000;
            KF("[injlla] null-stack failed 0x%X, retry with explicit stack\n", (ULONG)stT);
            stT = RtlCreateUserThread(ZwCurrentProcess(), NULL, FALSE, 0,
                                      &stkRes, &stkCommit, (PVOID)(ULONG_PTR)lla, pbase,
                                      &hThread, NULL);
        }
    }
    KeUnstackDetachProcess(&apc);

    if (hThread) {
        LARGE_INTEGER d;
        MY_TBI tbi;
        ULONG rl = 0;
        NTSTATUS q;
        d.QuadPart = -8000000LL;   /* 800ms */
        KeDelayExecutionThread(KernelMode, FALSE, &d);
        RtlZeroMemory(&tbi, sizeof(tbi));
        q = ZwQueryInformationThread(hThread, MY_ThreadBasicInformation, &tbi, sizeof(tbi), &rl);
        KF("[injlla] thread q=0x%X exit=0x%X\n", (ULONG)q, (ULONG)tbi.ExitStatus);
        ZwClose(hThread);
    }
    KF("[injlla] len=%lu lla=0x%llX base=0x%llX stA=0x%X stT=0x%X\n",
       bl, lla, (U64)(ULONG_PTR)pbase, (ULONG)stA, (ULONG)stT);
}

/* ================= manual map (reflective DLL injection) ================= */
typedef struct _MMMOD { U64 base; WCHAR name[64]; } MMMOD;
static MMMOD g_mmmods[300];
static ULONG g_mmn = 0;

static BOOLEAN MMStrEqI(PCSTR a, PCSTR b)
{
    while (*a && *b) {
        CHAR ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return FALSE;
    }
    return *a == 0 && *b == 0;
}

static BOOLEAN MMWStrEqI(PWCH a, PCSTR b)
{
    while (*a && *b) {
        WCHAR ca = *a++;
        CHAR cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return FALSE;
    }
    return *a == 0 && *b == 0;
}

static VOID MMEnumModules(PEPROCESS proc)
{
    KAPC_STATE apc; PPEB peb; ULONG n = 0;
    KeStackAttachProcess(proc, &apc);
    peb = (PPEB)PsGetProcessPeb(proc);
    if (peb) {
        PVOID ldr = *(PVOID*)((PUCHAR)peb + 0x18);
        if (ldr) {
            LIST_ENTRY* head = (LIST_ENTRY*)((PUCHAR)ldr + 0x10);
            LIST_ENTRY* cur;
            for (cur = head->Flink; cur != head && cur && n < 300; cur = cur->Flink) {
                PUCHAR e = (PUCHAR)cur;
                USHORT len = *(USHORT*)(e + 0x58);
                PWCH buf = *(PWCH*)(e + 0x60);
                ULONG cl;
                if (!buf || !len) continue;
                cl = len / 2; if (cl > 63) cl = 63;
                { ULONG i; for (i = 0; i < cl; i++) g_mmmods[n].name[i] = buf[i]; }
                g_mmmods[n].name[cl] = 0;
                g_mmmods[n].base = *(U64*)(e + 0x30);
                n++;
            }
        }
    }
    KeUnstackDetachProcess(&apc);
    g_mmn = n;
}

static U64 MMModBase(PCSTR asciiName)
{
    ULONG i;
    for (i = 0; i < g_mmn; i++)
        if (MMWStrEqI(g_mmmods[i].name, asciiName)) return g_mmmods[i].base;
    return 0;
}

static U64 MMResolveExport(U64 modBase, PCSTR funcName, int depth)
{
    PUCHAR m = (PUCHAR)(ULONG_PTR)modBase;
    LONG pe; PUCHAR opt; ULONG expRva, expSz, numNames, funcs, names, ords;
    if (!modBase) return 0;
    pe = *(LONG*)(m + 0x3C);
    opt = m + pe + 24;
    expRva = *(ULONG*)(opt + 112 + 0);
    expSz = *(ULONG*)(opt + 112 + 4);
    if (!expRva) return 0;
    numNames = *(ULONG*)(m + expRva + 0x18);
    funcs = *(ULONG*)(m + expRva + 0x1C);
    names = *(ULONG*)(m + expRva + 0x20);
    ords = *(ULONG*)(m + expRva + 0x24);
    {
        ULONG i;
        for (i = 0; i < numNames; i++) {
            ULONG nRva = *(ULONG*)(m + names + i * 4);
            PCSTR nm = (PCSTR)(m + nRva);
            if (!MMStrEqI(nm, funcName)) continue;
            {
                USHORT o = *(USHORT*)(m + ords + i * 2);
                ULONG fRva = *(ULONG*)(m + funcs + o * 4);
                if (!fRva) return 0;
                if (fRva >= expRva && fRva < expRva + expSz) {
                    PCSTR fwd = (PCSTR)(m + fRva);
                    CHAR dll[64]; ULONG k = 0, k0;
                    while (fwd[k] && fwd[k] != '.' && k < 63) { dll[k] = fwd[k]; k++; }
                    k0 = k;
                    dll[k] = 0;
                    {
                        BOOLEAN hasDot = FALSE; ULONG j;
                        for (j = 0; j < k0; j++) if (dll[j] == '.') hasDot = TRUE;
                        if (!hasDot && k0 < 60) {
                            dll[k0++] = '.'; dll[k0++] = 'd'; dll[k0++] = 'l'; dll[k0++] = 'l'; dll[k0] = 0;
                        }
                    }
                    if (depth > 4) return 0;
                    {
                        U64 sub = MMModBase(dll);
                        if (!sub) sub = MMModBase("KERNELBASE.dll");
                        if (!sub) sub = MMModBase("ntdll.dll");
                        if (!sub) { KF("[mmap] fwd module missing %s\\n", dll); return 0; }
                        return MMResolveExport(sub, fwd[k] == '.' ? fwd + k + 1 : fwd + k, depth + 1);
                    }
                }
                return modBase + fRva;
            }
        }
    }
    return 0;
}

static ULONG MMStub(PUCHAR out, U64 cbVA, U64 entryVA, U64 markerVA)
{
    ULONG c = 0, loopStart = 0, jzAt = 0, ebAt;
    out[c++] = 0x53;                      /* push rbx */
    out[c++] = 0x56;                      /* push rsi */
    out[c++] = 0x57;                      /* push rdi */
    out[c++] = 0x41; out[c++] = 0x54;     /* push r12 */
    out[c++] = 0x48; out[c++] = 0x83; out[c++] = 0xEC; out[c++] = 0x28; /* sub rsp,0x28 */
    out[c++] = 0x48; out[c++] = 0x89; out[c++] = 0xCB; /* mov rbx,rcx */
    if (markerVA) {
        out[c++] = 0x48; out[c++] = 0xB8; *(U64*)(out + c) = markerVA; c += 8;
        out[c++] = 0xC6; out[c++] = 0x00; out[c++] = 0x77;   /* mov byte [rax],0x77 */
    }
    if (cbVA) {
        out[c++] = 0x48; out[c++] = 0xBE; *(U64*)(out + c) = cbVA; c += 8; /* mov rsi,imm64 */
        loopStart = c;
        out[c++] = 0x48; out[c++] = 0x8B; out[c++] = 0x06;   /* mov rax,[rsi] */
        out[c++] = 0x48; out[c++] = 0x85; out[c++] = 0xC0;   /* test rax,rax */
        out[c++] = 0x0F; out[c++] = 0x84; jzAt = c; c += 4;   /* jz done */
        out[c++] = 0x48; out[c++] = 0x89; out[c++] = 0xD9;   /* mov rcx,rbx */
        out[c++] = 0xBA; *(ULONG*)(out + c) = 1; c += 4;      /* mov edx,1 */
        out[c++] = 0x45; out[c++] = 0x31; out[c++] = 0xC0;   /* xor r8d,r8d */
        out[c++] = 0xFF; out[c++] = 0xD0;                     /* call rax */
        out[c++] = 0x48; out[c++] = 0x83; out[c++] = 0xC6; out[c++] = 0x08; /* add rsi,8 */
        ebAt = c; out[c++] = 0xEB; out[c++] = 0;
        out[ebAt + 1] = (UCHAR)(loopStart - (ebAt + 2));
        *(ULONG*)(out + jzAt) = (ULONG)(c - (jzAt + 4));
    }
    out[c++] = 0x48; out[c++] = 0x89; out[c++] = 0xD9;   /* mov rcx,rbx */
    out[c++] = 0xBA; *(ULONG*)(out + c) = 1; c += 4;      /* mov edx,1 */
    out[c++] = 0x45; out[c++] = 0x31; out[c++] = 0xC0;   /* xor r8d,r8d */
    out[c++] = 0x48; out[c++] = 0xB8; *(U64*)(out + c) = entryVA; c += 8; /* mov rax,entry */
    out[c++] = 0x48; out[c++] = 0x83; out[c++] = 0xC4; out[c++] = 0x28; /* add rsp,0x28 */
    out[c++] = 0x41; out[c++] = 0x5C;   /* pop r12 */
    out[c++] = 0x5F;                    /* pop rdi */
    out[c++] = 0x5E;                    /* pop rsi */
    out[c++] = 0x5B;                    /* pop rbx */
    out[c++] = 0xFF; out[c++] = 0xE0;   /* jmp rax */
    return c;
}

static VOID ManualMapDll(PEPROCESS proc, const UCHAR* s, ULONG n)
{
    CHAR path[512]; ULONG pl = 0;
    WCHAR wpath[600];
    PVOID fbuf = NULL; ULONG flen = 0;
    U64 pbase = 0, mpage = 0;
    HANDLE mmThread = NULL;
    UCHAR *b;
    LONG pe; USHORT nsec, optsz; PUCHAR opt;
    ULONG sizeImage, sizeHdr, entryRva, secOff, i;
    U64 imageBase;

    /* decode hex path */
    {
        ULONG k = 0;
        while (k < n && pl < sizeof(path) - 1) {
            CHAR ch = (CHAR)s[k];
            int hi, lo;
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') { k++; continue; }
            hi = HexNibInj(ch);
            if (hi < 0 || k + 1 >= n) break;
            lo = HexNibInj((CHAR)s[k + 1]);
            if (lo < 0) break;
            path[pl++] = (CHAR)((hi << 4) | lo);
            k += 2;
        }
    }
    path[pl] = 0;
    if (!pl) { K("[mmap] empty path\n"); return; }
    wpath[0] = '\\'; wpath[1] = '?'; wpath[2] = '?'; wpath[3] = '\\';
    for (i = 0; i <= pl; i++) wpath[4 + i] = (WCHAR)path[i];

    fbuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 4 * 1024 * 1024, 'mmpa');
    if (!fbuf) { K("[mmap] alloc fail\n"); return; }
    {
        NTSTATUS st = ReadFileAllPath(wpath, fbuf, 4 * 1024 * 1024, &flen);
        if (!NT_SUCCESS(st) || flen < 0x1000) {
            KF("[mmap] read fail st=0x%X len=%lu\n", (ULONG)st, flen);
            ExFreePoolWithTag(fbuf, 'mmpa');
            return;
        }
    }
    b = (UCHAR*)fbuf;
    if (*(USHORT*)b != 0x5A4D) { K("[mmap] bad MZ\n"); ExFreePoolWithTag(fbuf, 'mmpa'); return; }
    pe = *(LONG*)(b + 0x3C);
    if (pe <= 0 || pe + 0x100 > (LONG)flen || *(ULONG*)(b + pe) != 0x00004550) { K("[mmap] bad PE\n"); ExFreePoolWithTag(fbuf, 'mmpa'); return; }
    nsec = *(USHORT*)(b + pe + 6);
    optsz = *(USHORT*)(b + pe + 20);
    opt = b + pe + 24;
    if (*(USHORT*)opt != 0x20B) { K("[mmap] not PE32+\n"); ExFreePoolWithTag(fbuf, 'mmpa'); return; }
    entryRva = *(ULONG*)(opt + 16);
    imageBase = *(U64*)(opt + 24);
    sizeImage = *(ULONG*)(opt + 56);
    sizeHdr = *(ULONG*)(opt + 60);
    if (!sizeImage || sizeImage > 64 * 1024 * 1024 || entryRva >= sizeImage) { K("[mmap] bad size\n"); ExFreePoolWithTag(fbuf, 'mmpa'); return; }
    secOff = pe + 24 + optsz;
    KF("[mmap] file=%lu sizeImage=0x%X sections=%lu entry=0x%X\n", flen, sizeImage, nsec, entryRva);

    MMEnumModules(proc);
    KF("[mmap] modules enumerated=%lu\n", g_mmn);

    {
        KAPC_STATE apc; NTSTATUS st; SIZE_T sz = sizeImage;
        KeStackAttachProcess(proc, &apc);
        st = ZwAllocateVirtualMemory(ZwCurrentProcess(), (PVOID*)&pbase, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(st) || !pbase) {
            KeUnstackDetachProcess(&apc);
            KF("[mmap] alloc target fail st=0x%X\n", (ULONG)st);
            ExFreePoolWithTag(fbuf, 'mmpa');
            return;
        }
        KF("[mmap] mapped at 0x%llX size=0x%llX\n", pbase, (U64)sz);
        RtlCopyMemory((PVOID)pbase, b, sizeHdr);
        for (i = 0; i < nsec; i++) {
            PUCHAR sh = b + secOff + i * 40;
            ULONG vs = *(ULONG*)(sh + 8), va = *(ULONG*)(sh + 12);
            ULONG rs = *(ULONG*)(sh + 16), pr = *(ULONG*)(sh + 20);
            ULONG csz = rs;
            if (vs && csz > vs) csz = vs;
            if (csz && pr && (va + csz) <= sizeImage)
                RtlCopyMemory((PUCHAR)pbase + va, b + pr, csz);
        }
        /* relocs */
        {
            ULONG relRva = *(ULONG*)(opt + 112 + 5 * 8);
            ULONG relSz = *(ULONG*)(opt + 112 + 5 * 8 + 4);
            U64 delta = pbase - imageBase;
            if (relRva && delta) {
                PUCHAR r = (PUCHAR)pbase + relRva;
                PUCHAR rend = r + relSz;
                while (r + 8 <= rend) {
                    ULONG pageRva = *(ULONG*)r, blk = *(ULONG*)(r + 4);
                    ULONG j, cnt;
                    if (!blk || r + blk > rend) break;
                    cnt = (blk - 8) / 2;
                    for (j = 0; j < cnt; j++) {
                        USHORT e = *(USHORT*)(r + 8 + j * 2);
                        ULONG type = e >> 12, off = e & 0xFFF;
                        if (type == 10) {
                            U64* p = (U64*)((PUCHAR)pbase + pageRva + off);
                            *p += delta;
                        } else if (type == 3) {
                            ULONG* p = (ULONG*)((PUCHAR)pbase + pageRva + off);
                            *p += (ULONG)delta;
                        }
                    }
                    r += blk;
                }
            }
        }
        /* imports */
        {
            ULONG impRva = *(ULONG*)(opt + 112 + 1 * 8);
            if (impRva) {
                PUCHAR imp = (PUCHAR)pbase + impRva;
                for (;;) {
                    ULONG oft = *(ULONG*)(imp + 0);
                    ULONG nameRva = *(ULONG*)(imp + 12);
                    ULONG ft = *(ULONG*)(imp + 16);
                    if (!nameRva && !ft) break;
                    {
                        PCSTR dllname = (PCSTR)((PUCHAR)pbase + nameRva);
                        U64 mb = MMModBase(dllname);
                        if (!mb) KF("[mmap] import module missing %s\n", dllname);
                        else {
                            PUCHAR th = (PUCHAR)pbase + (oft ? oft : ft);
                            ULONG idx;
                            for (idx = 0; ; idx++) {
                                U64 tv = *(U64*)(th + idx * 8);
                                U64 resolved = 0;
                                if (!tv) break;
                                if (tv & 0x8000000000000000ULL) {
                                    resolved = 0;
                                } else {
                                    PCSTR fn = (PCSTR)((PUCHAR)pbase + (ULONG)tv + 2);
                                    resolved = MMResolveExport(mb, fn, 0);
                                    if (!resolved) KF("[mmap] unresolved %s!%s\n", dllname, fn);
                                }
                                if (resolved) *(U64*)((PUCHAR)pbase + ft + idx * 8) = resolved;
                            }
                        }
                    }
                    imp += 20;
                }
            }
        }
        /* protect RWX */
        {
            PVOID pb = (PVOID)pbase; SIZE_T psz = sizeImage; ULONG oldp = 0;
            ZwProtectVirtualMemory(ZwCurrentProcess(), &pb, &psz, PAGE_EXECUTE_READWRITE, &oldp);
        }
        /* tls callbacks VA (after reloc) */
        {
            ULONG tlsRva = *(ULONG*)(opt + 112 + 9 * 8);
            U64 cbVA = 0;
            if (tlsRva) cbVA = *(U64*)((PUCHAR)pbase + tlsRva + 24);
            {
                UCHAR stub[192]; ULONG slen;
                PVOID spage = NULL; SIZE_T ssz = 0x1000;
                PVOID mp = NULL; SIZE_T msz = 0x1000;
                ZwAllocateVirtualMemory(ZwCurrentProcess(), &mp, 0, &msz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                mpage = (U64)mp;
                if (mp) *(volatile UCHAR*)mp = 0;
                slen = MMStub(stub, cbVA, pbase + entryRva, mpage);
                {
                    NTSTATUS st2 = ZwAllocateVirtualMemory(ZwCurrentProcess(), &spage, 0, &ssz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                    if (NT_SUCCESS(st2) && spage) {
                        RtlCopyMemory(spage, stub, slen);
                        st2 = RtlCreateUserThread(ZwCurrentProcess(), NULL, FALSE, 0, NULL, NULL, spage, (PVOID)pbase, &mmThread, NULL);
                        KF("[mmap] stub=%p tls=0x%llX stThr=0x%X\n", spage, cbVA, (ULONG)st2);
                    } else KF("[mmap] stub alloc fail 0x%X\n", (ULONG)st2);
                }
            }
        }
        KeUnstackDetachProcess(&apc);
    }
    if (mmThread) {
        LARGE_INTEGER d; MY_TBI tbi; ULONG rl = 0; NTSTATUS q;
        d.QuadPart = -15000000LL;   /* 1.5s */
        KeDelayExecutionThread(KernelMode, FALSE, &d);
        RtlZeroMemory(&tbi, sizeof(tbi));
        q = ZwQueryInformationThread(mmThread, MY_ThreadBasicInformation, &tbi, sizeof(tbi), &rl);
        KF("[mmap] thread q=0x%X exit=0x%X\n", (ULONG)q, (ULONG)tbi.ExitStatus);
    } else K("[mmap] thread null\n");
    if (mpage) {
        KAPC_STATE a2;
        KeStackAttachProcess(proc, &a2);
        KF("[mmap] marker=0x%02X at 0x%llX\n", *(volatile UCHAR*)mpage, mpage);
        KeUnstackDetachProcess(&a2);
    }
    ExFreePoolWithTag(fbuf, 'mmpa');
    K("[mmap] done\n");
}

static VOID GlowSearch(PEPROCESS proc, U64 modBase);
static VOID ModInfo(PEPROCESS proc, U64 modBase);
static VOID RowSet(PEPROCESS proc, U64 globalVa, ULONG row, ULONG fieldOff, const UCHAR* hex, ULONG hexLen);
static VOID RowGet(PEPROCESS proc, U64 globalVa, ULONG row, ULONG fieldOff, ULONG len);
static VOID ModBaseCmp(PEPROCESS proc);
static VOID LocDump(PEPROCESS proc, U64 modBase);
static VOID HpTest(PEPROCESS proc, U64 ent);
static VOID XrefScan(PEPROCESS proc, U64 base, ULONG size, U64 value);
static VOID FindDict(PEPROCESS proc, U64 base, ULONG size, U64* vals, ULONG nvals);
static VOID GlowFields(PEPROCESS proc, U64 ent);
static VOID BoneScan(PEPROCESS proc, U64 ent);
static VOID VmFind(PEPROCESS proc, U64 modBase);
static VOID BoneDump(PEPROCESS proc, U64 base, ULONG stride, ULONG idx);
static BOOLEAN BoneChainSig(PEPROCESS proc, U64 base, ULONG stride, float* headOut, float* originOut);
static BOOLEAN ParseIOpt(const UCHAR** pp, const UCHAR* end, int* out);
static BOOLEAN ParseUOpt(const UCHAR** pp, const UCHAR* end, ULONG* out);
static U64 ParseHexU64(const UCHAR** pq, const UCHAR* end);
static U64 ParseNumU64(const UCHAR** pq, const UCHAR* end);
static BOOLEAN GlowRowAddr(PEPROCESS proc, U64 globalVa, ULONG row, U64* entry);
static VOID GlowSetupRow(PEPROCESS proc, U64 globalVa, ULONG row,
                         float r, float g, float b, ULONG flags, ULONG vis);
static VOID GlowDumpRow(PEPROCESS proc, U64 globalVa, ULONG row);
static VOID GlowFindFree(PEPROCESS proc, U64 globalVa);
static VOID GlowCloneRow(PEPROCESS proc, U64 globalVa, ULONG src, ULONG dst);
static VOID HeapValueScan(PEPROCESS proc, float tx, float ty, float tz, float rad);
static NTSTATUS MemRead(PEPROCESS proc, U64 va, PVOID dst, SIZE_T len);
static BOOLEAN ReadEntPos(PEPROCESS proc, U64 inst, float* out);
static VOID LootScan(PEPROCESS proc, U64 arrVa);
static VOID ArrScan(PEPROCESS proc, ULONG stride, ULONG minCount);
static VOID WriteVa(PEPROCESS proc, UCHAR* p, UCHAR* le);

/* ---------------- glow keepalive (path 1: entity selector) ----------------
 * +0x294 selector / +0x295 contexts[0] / +0x29D focusedMask ? tick ??
 * +0x2A8 parity ???"????"???????? tick ??
 */
static U64   g_glowEnt = 0;
static ULONG g_glowRow = 0;
static ULONG g_glowOn  = 0;

static VOID GlowParity(PEPROCESS proc)
{
    ULONG pv;
    if (!g_glowEnt || !proc) return;
    /* ??? m_highlightFadeParity = 0x2B4??? 0x2A8? */
    if (NT_SUCCESS(MemRead(proc, g_glowEnt + 0x2B4, &pv, 4))) {
        pv ^= 1;
        MemWrite(proc, g_glowEnt + 0x2B4, &pv, 4);
    }
}

static VOID GlowTick(PEPROCESS proc)
{
    UCHAR b;
    if (!g_glowOn || !g_glowEnt || !proc) return;
    /* ???????????????????? [DT_HighlightSettings]?:
     *   m_highlightGenericContexts  0x2A0  (4 x uint8, ????? slot ????)
     *   m_highlightFocused          0x2A8  (uint32 ???, bit0 = slot0)
     *   m_highlightFadeDuration     0x2AC  (float, ??? 0 ??????)
     *   m_highlightFadeParity       0x2B4  (uint32 ????)
     */
    ULONG one = 1;
    float fd  = 1.0f;
    b = (UCHAR)(g_glowRow & 0xFF);
    MemWrite(proc, g_glowEnt + 0x2A0, &b, 1);      /* contexts[0] = ??? */
    MemWrite(proc, g_glowEnt + 0x2A8, &one, 4);    /* focused bit0 */
    MemWrite(proc, g_glowEnt + 0x2AC, &fd, 4);     /* fadeDuration = 1.0 */
}


/* hv <x> <y> <z> <radius> : ?? RW private ????????????????
 * ??????? sc_hits.txt????????? */
static float ParseF(const UCHAR** pp, const UCHAR* le)
{
    const UCHAR* q = *pp; float v = 0; BOOLEAN neg = FALSE; float frac = 0; int div = 1;
    while (q < le && *q == ' ') q++;
    if (q < le && *q == '-') { neg = TRUE; q++; }
    while (q < le && *q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; }
    if (q < le && *q == '.') { q++; while (q < le && *q >= '0' && *q <= '9') { frac = frac*10 + (*q-'0'); div *= 10; q++; } }
    v += frac / div;
    *pp = q;
    return neg ? -v : v;
}

static VOID HeapValueScan(PEPROCESS proc, float tx, float ty, float tz, float rad)
{
    KAPC_STATE apc;
    U64 addr = 0x10000;
    ULONG hits = 0;
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'hvSC');
    CHAR*  out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'hvOT');
    CHAR*  w;
    float r2 = rad * rad;
    if (!buf || !out) { if(buf) ExFreePoolWithTag(buf,'hvSC'); if(out) ExFreePoolWithTag(out,'hvOT'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x8000, "target=(%ld,%ld,%ld) r=%ld  [values x100]\n", (long)(tx*100),(long)(ty*100),(long)(tz*100),(long)(rad*100));

    while (addr < 0x00007FFFFFFF0000ULL && hits < 128) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04 && m.Type == 0x20000 && sz >= 0x10000) {
            off = 0;
            while (off < sz && hits < 128) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 12) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    for (i = 0; i + 12 <= chunk; i += 4) {
                        float* f = (float*)(buf + i);
                        float dx = f[0] - tx, dy = f[1] - ty, dz = f[2] - tz;
                        if (dx*dx + dy*dy + dz*dz < r2) {
                            w = AppendFmt(w, out + 0x8000, "0x%llX\n", base + off + i);
                            if (++hits >= 128) break;
                        }
                    }
                }
                off += chunk;
            }
        }
        if (sz) addr = base + sz; else addr += 0x10000;
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_hits.txt", out, (ULONG)(w - out) + 1);
    ExFreePoolWithTag(buf, 'hvSC');
    ExFreePoolWithTag(out, 'hvOT');
    KF("[mdump] hv done hits=%lu\n", hits);
}


/* loot : ???????? m_iSignifierName(0x478, char*) ?????
 * ?? "prop_survival"???/???? "prop_death_box"?????
 * ???? + ??? sc_loot.txt??????? */
static VOID LootScan(PEPROCESS proc, U64 arrVa)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'lotB');
    CHAR*  out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'lotO');
    CHAR*  w;
    ULONG off, n = 0;
    if (!buf || !out) { if(buf) ExFreePoolWithTag(buf,'lotB'); if(out) ExFreePoolWithTag(out,'lotO'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x8000, "# addr sig pos(x100,y100,z100) ok csInt guid survProp lastVisible(x100)\n");

    for (off = 0; off < 0x200000 && n < 200; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000 && n < 200; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 sp = 0;
            CHAR nm[32];
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x478, &sp, 8)) || !sp) continue;
            if (sp < 0x10000 || (sp >> 47)) continue;
            RtlZeroMemory(nm, sizeof(nm));
            if (!NT_SUCCESS(MemRead(proc, sp, nm, 31))) continue;
            if (!nm[0]) continue;
            if (!((nm[0]=='p') && (nm[1]=='r') && (nm[2]=='o') && (nm[3]=='p'))) continue;
            if (strncmp(nm, "prop_survival", 13) && strncmp(nm, "prop_death_box", 14)) continue;
            {
                float pv[3] = { 0.0f, 0.0f, 0.0f };
                BOOLEAN posOk;
                int csInt = 0;
                ULONG guid = 0;
                float vis = 0.0f;
                ULONG survProp = 0;

                posOk = ReadEntPos(proc, inst, pv);      /* 尊重 possel 设置 */
                MemRead(proc, inst + 0x15D4, &csInt, 4);       /* m_customScriptInt */
                MemRead(proc, inst + 0x0D44, &guid, 4);        /* m_itemFlavorGUID */
                MemRead(proc, inst + 0x15D8, &survProp, 4);    /* m_survivalProperty */
                MemRead(proc, inst + 0x1A6C, &vis, 4);         /* lastVisibleTime */

                w = AppendFmt(w, out + 0x8000,
                    "0x%llX %-20s pos=(%ld,%ld,%ld) ok=%d csInt=%d guid=0x%08X prop=0x%X vis=%ld\n",
                    inst, nm,
                    (long)(pv[0]*100), (long)(pv[1]*100), (long)(pv[2]*100),
                    posOk ? 1 : 0, csInt, guid, survProp, (long)(vis*100));
                n++;
            }
        }
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_loot.txt", out, (ULONG)(w - out) + 1);
    ExFreePoolWithTag(buf, 'lotB');
    ExFreePoolWithTag(out, 'lotO');
    KF("[mdump] loot done n=%lu\n", n);
}


/* glowcolor <row> <r> <g> <b>
 * ?? HighlightSettings ????? RGB?float?0..1?
 * row ?? = *(module + 0x72BE6C0) + row * 0x34
 *            +0x04 R, +0x08 G, +0x0C B
 */
static VOID GlowColorRow(PEPROCESS proc, U64 globalVa, ULONG row, float r, float g, float b)
{
    U64 tbl = 0, entry;
    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) {
        K("[mdump] glowcolor: table ptr null\n");
        return;
    }
    entry = tbl + (U64)row * 0x34ULL;
    MemWrite(proc, entry + 0x04, &r, 4);
    MemWrite(proc, entry + 0x08, &g, 4);
    MemWrite(proc, entry + 0x0C, &b, 4);
    KF("[mdump] glowcolor row=%lu rgb=(%ld,%ld,%ld) entry=0x%llX [x100]\n", row, (long)(r*100),(long)(g*100),(long)(b*100), entry);
}


/* ---------------- arrscan: ?????? ----------------
 * ?????"?? N ????????????????????"???
 * ?????ItemManager ? ItemObject ???loot ???????
 *
 * arrscan <stride> <minCount>
 */
static BOOLEAN EntryHasWorldCoord(PUCHAR e, ULONG len)
{
    ULONG i;
    for (i = 0; i + 12 <= len; i += 4) {
        float* f = (float*)(e + i);
        float ax = f[0] < 0 ? -f[0] : f[0];
        float ay = f[1] < 0 ? -f[1] : f[1];
        float z  = f[2];
        if (ax > 100.0f && ax < 20000.0f &&
            ay < 20000.0f &&
            z  > -500.0f && z < 3000.0f)
            return TRUE;
    }
    return FALSE;
}

static VOID ArrScan(PEPROCESS proc, ULONG stride, ULONG minCount)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'arrB');
    CHAR*  out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'arrO');
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG cands = 0;
    KAPC_STATE apc;

    if (!buf || !out) { if(buf) ExFreePoolWithTag(buf,'arrB'); if(out) ExFreePoolWithTag(out,'arrO'); return; }
    if (stride < 0x10 || stride > 0x200) stride = 0x40;
    if (minCount < 3) minCount = 8;

    RtlZeroMemory(out, 0x4000); w = out;
    w = AppendFmt(w, out + 0x4000, "# arrscan stride=0x%X minCount=%lu\n# base run entryCount hintOffset\n", stride, minCount);

    while (addr < 0x00007FFFFFFF0000ULL && cands < 40) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        ULONG run = 0; U64 runBase = 0;
        ULONG lastHint = 0;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04 && m.Type == 0x20000 && sz >= 0x10000) {
            U64 limit = sz > 0x1000000ULL ? 0x1000000ULL : sz;   /* ?????? 16MB */
            off = 0;
            while (off + stride <= limit && cands < 40) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG k;
                if (off + chunk > limit) chunk = (ULONG)(limit - off);
                if (chunk < stride) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    for (k = 0; k + stride <= chunk; k += stride) {
                        if (EntryHasWorldCoord(buf + k, stride)) {
                            if (run == 0) { runBase = base + off + k; lastHint = k; }
                            run++;
                        } else {
                            if (run >= minCount) {
                                w = AppendFmt(w, out + 0x4000, "0x%llX %lu %lu 0x0\n", runBase, run, run);
                                cands++;
                                if (cands >= 40) break;
                            }
                            run = 0;
                        }
                    }
                }
                if (cands >= 40) break;
                off += chunk;
            }
            if (run >= minCount && cands < 40) {
                w = AppendFmt(w, out + 0x4000, "0x%llX %lu %lu 0x0\n", runBase, run, run);
                cands++;
            }
        }
        if (sz) addr = base + sz; else addr += 0x10000;
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_arr.txt", out, (ULONG)(w - out) + 1);
    ExFreePoolWithTag(buf, 'arrB');
    ExFreePoolWithTag(out, 'arrO');
    KF("[mdump] arrscan done stride=0x%X cands=%lu\n", stride, cands);
}


/* ===== 代际让位：新实例声明代号，旧实例自动退出工作循环 ===== */
static BOOLEAN StillOwner(void)
{
    CHAR b[32];
    ULONG len = 0, v = 0, i;
    if (!NT_SUCCESS(ReadFileAllPath(GEN_FILE, b, sizeof(b) - 1, &len)) || len == 0) return TRUE;
    b[len] = 0;
    for (i = 0; i < len; i++) {
        if (b[i] >= '0' && b[i] <= '9') v = v * 10 + (ULONG)(b[i] - '0');
        else break;
    }
    if (v == 0) return TRUE;
    return (v == BUILD_GEN);
}

static VOID DeclareGen(void)
{
    CHAR b[16], t[12];
    ULONG i = 0, v = BUILD_GEN;
    int n = 0;
    if (v == 0) t[n++] = '0';
    while (v) { t[n++] = (CHAR)('0' + (v % 10)); v /= 10; }
    while (n) b[i++] = t[--n];
    b[i++] = '\n';
    WriteFileAt(GEN_FILE, b, i);
    KF("[mdump] gen=%lu declared\n", BUILD_GEN);
}

static VOID ServeRequests(PEPROCESS proc, U64* modData, ULONG* modSz, ULONG modN)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, DUMP_CHUNK, 'snap');
    KF("[mdump] req buf=%p\n", buf);
    UCHAR* req = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'reqS');
    ULONG n = 0;
    if (!buf || !req) { if(buf) ExFreePoolWithTag(buf,'snap'); if(req) ExFreePoolWithTag(req,'reqS'); return; }
    K("[mdump] serving requests\n");
    DeclareGen();
    static ULONG hb = 0;
    ULONG genTick = 0;

    for (;;) {
        /* 每 64 轮检查一次是否已被新实例取代 */
        if ((++genTick & 63) == 0) {
            if (!StillOwner()) {
                K("[mdump] superseded by newer build, worker exit\n");
                return;
            }
        }
        /* sync target process each iteration (g_espProc changes on reattach) */
        if (g_espProc && g_espProc != proc) { proc = g_espProc; KF("[mdump] req proc sync 0x%llX\n", (U64)(ULONG_PTR)proc); }
        if (!TGT_ALIVE()) { SleepMs(500); continue; }
        if (FilePresent(REQ_FILE)) {
            ULONG len = 0;
            ULONG k;
            /* 热路径日志已禁用 */
            if (NT_SUCCESS(ReadAndDropRequest(req, 0x0FF0, &len))) {
                /* 热路径日志已禁用 */
                UCHAR* p = req; UCHAR* end = req + len;
                n++;
                while (p < end) {
                    UCHAR* le = p;
                    while (le < end && *le != '\r' && *le != '\n') le++;
                    if (le > p) {
                        if ((p[0] == 'g' || p[0] == 'G') && (p[1] == 'l' || p[1] == 'L') && (p[2] == 'o' || p[2] == 'O') && (p[3] == 'w' || p[3] == 'W') && (p[4] == 'a' || p[4] == 'A') && !(p[5] == 'u' || p[5] == 'U')) {
                            const UCHAR* qg = p + 5;
                            ULONG on = 0, rw = 0; BOOLEAN s1 = FALSE, s2 = FALSE;
                            while (qg < le && *qg == ' ') qg++;
                            while (qg < le) { UCHAR c = *qg;
                                if (c >= '0' && c <= '9') { on = on * 10 + (c - '0'); s1 = TRUE; }
                                else break; qg++; }
                            while (qg < le && *qg == ' ') qg++;
                            while (qg < le) { UCHAR c = *qg;
                                if (c >= '0' && c <= '9') { rw = rw * 10 + (c - '0'); s2 = TRUE; }
                                else break; qg++; }
                            if (s1) { g_autoGlow = on ? 1 : 0; g_glowCacheN = 0; }
                            if (s2 && rw < 256) { g_autoRow = rw; g_glowCacheN = 0; }
                            {
                                float cr = ParseF(&qg, le), cg = ParseF(&qg, le), cb = ParseF(&qg, le);
                                if (cr >= 0.0f && cg >= 0.0f && cb >= 0.0f) {
                                    g_autoR = cr; g_autoG = cg; g_autoB = cb;
                                }
                            }
                            KF("[mdump] glowauto on=%lu row=%lu rgb=(%ld,%ld,%ld) [x100]\n",
                               g_autoGlow, g_autoRow,
                               (long)(g_autoR*100),(long)(g_autoG*100),(long)(g_autoB*100));
                        }
                        else if ((p[0] == 'v' || p[0] == 'V') && (p[1] == 't' || p[1] == 'T') && p[2] == '2') {
                            const UCHAR* qv = p + 3;
                            U64 vv = 0; BOOLEAN sv = FALSE;
                            while (qv < le && *qv == ' ') qv++;
                            if (qv + 1 < le && qv[0] == '0' && (qv[1] == 'x' || qv[1] == 'X')) {
                                qv += 2;
                                while (qv < le) { UCHAR c = *qv; ULONG d;
                                    if (c >= '0' && c <= '9') d = c - '0';
                                    else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                    else break; vv = vv * 16 + d; qv++; sv = TRUE; }
                            }
                            if (sv) { g_vtExtra = vv; g_vtExtra2 = 0; g_vtManual = 1; KF("[mdump] vt2 set 0x%llX (manual)\n", vv); }
                            else K("[mdump] vt2: bad args\n");
                        }
                        else if ((p[0] == 'a' || p[0] == 'A') && (p[1] == 'r' || p[1] == 'R') && (p[2] == 'r' || p[2] == 'R')) {
                            const UCHAR* qa = p + 7;   /* "arrscan" = 7 chars */
                            ULONG st = 0, mn = 0; BOOLEAN s1 = FALSE, s2 = FALSE;
                            while (qa < le && *qa == ' ') qa++;
                            if (qa + 1 < le && qa[0] == '0' && (qa[1] == 'x' || qa[1] == 'X')) {
                                qa += 2;
                                while (qa < le) { UCHAR c = *qa; ULONG d;
                                    if (c >= '0' && c <= '9') d = c - '0';
                                    else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                    else break; st = st * 16 + d; qa++; s1 = TRUE; }
                            } else {
                                while (qa < le) { UCHAR c = *qa;
                                    if (c >= '0' && c <= '9') { st = st * 10 + (c - '0'); s1 = TRUE; }
                                    else break; qa++; }
                            }
                            while (qa < le && *qa == ' ') qa++;
                            while (qa < le) { UCHAR c = *qa;
                                if (c >= '0' && c <= '9') { mn = mn * 10 + (c - '0'); s2 = TRUE; }
                                else break; qa++; }
                            if (s1) {
                                KF("[mdump] arrscan start stride=0x%X min=%lu\n", st, mn ? mn : 8);
                                ArrScan(proc, st, mn ? mn : 8);
                            } else K("[mdump] arrscan: bad args\n");
                        }


                        else if (PrefixIs(p, le, "bonescan")) {
                            const UCHAR* qb = p + 8;
                            U64 ev = 0; BOOLEAN got = FALSE;
                            while (qb < le && *qb == ' ') qb++;
                            if (qb + 1 < le && qb[0] == '0' && (qb[1] == 'x' || qb[1] == 'X')) qb += 2;
                            while (qb < le) { UCHAR c = *qb; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; ev = ev * 16 + d; qb++; got = TRUE; }
                            if (got) { KF("[mdump] bonescan start ent=0x%llX\n", ev); BoneScan(proc, ev); }
                            else K("[mdump] bonescan: usage bonescan 0x<entity>\n");
                        }
                        else if (PrefixIs(p, le, "bonedump")) {
                            const UCHAR* qb = p + 8;
                            U64 bv = 0; ULONG sd = 0x30, ix = 0;
                            while (qb < le && *qb == ' ') qb++;
                            if (qb + 1 < le && qb[0] == '0' && (qb[1] == 'x' || qb[1] == 'X')) qb += 2;
                            while (qb < le) { UCHAR c = *qb; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; bv = bv * 16 + d; qb++; }
                            if (bv) {
                                ULONG t;
                                if (ParseUOpt(&qb, le, &t)) { sd = t; if (ParseUOpt(&qb, le, &ix)) { } }
                                if (sd != 0x30 && sd != 0x40) sd = 0x30;
                                BoneDump(proc, bv, sd, ix);
                            } else K("[mdump] bonedump: usage bonedump 0x<addr> [stride] [idx]\n");
                        }






                        else if (PrefixIs(p, le, "modbase")) {
                            ModBaseCmp(proc);
                        }
                        else if (PrefixIs(p, le, "possel")) {
                            const UCHAR* qp = p + 6;
                            ULONG v = 0;
                            if (ParseUOpt(&qp, le, &v)) {
                                if (v == 0) {
                                    g_posOff = 0;
                                    K("[mdump] possel=0 (恢复默认三级回退)\n");
                                } else if (v < 0x4000) {
                                    g_posOff = v;
                                    g_posHit[0] = 0; g_posHit[1] = 0;
                                    KF("[mdump] possel=0x%X (优先候选，失败回退)\n", v);
                                } else {
                                    K("[mdump] possel: 偏移超出范围 (需 < 0x4000)\n");
                                }
                            } else {
                                KF("[mdump] possel=0x%X  命中: posOff=%lu 回退=%lu\n",
                                   g_posOff, g_posHit[0], g_posHit[1]);
                            }
                        }
                        else if (PrefixIs(p, le, "locdump")) {
                            LocDump(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "locsel")) {
                            const UCHAR* ql = p + 6;
                            U64 v = 0; BOOLEAN got = FALSE;
                            while (ql < le && *ql == ' ') ql++;
                            if (ql + 1 < le && ql[0] == '0' && (ql[1] == 'x' || ql[1] == 'X')) ql += 2;
                            while (ql < le) { UCHAR c = *ql; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; v = v * 16 + d; ql++; got = TRUE; }
                            if (got && v < 0x2000000) {
                                g_localHandleRva = v;
                                KF("[mdump] localHandleRva=0x%llX\n", g_localHandleRva);
                            } else K("[mdump] locsel: usage locsel 0x<rva>\n");
                        }
                        else if (PrefixIs(p, le, "xref")) {
                            const UCHAR* qx = p + 4;
                            U64 bv = 0, vv = 0; ULONG sz = 0x10000;
                            BOOLEAN ok = FALSE;
                            while (qx < le && *qx == ' ') qx++;
                            if (qx + 1 < le && qx[0] == '0' && (qx[1] == 'x' || qx[1] == 'X')) qx += 2;
                            while (qx < le) { UCHAR c = *qx; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; bv = bv * 16 + d; qx++; }
                            { ULONG t; const UCHAR* qsp = qx; while (qsp < le && *qsp == ' ') qsp++; if (ParseUOpt(&qsp, le, &t) && t) { sz = t; qx = qsp; } }
                            while (qx < le && *qx == ' ') qx++;
                            if (qx + 1 < le && qx[0] == '0' && (qx[1] == 'x' || qx[1] == 'X')) qx += 2;
                            while (qx < le) { UCHAR c = *qx; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; vv = vv * 16 + d; qx++; ok = TRUE; }
                            (void)ok;
                            if (bv) XrefScan(proc, bv, sz, vv);
                            else K("[mdump] xref: usage xref 0x<base> <size> 0x<value>\n");
                        }
                        else if (PrefixIs(p, le, "finddict")) {
                            const UCHAR* qd = p + 8;
                            U64 vals[5]; ULONG n = 0;
                            ULONG i;
                            for (i = 0; i < 5; i++) vals[i] = 0;
                            while (qd < le && n < 5) {
                                while (qd < le && *qd == ' ') qd++;
                                if (qd >= le) break;
                                if (qd + 1 < le && qd[0] == '0' && (qd[1] == 'x' || qd[1] == 'X')) qd += 2;
                                { U64 v = 0; BOOLEAN got = FALSE;
                                  while (qd < le) { UCHAR c = *qd; U64 d;
                                      if (c >= '0' && c <= '9') d = c - '0';
                                      else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                      else break; v = v * 16 + d; qd++; got = TRUE; }
                                  if (got) vals[n++] = v; else break; }
                            }
                            if (n >= 2) FindDict(proc, vals[0], 0x20000, &vals[1], n - 1);
                            else K("[mdump] finddict: usage finddict 0x<playerVa> 0x<e1> 0x<e2> [0x<e3> ...]\n");
                        }
                        else if (PrefixIs(p, le, "hptest")) {
                            const UCHAR* qh = p + 6;
                            U64 ev = 0; BOOLEAN got = FALSE;
                            while (qh < le && *qh == ' ') qh++;
                            if (qh + 1 < le && qh[0] == '0' && (qh[1] == 'x' || qh[1] == 'X')) qh += 2;
                            while (qh < le) { UCHAR c = *qh; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; ev = ev * 16 + d; qh++; got = TRUE; }
                            if (got) HpTest(proc, ev);
                            else K("[mdump] hptest: usage hptest 0x<entity>\n");
                        }
                        else if (PrefixIs(p, le, "glowfields")) {
                            const UCHAR* qg = p + 10;
                            U64 ev = 0; BOOLEAN got = FALSE;
                            while (qg < le && *qg == ' ') qg++;
                            if (qg + 1 < le && qg[0] == '0' && (qg[1] == 'x' || qg[1] == 'X')) qg += 2;
                            while (qg < le) { UCHAR c = *qg; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; ev = ev * 16 + d; qg++; got = TRUE; }
                            if (got) GlowFields(proc, ev);
                            else K("[mdump] glowfields: usage glowfields 0x<entity>\n");
                        }
                        else if (PrefixIs(p, le, "glowteam")) {
                            const UCHAR* qgt = p + 8;
                            ULONG bits = 0, idx = 0;
                            if (ParseUOpt(&qgt, le, &idx) && ParseUOpt(&qgt, le, &bits)) {
                                g_teamIndex = idx; g_teamBits = bits;
                                KF("[mdump] glowteam index=%lu bits=0x%X\n", idx, bits);
                            } else K("[mdump] glowteam: usage glowteam <index> <bits>  (0 0 = 不限队伍)\n");
                        }




                        else if (PrefixIs(p, le, "setlocal")) {
                            const UCHAR* qs = p + 8;
                            ULONG idx = 0, ser = 0;
                            if (ParseUOpt(&qs, le, &idx) && ParseUOpt(&qs, le, &ser)) {
                                g_localIdx = idx; g_localSer = ser;
                                KF("[mdump] setlocal idx=%lu ser=%lu (handle=0x%lX)\n",
                                   idx, ser, (ULONG)((ser << 16) | (idx & 0xFFFF)));
                            } else K("[mdump] setlocal: usage setlocal <idx> <ser>\n");
                        }


                        else if (PrefixIs(p, le, "vt3") || PrefixIs(p, le, "vt4")) {
                            const UCHAR* qv = p + 3;
                            U64 v = 0; BOOLEAN got = FALSE;
                            while (qv < le && *qv == ' ') qv++;
                            if (qv + 1 < le && qv[0] == '0' && (qv[1] == 'x' || qv[1] == 'X')) qv += 2;
                            while (qv < le) { UCHAR c = *qv; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; v = v * 16 + d; qv++; got = TRUE; }
                            if (got) {
                                if (p[2] == '3') g_vtExtra3 = v; else g_vtExtra4 = v;
                                KF("[mdump] vt3=0x%llX vt4=0x%llX\n", g_vtExtra3, g_vtExtra4);
                            } else KF("[mdump] vt3=0x%llX vt4=0x%llX\\n", g_vtExtra3, g_vtExtra4);
                        }





                        else if (PrefixIs(p, le, "dumpblk")) {
                            const UCHAR* qd = p + 7;
                            U64 da = 0; ULONG dl = 0;
                            while (qd < le && *qd == ' ') qd++;
                            if (qd + 1 < le && qd[0] == '0' && (qd[1] == 'x' || qd[1] == 'X')) qd += 2;
                            while (qd < le) { UCHAR c = *qd; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; da = da * 16 + d; qd++; }
                            ParseUOpt(&qd, le, &dl);
                            if (da && dl) DumpBlk(proc, da, dl);
                            else K("[mdump] dumpblk: usage dumpblk 0x<addr> <len>\n");
                        }
                        else if (PrefixIs(p, le, "tabbase")) {
                            const UCHAR* qt = p + 7;
                            U64 tb = 0; BOOLEAN got = FALSE;
                            while (qt < le && *qt == ' ') qt++;
                            if (qt + 1 < le && qt[0] == '0' && (qt[1] == 'x' || qt[1] == 'X')) qt += 2;
                            while (qt < le) { UCHAR c = *qt; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; tb = tb * 16 + d; qt++; got = TRUE; }
                            if (got && tb) { g_tabBase = tb; KF("[mdump] tabbase=0x%llX\n", tb); }
                            else K("[mdump] tabbase: usage tabbase 0x<addr>\n");
                        }
                        else if (PrefixIs(p, le, "nearall")) {
                            const UCHAR* q = p + 7;
                            ULONG mm = 100;
                            while (q < le && *q == ' ') q++;
                            if (!ParseUOpt(&q, le, &mm) || mm < 1) mm = 100;
                            NearAll(proc, modBaseForNpc, mm);
                        }





                        else if (PrefixIs(p, le, "near")) {
                            const UCHAR* qn = p + 4;
                            ULONG nm = 150;
                            if (ParseUOpt(&qn, le, &nm) && nm >= 5 && nm <= 800)
                                NearList(proc, modBaseForNpc, nm);
                            else NearList(proc, modBaseForNpc, 150);
                        }
                        else if (PrefixIs(p, le, "findptrs")) {
                            const UCHAR* qf = p + 8;
                            U64 fv = 0;
                            while (qf < le && *qf == ' ') qf++;
                            if (qf + 1 < le && qf[0] == '0' && (qf[1] == 'x' || qf[1] == 'X')) qf += 2;
                            while (qf < le) { UCHAR c = *qf; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; fv = fv * 16 + d; qf++; }
                            if (fv) FindPtrs(proc, modBaseForNpc, fv);
                            else K("[mdump] findptrs: usage findptrs 0x<value64>\n");
                        }
                        else if (PrefixIs(p, le, "feed")) {
                            const UCHAR* qf2 = p + 4;
                            ULONG fv2 = 9;
                            if (ParseUOpt(&qf2, le, &fv2) && fv2 <= 1) {
                                g_feedOn = fv2;
                                KF("[mdump] feed=%lu (%s)\n", fv2, fv2 ? "写入 sc_feed.bin" : "已关闭");
                            } else K("[mdump] feed: usage feed 0|1\n");
                        }








                        else if (PrefixIs(p, le, "held")) {
                            HeldItem(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "grenaded")) {
                            /* 直接按距离测试：grenaded <水平距离u> [高度差u] */
                            const UCHAR* q = p + 8;
                            ULONG du = 0;
                            ULONG hu = 0;
                            while (q < le && *q == ' ') q++;
                            if (ParseUOpt(&q, le, &du) && du > 0) {
                                int hs = 0;
                                if (!ParseIOpt(&q, le, &hs)) hs = 0;
                                /* 直接传 int 转 float，避免 (ULONG)(-200) 溢出成 42 亿 */
                                GrenadeReport((float)du, (float)hs, 0);
                            } else K("[mdump] grenaded: usage grenaded <distU> [heightU] e.g. grenaded 1541\n");
                        }
                        else if (PrefixIs(p, le, "grenadecfg")) {
                            const UCHAR* q = p + 10;
                            ULONG v0 = 0, gg = 0, fu = 0;
                            while (q < le && *q == ' ') q++;
                            if (ParseUOpt(&q, le, &v0) && ParseUOpt(&q, le, &gg)) {
                                if (v0 >= 100 && v0 <= 5000) g_grenV0 = (float)v0;
                                if (gg >= 100 && gg <= 3000) g_grenG  = (float)gg;
                                if (ParseUOpt(&q, le, &fu) && fu >= 1 && fu <= 10)
                                    g_grenFuse = (float)fu;
                                KF("[mdump] grenadecfg v0=%s g=%s fuse=%s  maxRange=%s m\n",
                                   "", "", "", "");
                                {
                                    CHAR b1[20], b2[20], b3[20], b4[20];
                                    F2S(g_grenV0, 0, b1, sizeof(b1));
                                    F2S(g_grenG,  0, b2, sizeof(b2));
                                    F2S(g_grenFuse, 1, b3, sizeof(b3));
                                    F2S(g_grenV0*g_grenV0/g_grenG/GREN_U_PER_M, 1, b4, sizeof(b4));
                                    KF("[mdump] 生效: v0=%s g=%s fuse=%s 平地最大射程=%s m\n",
                                       b1, b2, b3, b4);
                                }
                            } else K("[mdump] grenadecfg: usage grenadecfg <v0> <g> [fuse]  例: grenadecfg 1315 785 3\n");
                        }
                        else if (PrefixIs(p, le, "grenade")) {
                            const UCHAR* q = p + 7;
                            ULONG ti = 0xFFFFFFFFu;
                            while (q < le && *q == ' ') q++;
                            if (q < le) ParseUOpt(&q, le, &ti);
                            GrenadeCalc(proc, modBaseForNpc, ti);
                        }
                        else if (PrefixIs(p, le, "rowcolor")) {
                            const UCHAR* q = p + 8;
                            ULONG rw = 999, cr = 999, cg = 999, cb = 999;
                            if (ParseUOpt(&q, le, &rw) && ParseUOpt(&q, le, &cr) &&
                                ParseUOpt(&q, le, &cg) && ParseUOpt(&q, le, &cb)) {
                                NTSTATUS st = SetRowStyle(proc, rw, cr, cg, cb, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0);
                                KF("[mdump] rowcolor row=%lu rgb=(%lu,%lu,%lu) status=0x%08X\n",
                                   rw, cr, cg, cb, (unsigned)st);
                            } else K("[mdump] rowcolor: usage rowcolor <row 0-127> <R> <G> <B>\n");
                        }
                        else if (PrefixIs(p, le, "lootcolor")) {
                            const UCHAR* q = p + 9;
                            const UCHAR* nm; ULONG nl;
                            ULONG cr = 999, cg = 999, cb = 999;
                            while (q < le && *q == ' ') q++;
                            nm = q;
                            while (q < le && ((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') ||
                                              (*q >= '0' && *q <= '9'))) q++;
                            nl = (ULONG)(q - nm);
                            {
                                ULONG gr = 0xFFFFFFFFUL, gg = 0xFFFFFFFFUL, gb = 0xFFFFFFFFUL;
                                if (nl && ParseUOpt(&q, le, &cr) && ParseUOpt(&q, le, &cg) && ParseUOpt(&q, le, &cb)) {
                                    /* 可选：外发光 R G B */
                                    if (ParseUOpt(&q, le, &gr) && ParseUOpt(&q, le, &gg) && ParseUOpt(&q, le, &gb)) {
                                        /* 有外发光 */
                                    } else {
                                        gr = 0xFFFFFFFFUL; gg = 0xFFFFFFFFUL; gb = 0xFFFFFFFFUL;
                                    }
                                    LootColor(proc, nm, nl, cr, cg, cb, gr, gg, gb);
                                } else K("[mdump] lootcolor: usage lootcolor <type> <R> <G> <B> [glowR glowG glowB]\n"
                                         "  type: weapon tier1 tier2 tier3 tier4 tier5 ammo airdrop dummy\n");
                            }
                        }
                        else if (PrefixIs(p, le, "findweapon")) {
                            FindWeapon(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "weaponvt")) {
                            const UCHAR* qw = p + 8;
                            U64 wv = 0;
                            while (qw < le && *qw == ' ') qw++;
                            if (qw + 1 < le && qw[0] == '0' && (qw[1] == 'x' || qw[1] == 'X')) qw += 2;
                            while (qw < le) { UCHAR c = *qw; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; wv = wv * 16 + d; qw++; }
                            if (wv) { g_weaponVt = wv; WpCacheClear(); KF("[mdump] weaponVt = 0x%llX\n", wv); }
                            else K("[mdump] weaponvt: usage weaponvt 0x<vtable>\n");
                        }
                        else if (PrefixIs(p, le, "weaponprobe")) {
                            /* 对指定 vtable 的实体 dump 高亮结构，用于验证偏移是否一致 */
                            const UCHAR* qp = p + 11;
                            U64 pv = g_weaponVt;
                            while (qp < le && *qp == ' ') qp++;
                            if (qp + 1 < le && qp[0] == '0' && (qp[1] == 'x' || qp[1] == 'X')) {
                                qp += 2; pv = 0;
                                while (qp < le) { UCHAR c = *qp; U64 d;
                                    if (c >= '0' && c <= '9') d = c - '0';
                                    else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                    else break; pv = pv * 16 + d; qp++; }
                            }
                            if (pv) WeaponProbe(proc, modBaseForNpc, pv);
                            else K("[mdump] weaponprobe: usage weaponprobe [0x<vtable>]\n");
                        }
                        else if (PrefixIs(p, le, "weapon")) {
                            const UCHAR* qq = p + 6;
                            ULONG md = 0;
                            while (qq < le && *qq == ' ') qq++;
                            if (qq + 1 < le && *qq == 'o' && qq[1] == 'n') {
                                qq += 2;
                                if (ParseUOpt(&qq, le, &md) && md >= 10 && md <= 800)
                                    g_weaponMaxDist = (float)md * 100.0f;
                                if (!g_weaponVt) {
                                    K("[mdump] weapon on: 还没设置 vtable，先跑 cla 找到武器类，"
                                      "再 weaponvt 0x<vtable>\n");
                                } else {
                                    g_weaponOn = 1; g_wpPass = 0; WpCacheClear();
                                    KF("[mdump] weapon ON vt=0x%llX maxDist=%lu米 row=%lu\n",
                                       g_weaponVt, (ULONG)(g_weaponMaxDist/100.0f), ROW_ENEMY);
                                }
                            } else {
                                g_weaponOn = 0;
                                K("[mdump] weapon OFF\n");
                            }
                        }
                        else if (PrefixIs(p, le, "glowoff")) {
                            g_userOff = 1; g_sysOn = 0;
                            SysRestoreAll(proc);
                            K("[mdump] glow OFF（自动初始化已暂停，已还原队伍号）\n");
                        }
                        else if (PrefixIs(p, le, "glowon")) {
                            g_userOff = 0;
                            K("[mdump] glow ON（等待自动初始化）\n");
                        }
                        else if (PrefixIs(p, le, "glowauto")) {
                            const UCHAR* qa = p + 8;
                            ULONG tm = 0;
                            if (ParseUOpt(&qa, le, &tm) && tm >= 1 && tm <= 60) {
                                g_userOff = 0;
                                GlowAuto(proc, modBaseForNpc, tm);
                            }
                            else K("[mdump] glowauto: usage glowauto <我方队伍号 1~60>\n");
                        }
                        else if (PrefixIs(p, le, "glowspoof")) {
                            const UCHAR* qg = p + 9;
                            ULONG v = 9;
                            if (ParseUOpt(&qg, le, &v) && v <= 2) {
                                g_sysSpoof = v; SysRowClear();
                                KF("[mdump] glowspoof=%lu (%s)\n", v,
                                   v ? "改 m_iTeamNum" : "改 teamIndex，不污染 UI");
                            } else K("[mdump] glowspoof: usage glowspoof 0|1|2\n");
                        }

                        else if (PrefixIs(p, le, "glowcolor")) {
                            const UCHAR* qc = p + 9;
                            ULONG cr = 999, cg = 999, cb = 999;
                            if (ParseUOpt(&qc, le, &cr) && ParseUOpt(&qc, le, &cg) && ParseUOpt(&qc, le, &cb))
                                GlowColor(proc, cr, cg, cb);
                            else K("[mdump] glowcolor: usage glowcolor <R 0-255> <G> <B>\n");
                        }
                        else if (PrefixIs(p, le, "glowsetup")) {
                            GlowSetup(proc);
                        }
                        else if (PrefixIs(p, le, "glowsys")) {
                            if (p[7] == ' ' && p[8] == 'o' && p[9] == 'n') {
                                const UCHAR* qg = p + 10;
                                ULONG tm = 0, md = 0;
                                if (ParseUOpt(&qg, le, &tm) && tm > 0 && tm <= 60) {
                                    if (ParseUOpt(&qg, le, &md) && md >= 10 && md <= 500)
                                        g_sysMaxDist = (float)md * 100.0f;
                                    g_sysTeam = tm; g_sysOn = 1; g_sysPass = 0;
                                    SysRowClear();
                                    KF("[mdump] glowsys ON team=%lu maxDist=%lu 米\n",
                                       tm, (ULONG)(g_sysMaxDist / 100.0f));
                                } else {
                                    K("[mdump] glowsys on: usage glowsys on <我方队伍号>\n");
                                }
                            } else {
                                g_sysOn = 0;
                                SysRestoreAll(proc);
                                K("[mdump] glowsys OFF（已还原队伍号）\n");
                            }
                        }
                        else if (PrefixIs(p, le, "glowhit")) {
                            const UCHAR* qh = p + 7;
                            U64 ea = 0; ULONG rw = 0;
                            while (qh < le && *qh == ' ') qh++;
                            if (qh + 1 < le && qh[0] == '0' && (qh[1] == 'x' || qh[1] == 'X')) qh += 2;
                            while (qh < le) { UCHAR c = *qh; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; ea = ea * 16 + d; qh++; }
                            ParseUOpt(&qh, le, &rw);
                            if (ea && rw <= 127) GlowHit(proc, ea, rw);
                            else K("[glowhit] usage: glowhit 0x<entity> <row 0~127>\n");
                        }
                        else if (PrefixIs(p, le, "restoree")) {
                            EntRestore(proc);
                        }
                        else if (PrefixIs(p, le, "einfo")) {
                            EntBackupInfo(NULL);
                        }
                        else if (PrefixIs(p, le, "bakinfo")) {
                            ByteBackupInfo();
                        }
                        else if (PrefixIs(p, le, "bak")) {
                            const UCHAR* qb = p + 3;
                            U64 a = 0; ULONG ln = 0;
                            while (qb < le && *qb == ' ') qb++;
                            if (qb + 1 < le && qb[0] == '0' && (qb[1] == 'x' || qb[1] == 'X')) qb += 2;
                            while (qb < le) { UCHAR c = *qb; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; a = a * 16 + d; qb++; }
                            ParseUOpt(&qb, le, &ln);
                            if (a && ln) ByteBackup(proc, a, ln);
                            else K("[mdump] bak: usage bak 0x<addr> <len>\n");
                        }
                        else if (PrefixIs(p, le, "restore")) {
                            ByteRestore(proc);
                        }
                        else if (PrefixIs(p, le, "scanptr")) {
                        /* scanptr 0x<target> */
                        const UCHAR* qs = p + 7;
                        U64 tv = 0; BOOLEAN gotp = FALSE;
                        while (qs < le && *qs == ' ') qs++;
                        if (qs + 1 < le && qs[0] == '0' &&
                            (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                        while (qs < le) {
                            UCHAR c = *qs; U64 d;
                            if (c >= '0' && c <= '9') d = c - '0';
                            else if ((c|0x20) >= 'a' && (c|0x20) <= 'f')
                                d = (c|0x20) - 'a' + 10;
                            else break;
                            tv = tv * 16 + d; qs++; gotp = TRUE;
                        }
                        if (gotp) ScanPtr(proc, tv);
                        else K("[mdump] scanptr: usage scanptr 0x<addr>\n");
                    }
                    else if (PrefixIs(p, le, "scanmat")) {
                        /* scanmat <min_count> [epsilon] */
                        const UCHAR* qs = p + 7;
                        ULONG mc = 10; float ep = 0.05f;
                        while (qs < le && *qs == ' ') qs++;
                        if (qs < le) {
                            ULONG v = 0; BOOLEAN g2 = FALSE;
                            while (qs < le && *qs >= '0' && *qs <= '9') {
                                v = v * 10 + (*qs - '0'); qs++; g2 = TRUE;
                            }
                            if (g2) mc = v;
                            while (qs < le && *qs == ' ') qs++;
                            if (qs < le && *qs >= '0' && *qs <= '9') {
                                ULONG ip = 0; qs++;
                                while (qs < le && *qs >= '0' && *qs <= '9') {
                                    ip = ip * 10 + (*qs - '0'); qs++;
                                }
                                ep = (float)ip / 100.0f;
                            }
                        }
                        if (mc < 3) mc = 3;
                        if (mc > 300) mc = 300;
                        ScanMat(proc, mc, ep);
                    }
                    else if (PrefixIs(p, le, "scan32")) {
                            const UCHAR* qs = p + 6;
                            U64 v = 0; BOOLEAN got = FALSE;
                            while (qs < le && *qs == ' ') qs++;
                            if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                            while (qs < le) { UCHAR c = *qs; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; v = v * 16 + d; qs++; got = TRUE; }
                            if (got) Scan32(proc, (ULONG)v);
                            else K("[mdump] scan32: usage scan32 0x<value32>\n");
                        }
                        else if (PrefixIs(p, le, "scani32")) {
                            /* scani32 snap 0x<value> [0x<lo> 0x<hi>]  : 记住所有等于 value 的地址
                               scani32 diff 0x<newvalue>               : 回读上次的地址，只留变成 newvalue 的 */
                            const UCHAR* qs = p + 7;
                            BOOLEAN isSnap = FALSE, isDiff = FALSE;
                            while (qs < le && *qs == ' ') qs++;
                            if (le - qs >= 4 && (qs[0]|0x20)=='s' && (qs[1]|0x20)=='n') { isSnap = TRUE; qs += 4; }
                            else if (le - qs >= 4 && (qs[0]|0x20)=='d' && (qs[1]|0x20)=='i') { isDiff = TRUE; qs += 4; }
                            {
                                U64 a3[3]; int na = 0;
                                while (qs < le && na < 3) {
                                    U64 v = 0; BOOLEAN any = FALSE;
                                    while (qs < le && (*qs == ' ' || *qs == 9)) qs++;
                                    if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                                    while (qs < le) {
                                        UCHAR c = *qs; U64 d;
                                        if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                        else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                        else break;
                                        v = v * 16 + d; qs++; any = TRUE;
                                    }
                                    if (!any) break;
                                    a3[na++] = v;
                                }
                                if (isSnap && na >= 1)      ScanI32Snap(proc, (ULONG)a3[0], (na>=3)?a3[1]:0x10000ULL, (na>=3)?a3[2]:0ULL);
                                else if (isDiff && na >= 1) ScanI32Diff(proc, (ULONG)a3[0]);
                                else K("[mdump] scani32: usage scani32 snap 0x<v> [lo hi] | scani32 diff 0x<v>\n");
                            }
                        }
                        else if (PrefixIs(p, le, "scanf3")) {
                            /* scanf3 [0x<lo> 0x<hi>] : float triplets in world range */
                            const UCHAR* qs = p + 6;
                            U64 a2[2]; int na = 0;
                            while (qs < le && na < 2) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qs < le && (*qs == ' ' || *qs == 9)) qs++;
                                if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                                while (qs < le) {
                                    UCHAR c = *qs; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qs++; any = TRUE;
                                }
                                if (!any) break;
                                a2[na++] = v;
                            }
                            ScanF3(proc, 1000.0f, 600000.0f,
                                   (na >= 1) ? a2[0] : 0x10000ULL,
                                   (na >= 2) ? a2[1] : 0ULL);
                        }
                        else if (PrefixIs(p, le, "scanf4")) {
                            /* scanf4 [0x<lo> 0x<hi>] : FTransform scan (RootComponent candidates) */
                            const UCHAR* qs = p + 6;
                            U64 a4[2]; int n4 = 0;
                            while (qs < le && n4 < 2) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qs < le && (*qs == ' ' || *qs == 9)) qs++;
                                if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                                while (qs < le) {
                                    UCHAR c = *qs; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qs++; any = TRUE;
                                }
                                if (!any) break;
                                a4[n4++] = v;
                            }
                            ScanFT(proc, (n4 >= 1) ? a4[0] : 0x10000ULL, (n4 >= 2) ? a4[1] : 0ULL);
                        }
                        else if (PrefixIs(p, le, "scanfm")) {
                            /* scanfm 0x<b0> 0x<b1> 0x<b2> [lo hi]
                               b0..b2 = 我方世界坐标的 IEEE754 位模式；找能把该点投到屏幕中心的 4x4 */
                            const UCHAR* qs = p + 6;
                            U64 a5[5]; int n5 = 0;
                            while (qs < le && n5 < 5) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qs < le && (*qs == ' ' || *qs == 9)) qs++;
                                if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) qs += 2;
                                while (qs < le) {
                                    UCHAR c = *qs; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qs++; any = TRUE;
                                }
                                if (!any) break;
                                a5[n5++] = v;
                            }
                            if (n5 >= 3) {
                                float fx, fy, fz;
                                ULONG bx = (ULONG)a5[0], by = (ULONG)a5[1], bz = (ULONG)a5[2];
                                RtlCopyMemory(&fx, &bx, 4);
                                RtlCopyMemory(&fy, &by, 4);
                                RtlCopyMemory(&fz, &bz, 4);
                                ScanMtx(proc, fx, fy, fz,
                                        (n5 >= 5) ? a5[3] : 0x10000ULL,
                                        (n5 >= 5) ? a5[4] : 0ULL);
                            } else {
                                K("[mdump] scanfm: usage scanfm 0x<bx> 0x<by> 0x<bz> [lo hi]\n");
                            }
                        }
                        else if (PrefixIs(p, le, "mtxscreen")) {
                            /* mtxscreen 0x<sx> 0x<sy> [0x<w> 0x<h>] : set target screen point (float bits) */
                            const UCHAR* qt = p + 10;
                            U64 at[4]; int nt = 0;
                            while (qt < le && nt < 4) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qt < le && (*qt == ' ' || *qt == 9)) qt++;
                                if (qt + 1 < le && qt[0] == '0' && (qt[1] == 'x' || qt[1] == 'X')) qt += 2;
                                while (qt < le) {
                                    UCHAR c = *qt; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qt++; any = TRUE;
                                }
                                if (!any) break;
                                at[nt++] = v;
                            }
                            if (nt >= 2) {
                                ULONG ux = (ULONG)at[0], uy = (ULONG)at[1];
                                RtlCopyMemory(&g_mtxSX, &ux, 4);
                                RtlCopyMemory(&g_mtxSY, &uy, 4);
                                if (nt >= 4) { g_mtxW = (ULONG)at[2]; g_mtxH = (ULONG)at[3]; }
                                KF("[mdump] mtxscreen set (%.1f,%.1f) %lux%lu\n",
                                   g_mtxSX, g_mtxSY, g_mtxW, g_mtxH);
                            } else {
                                K("[mdump] mtxscreen: usage mtxscreen 0x<sx> 0x<sy> [w h]\n");
                            }
                        }
                        else if (PrefixIs(p, le, "scancam")) {
                            /* scancam 0x<bx> 0x<by> 0x<bz> [lo hi]
                               找 CameraCache.POV：Location ≈ 我方坐标(±400)、
                               Pitch∈(-89,89)、Yaw∈(-180,180)、|Roll|<5、FOV∈(25,130) */
                            const UCHAR* qc = p + 7;
                            U64 ac[5]; int nc = 0;
                            while (qc < le && nc < 5) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qc < le && (*qc == ' ' || *qc == 9)) qc++;
                                if (qc + 1 < le && qc[0] == '0' && (qc[1] == 'x' || qc[1] == 'X')) qc += 2;
                                while (qc < le) {
                                    UCHAR c = *qc; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qc++; any = TRUE;
                                }
                                if (!any) break;
                                ac[nc++] = v;
                            }
                            if (nc >= 3) {
                                float gx, gy, gz;
                                ULONG u0 = (ULONG)ac[0], u1 = (ULONG)ac[1], u2 = (ULONG)ac[2];
                                RtlCopyMemory(&gx, &u0, 4);
                                RtlCopyMemory(&gy, &u1, 4);
                                RtlCopyMemory(&gz, &u2, 4);
                                ScanCam(proc, gx, gy, gz,
                                        (nc >= 5) ? ac[3] : 0x10000ULL,
                                        (nc >= 5) ? ac[4] : 0ULL);
                            } else {
                                K("[mdump] scancam: usage scancam 0x<bx> 0x<by> 0x<bz> [lo hi]\n");
                            }
                        }
                        else if (PrefixIs(p, le, "scanang")) {
                            /* scanang [lo hi] : angle-like triples (pitch,yaw,roll) */
                            const UCHAR* qa = p + 7;
                            U64 aa[2]; int na2 = 0;
                            while (qa < le && na2 < 2) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qa < le && (*qa == ' ' || *qa == 9)) qa++;
                                if (qa + 1 < le && qa[0] == '0' && (qa[1] == 'x' || qa[1] == 'X')) qa += 2;
                                while (qa < le) {
                                    UCHAR c = *qa; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qa++; any = TRUE;
                                }
                                if (!any) break;
                                aa[na2++] = v;
                            }
                            ScanAng(proc, (na2 >= 1) ? aa[0] : 0x10000ULL, (na2 >= 2) ? aa[1] : 0ULL);
                        }
                        else if (PrefixIs(p, le, "ptrin")) {
                            /* scanptrin 0x<tlo> 0x<thi> [0x<lo> 0x<hi>] : 找值落在 [tlo,thi) 的指针 */
                            const UCHAR* qr = p + 5;
                            U64 ar[4]; int nr = 0;
                            while (qr < le && nr < 4) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qr < le && (*qr == ' ' || *qr == 9)) qr++;
                                if (qr + 1 < le && qr[0] == '0' && (qr[1] == 'x' || qr[1] == 'X')) qr += 2;
                                while (qr < le) {
                                    UCHAR c = *qr; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qr++; any = TRUE;
                                }
                                if (!any) break;
                                ar[nr++] = v;
                            }
                            if (nr >= 2) {
                                ScanPtrIn(proc, ar[0], ar[1],
                                          (nr >= 4) ? ar[2] : 0x10000ULL,
                                          (nr >= 4) ? ar[3] : 0ULL);
                            } else {
                                K("[mdump] ptrin: usage ptrin 0x<tlo> 0x<thi> [lo hi]\n");
                            }
                        }
                        else if (PrefixIs(p, le, "scanpov")) {
                            /* scanpov 0x<bx> 0x<by> 0x<bz> [lo hi]
                               找"指向 POV 结构的指针"：指针槽在稳定对象里，目标结构可能是临时缓冲 */
                            const UCHAR* qp = p + 7;
                            U64 ap[5]; int np2 = 0;
                            while (qp < le && np2 < 5) {
                                U64 v = 0; BOOLEAN any = FALSE;
                                while (qp < le && (*qp == ' ' || *qp == 9)) qp++;
                                if (qp + 1 < le && qp[0] == '0' && (qp[1] == 'x' || qp[1] == 'X')) qp += 2;
                                while (qp < le) {
                                    UCHAR c = *qp; U64 d;
                                    if (c >= '0' && c <= '9') d = (U64)(c - '0');
                                    else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (U64)((c | 0x20) - 'a' + 10);
                                    else break;
                                    v = v * 16 + d; qp++; any = TRUE;
                                }
                                if (!any) break;
                                ap[np2++] = v;
                            }
                            if (np2 >= 3) {
                                float hx, hy, hz;
                                ULONG v0 = (ULONG)ap[0], v1b = (ULONG)ap[1], v2b = (ULONG)ap[2];
                                RtlCopyMemory(&hx, &v0, 4);
                                RtlCopyMemory(&hy, &v1b, 4);
                                RtlCopyMemory(&hz, &v2b, 4);
                                ScanPov(proc, hx, hy, hz,
                                        (np2 >= 5) ? ap[3] : 0x10000ULL,
                                        (np2 >= 5) ? ap[4] : 0ULL);
                            } else {
                                K("[mdump] scanpov: usage scanpov 0x<bx> 0x<by> 0x<bz> [lo hi]\n");
                            }
                        }
                        else if (PrefixIs(p, le, "find64") || PrefixIs(p, le, "find32")) {
                            int is64 = (p[4] == '6');
                            const UCHAR* qv = p + 6;
                            U64 v = 0; BOOLEAN got = FALSE;
                            while (qv < le && *qv == ' ') qv++;
                            if (qv + 1 < le && qv[0] == '0' && (qv[1] == 'x' || qv[1] == 'X')) qv += 2;
                            while (qv < le) { UCHAR c = *qv; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; v = v * 16 + d; qv++; got = TRUE; }
                            if (got) FindVal(proc, v, is64 ? 64 : 32);
                            else K("[mdump] find32/find64: usage find32 0x<value>\n");
                        }
                        else if (PrefixIs(p, le, "findstr")) {
                            /* findstr <ascii text>  例如: findstr reconScanRUIs */
                            const UCHAR* qs = p + 7;
                            UCHAR pat[65]; ULONG pl = 0;
                            while (qs < le && *qs == ' ') qs++;
                            if (qs + 1 < le && qs[0] == '0' && (qs[1] == 'x' || qs[1] == 'X')) {
                                /* 十六进制模式：0x<hex pairs>  例 findstr 0x602C5931 */
                                qs += 2;
                                while (qs + 1 < le && pl < 64) {
                                    UCHAR c1 = *qs, c2 = *(qs + 1), n1, n2;
                                    if (c1 >= '0' && c1 <= '9') n1 = c1 - '0';
                                    else if ((c1|0x20) >= 'a' && (c1|0x20) <= 'f') n1 = (c1|0x20) - 'a' + 10;
                                    else break;
                                    if (c2 >= '0' && c2 <= '9') n2 = c2 - '0';
                                    else if ((c2|0x20) >= 'a' && (c2|0x20) <= 'f') n2 = (c2|0x20) - 'a' + 10;
                                    else break;
                                    pat[pl++] = (UCHAR)((n1 << 4) | n2);
                                    qs += 2;
                                }
                            } else {
                                while (qs < le && *qs != ' ' && *qs != '\r' && *qs != '\n' && pl < 64) {
                                    pat[pl++] = *qs++;
                                }
                            }
                            if (pl >= 2) FindStr(proc, pat, pl);
                            else K("[mdump] findstr: usage findstr <ascii|0xhex>\n");
                        }
                        else if (PrefixIs(p, le, "findq ")) {
                            /* findq 0x<u64> : 8字节对齐 qword 值扫描（跨全部已提交区域） */
                            const UCHAR* qf = p + 6;
                            U64 qv = 0; BOOLEAN qok = FALSE; int guard = 0;
                            while (qf < le && *qf == ' ') qf++;
                            if (qf + 1 < le && qf[0] == '0' && (qf[1] == 'x' || qf[1] == 'X')) qf += 2;
                            while (qf < le && guard < 16) {
                                int hi = HexNibInj(*qf);
                                if (hi < 0) break;
                                qv = (qv << 4) | (U64)hi; qf++; guard++; qok = TRUE;
                            }
                            if (qok) KF("[mdump] findq start 0x%llX\n", qv), FindQ(proc, qv);
                            else K("[mdump] findq: usage findq 0x<value>\n");
                        }
                        else if (PrefixIs(p, le, "sigscan")) {
                            /* sigscan 0x<base> <size> <hex|??> ... */
                            const UCHAR* qs = p + 7;
                            U64 sbase = 0, ssize = 0;
                            UCHAR spat[64], smask[64];
                            ULONG spl = 0;

                            while (qs < le && *qs == ' ') qs++;
                            sbase = ParseNumU64(&qs, le);
                            ssize = ParseNumU64(&qs, le);
                            while (qs < le && *qs == ' ') qs++;

                            while (qs < le && spl < 64) {
                                UCHAR c1, c2;
                                while (qs < le && (*qs == ' ' || *qs == '\t')) qs++;
                                if (qs >= le || *qs == '\r' || *qs == '\n') break;
                                c1 = *qs;
                                if (c1 == '?' ) {
                                    spat[spl] = 0; smask[spl] = 0; spl++;
                                    while (qs < le && *qs != ' ') qs++;
                                    continue;
                                }
                                if (qs + 1 >= le) break;
                                c2 = *(qs + 1);
                                {
                                    UCHAR n1, n2;
                                    if (c1 >= '0' && c1 <= '9') n1 = (UCHAR)(c1 - '0');
                                    else if ((c1|0x20) >= 'a' && (c1|0x20) <= 'f') n1 = (UCHAR)((c1|0x20) - 'a' + 10);
                                    else break;
                                    if (c2 >= '0' && c2 <= '9') n2 = (UCHAR)(c2 - '0');
                                    else if ((c2|0x20) >= 'a' && (c2|0x20) <= 'f') n2 = (UCHAR)((c2|0x20) - 'a' + 10);
                                    else break;
                                    spat[spl] = (UCHAR)((n1 << 4) | n2);
                                    smask[spl] = 1;
                                    spl++;
                                    qs += 2;
                                }
                            }

                            if (sbase && ssize && spl >= 4) FindSig(proc, sbase, ssize, spat, smask, spl);
                            else K("[mdump] sigscan: usage sigscan 0x<base> <size> <hex|??> ...\n");
                        }
                        else if (PrefixIs(p, le, "aimset")) {
                            /* aimset <pitch> <yaw> <alphaPercent> <on>   例：aimset -3.5 120.0 15 1 */
                            const UCHAR* qa = p + 6;
                            float ap = 0.0f, ay = 0.0f, aa = 15.0f;
                            ULONG aon = 0; BOOLEAN gp = FALSE, gy = FALSE, ga = FALSE, go = FALSE;
                            ap = ParseF(&qa, le); gp = (ap > -900.0f && ap < 900.0f);
                            ay = ParseF(&qa, le); gy = (ay > -900.0f && ay < 900.0f);
                            { float t = ParseF(&qa, le); if (t > 0.0f && t < 100.0f) { aa = t; ga = TRUE; } }
                            { ULONG t = 0; if (ParseUOpt(&qa, le, &t)) { aon = t; go = TRUE; } }
                            if (!go) {
                                /* 不带参数：直接关闭 */
                                g_aimOn = 0;
                                K("[mdump] aimset OFF\n");
                            } else if (gp && gy) {
                                g_aimPitch = ap;
                                g_aimYaw   = ay;
                                if (ga) g_aimAlpha = aa / 100.0f;
                                g_aimOn = (LONG)(aon ? 1 : 0);
                                KF("[mdump] aimset on=%lu pitch=%.2f yaw=%.2f alpha=%.3f\n",
                                   (ULONG)g_aimOn, g_aimPitch, g_aimYaw, g_aimAlpha);
                            } else {
                                K("[mdump] aimset: usage aimset <pitch> <yaw> <alphaPercent 1..99> <on 0|1>\n");
                            }
                        }
                        else if (PrefixIs(p, le, "ang ")) {
                            const UCHAR* qa = p + 4;
                            ULONG nonce = 0; BOOLEAN gn = FALSE;
                            U64 ai = 0; BOOLEAN gi = FALSE;
                            while (qa < le && *qa == ' ') qa++;
                            while (qa < le && *qa >= '0' && *qa <= '9') { nonce = nonce * 10 + (*qa - '0'); qa++; gn = TRUE; }
                            while (qa < le && *qa == ' ') qa++;
                            if (qa + 1 < le && qa[0] == '0' && (qa[1] == 'x' || qa[1] == 'X')) qa += 2;
                            while (qa < le) { UCHAR c = *qa; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break; ai = ai * 16 + d; qa++; gi = TRUE; }
                            if (gn && gi) AngFast(proc, nonce, ai);
                        }
                        else if (PrefixIs(p, le, "rdm ")) {
                            MultiRead(proc, p, le);
                        }
                        else if (PrefixIs(p, le, "wrm ")) {
                            MultiWrite(proc, p, le);
                        }
                        else if (PrefixIs(p, le, "wpw ")) {
                            WriteProtected(proc, p, le);
                        }
                        else if (PrefixIs(p, le, "kdump ")) {
                            KdumpModule(p + 6, (ULONG)(le - p - 6));
                        }
                        else if (PrefixIs(p, le, "rdtest ")) {
                            RdTest(proc, p + 7, (ULONG)(le - p - 7));
                        }
                        else if (PrefixIs(p, le, "valloc ")) {
                            AllocAt(proc, p, le);
                        }
                        else if (PrefixIs(p, le, "findteam")) {
                            const UCHAR* qt = p + 8;
                            ULONG tv = 0;
                            if (ParseUOpt(&qt, le, &tv)) FindTeam(proc, modBaseForNpc + RVA_ENTITY_ARRAY, (int)tv);
                            else K("[mdump] findteam: usage findteam <team>\n");
                        }
                        else if (PrefixIs(p, le, "vmfind")) {
                            K("[mdump] vmfind start\n");
                            VmFind(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "readonly")) {
                            /* 运行时校验：查询纯只读状态与写入计数 */
                            CHAR* t2 = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x400, 'roTx');
                            if (t2) {
                                CHAR* w2 = t2;
                                RtlZeroMemory(t2, 0x400);
                                w2 = AppendFmt(w2, t2 + 0x400,
                                    "readonly=%lu\nwrBlocked=%lu\nwrDone=%lu\nautoGlow=%lu\nglowOn=%lu\nsysOn=%lu\nweaponOn=%lu\n",
                                    g_readOnly, g_wrBlocked, g_wrDone, g_autoGlow, g_glowOn, g_sysOn, g_weaponOn);
                                WriteFileAt(L"\\??\\C:\\ProgramData\\sc_readonly.txt", t2, (ULONG)(w2 - t2) + 1);
                                ExFreePoolWithTag(t2, 'roTx');
                                K("[mdump] readonly report written\n");
                            }
                        }
                        else if (PrefixIs(p, le, "findlocal")) {
                            FindLocal(proc, modBaseForNpc + RVA_ENTITY_ARRAY);
                        }
                        else if (PrefixIs(p, le, "glowsearch")) {
                            GlowSearch(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "modinfo")) {
                            ModInfo(proc, modBaseForNpc);
                        }
                        else if (PrefixIs(p, le, "peb")) {
                            LogPeb(proc);
                        }
                        else if (PrefixIs(p, le, "injpid")) {
                            const UCHAR* qp = p + 6;
                            ULONG tpid = 0;
                            U64 lla = 0;
                            if (ParseUOpt(&qp, le, &tpid)) {
                                PEPROCESS np = NULL;
                                while (qp < le && *qp == ' ') qp++;
                                { int guard = 0;
                                  while (qp < le && guard < 32) {
                                      int hi = HexNibInj(*qp);
                                      if (hi < 0) break;
                                      lla = (lla << 4) | (U64)hi;
                                      qp++; guard++;
                                  } }
                                while (qp < le && *qp == ' ') qp++;
                                if (lla && tpid &&
                                    NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)tpid, &np))) {
                                    KF("[injpid] pid=%lu lla=0x%llX\n", tpid, lla);
                                    InjectViaLla(np, lla, qp, (ULONG)(le - qp));
                                    ObDereferenceObject(np);
                                } else K("[injpid] lookup failed or bad args\n");
                            } else K("[injpid] usage injpid <pid> <lla_hex> <path_hex>\n");
                        }
                        else if (PrefixIs(p, le, "injlla")) {
                            const UCHAR* q = p + 6;
                            U64 lla = 0;
                            while (q < le && *q == ' ') q++;
                            {
                                int guard = 0;
                                while (q < le && guard < 32) {
                                    int hi = HexNibInj(*q);
                                    if (hi < 0) break;
                                    lla = (lla << 4) | (U64)hi;
                                    q++; guard++;
                                }
                            }
                            while (q < le && *q == ' ') q++;
                            if (lla) InjectViaLla(proc, lla, q, (ULONG)(le - q));
                            else K("[injlla] usage injlla <lla_hex> <path_hex>\n");
                        }
                        else if (PrefixIs(p, le, "mapdll")) {
                            const UCHAR* qm = p + 6;
                            while (qm < le && *qm == ' ') qm++;
                            ManualMapDll(proc, qm, (ULONG)(le - qm));
                        }
                        else if (PrefixIs(p, le, "rowset")) {
                            const UCHAR* qr = p + 6;
                            ULONG row = 0, foff = 0;
                            if (ParseUOpt(&qr, le, &row) && ParseUOpt(&qr, le, &foff)) {
                                while (qr < le && *qr == ' ') qr++;
                                RowSet(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL, row, foff, qr, (ULONG)(le - qr));
                            } else K("[mdump] rowset: usage rowset <row> <fieldoff> <hexbytes>\n");
                        }
                        else if (PrefixIs(p, le, "rowget")) {
                            const UCHAR* qr = p + 6;
                            ULONG row = 0, foff = 0, len = 4;
                            if (ParseUOpt(&qr, le, &row) && ParseUOpt(&qr, le, &foff)) {
                                ParseUOpt(&qr, le, &len);
                                RowGet(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL, row, foff, len);
                            } else K("[mdump] rowget: usage rowget <row> <fieldoff> [len]\n");
                        }
                        else if (PrefixIs(p, le, "glowparam")) {
                            const UCHAR* qp = p + 9;
                            float p0 = ParseF(&qp, le), p1 = ParseF(&qp, le), p2 = ParseF(&qp, le);
                            if (p0 == p0 && p1 == p1 && p2 == p2 && (p0 || p1 || p2)) {
                                g_param1[0] = p0; g_param1[1] = p1; g_param1[2] = p2;
                                g_writeParam1 = 1;
                                KF("[mdump] glowparam=%ld,%ld,%ld (启用写入 +0x10..+0x18)\n",
                                   (long)(p0*100), (long)(p1*100), (long)(p2*100));
                            } else {
                                g_writeParam1 = 0;
                                K("[mdump] glowparam: 关闭 param1 写入\n");
                            }
                        }
                        else if (PrefixIs(p, le, "glowctx")) {
                            const UCHAR* qg = p + 7;
                            ULONG v = 0;
                            if (ParseUOpt(&qg, le, &v) && v < 0x400) {
                                g_ctxOff = v;
                                KF("[mdump] glowctx=0x%X sel=0x%X\n", g_ctxOff, g_selOff);
                            } else K("[mdump] glowctx: usage glowctx <dec offset>\n");
                        }
                        else if (PrefixIs(p, le, "glowsel")) {
                            const UCHAR* qg = p + 7;
                            ULONG v = 0;
                            if (ParseUOpt(&qg, le, &v) && v < 0x400) {
                                g_selOff = v;
                                KF("[mdump] glowsel=0x%X ctx=0x%X\n", g_selOff, g_ctxOff);
                            } else K("[mdump] glowsel: usage glowsel <hexoffset>\n");
                        }
                        else if (PrefixIs(p, le, "glowfind")) {
                            GlowFindFree(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL);
                        }
                        else if (PrefixIs(p, le, "glowdump")) {
                            const UCHAR* qd = p + 8;
                            ULONG rw = 0;
                            if (ParseUOpt(&qd, le, &rw))
                                GlowDumpRow(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL, rw);
                            else K("[mdump] glowdump: bad args\n");
                        }
                        else if (PrefixIs(p, le, "glowclone")) {
                            const UCHAR* qq = p + 9;
                            ULONG a = 0, b2 = 0;
                            if (ParseUOpt(&qq, le, &a) && ParseUOpt(&qq, le, &b2))
                                GlowCloneRow(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL, a, b2);
                            else K("[mdump] glowclone: usage glowclone <src> <dst>\n");
                        }
                        else if (PrefixIs(p, le, "glowrow")) {
                            const UCHAR* qr = p + 7;
                            ULONG rw = 0, fl = 0, vs = 0;
                            float cr = 0.22f, cg2 = 1.0f, cb2 = 0.08f;
                            if (ParseUOpt(&qr, le, &rw)) {
                                float a1 = ParseF(&qr, le), a2 = ParseF(&qr, le), a3 = ParseF(&qr, le);
                                if (a1 == a1 && a2 == a2 && a3 == a3 && (a1 + a2 + a3) > 0.0f) {
                                    cr = a1; cg2 = a2; cb2 = a3;
                                }
                                if (!ParseUOpt(&qr, le, &fl)) fl = g_autoFlags;
                                if (!ParseUOpt(&qr, le, &vs)) vs = g_autoVis;
                                GlowSetupRow(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL,
                                             rw, cr, cg2, cb2, fl, vs);
                            } else K("[mdump] glowrow: usage glowrow <row> [r g b] [flags] [vis]\n");
                        }
                        else if ((p[0] == 'g' || p[0] == 'G') && (p[1] == 'l' || p[1] == 'L') && (p[2] == 'o' || p[2] == 'O') && (p[3] == 'w' || p[3] == 'W') && (p[4] == 'c' || p[4] == 'C')) {
                            const UCHAR* qc = p + 5;
                            ULONG row = 0; BOOLEAN seen = FALSE;
                            while (qc < le) { UCHAR c = *qc;
                                if (c >= '0' && c <= '9') { row = row * 10 + (c - '0'); seen = TRUE; }
                                else if (seen) break;
                                qc++; }
                            if (seen) {
                                float cr = ParseF(&qc, le), cg = ParseF(&qc, le), cb = ParseF(&qc, le);
                                GlowColorRow(proc, modBaseForNpc + RVA_HIGHLIGHT_GLOBAL, row, cr, cg, cb);
                            } else K("[mdump] glowcolor: bad args\n");
                        }
                        else if ((p[0] == 'l' || p[0] == 'L') && (p[1] == 'o' || p[1] == 'O') && (p[2] == 'o' || p[2] == 'O') && (p[3] == 't' || p[3] == 'T')) {
                            K("[mdump] loot scan start\n");
                            LootScan(proc, modBaseForNpc + RVA_ENTITY_ARRAY);
                        }
                        else if ((p[0] == 'h' || p[0] == 'H') && (p[1] == 'v' || p[1] == 'V') && p[2] == ' ') {
                            const UCHAR* qf = p + 3;
                            float fx = ParseF(&qf, le), fy = ParseF(&qf, le), fz = ParseF(&qf, le), fr = ParseF(&qf, le);
                            if (fr <= 0) fr = 100.0f;
                            KF("[mdump] hv start (%ld,%ld,%ld) r=%ld [x100]\n", (long)(fx*100),(long)(fy*100),(long)(fz*100),(long)(fr*100));
                            HeapValueScan(proc, fx, fy, fz, fr);
                        }
                        else if ((p[0] == 'g' || p[0] == 'G') && (p[1] == 'l' || p[1] == 'L') && (p[2] == 'o' || p[2] == 'O')) {
                            UCHAR* q4 = p;
                            if ((q4[3] == 'w' || q4[3] == 'W') && (q4[4] == 'o' || q4[4] == 'O')) {
                                GlowParity(proc);
                                g_glowOn = 0; g_glowEnt = 0;
                                K("[mdump] glowoff\n");
                            } else {
                                U64 gva = 0; ULONG grow = 0; UCHAR* q5 = p + 4;
                                while (q5 < le && *q5 != ' ') q5++;
                                while (q5 < le && *q5 == ' ') q5++;
                                if (q5 + 1 < le && q5[0] == '0' && (q5[1] == 'x' || q5[1] == 'X')) q5 += 2;
                                while (q5 < le) { UCHAR c = *q5; U64 d;
                                    if (c >= '0' && c <= '9') d = c - '0';
                                    else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                    else break; gva = gva * 16 + d; q5++; }
                                while (q5 < le && *q5 == ' ') q5++;
                                while (q5 < le) { UCHAR c = *q5; ULONG d;
                                    if (c >= '0' && c <= '9') d = c - '0';
                                    else break; grow = grow * 10 + d; q5++; }
                                if (gva) {
                                    g_glowEnt = gva; g_glowRow = grow & 0xFF; g_glowOn = 1;
                                    GlowParity(proc);            /* ?????????? */
                                    KF("[mdump] glow on ent=0x%llX row=%lu\n", gva, g_glowRow);
                                } else {
                                    K("[mdump] glow: bad args\n");
                                }
                            }
                        }
                        else if ((p[0] == 'm' || p[0] == 'M') && (p[1] == 'o' || p[1] == 'O') && (p[2] == 'd' || p[2] == 'D')) {
                            UCHAR* q3 = p + 4;
                            ULONG nv = 0, seen = 0;
                            while (q3 < le) {
                                if (*q3 >= '0' && *q3 <= '9') { nv = nv * 10 + (*q3 - '0'); seen = 1; }
                                else if (seen) break;
                                q3++;
                            }
                            if (seen) { g_espMode = (nv == 0) ? 0 : 1; }
                            KF("[mdump] mode=%lu (0=players 1=all)\n", g_espMode);
                        }
                        else if ((p[0] == 'w' || p[0] == 'W') && (p[1] == 'l' || p[1] == 'L')) {
                            WriteEntAddrList();
                        }
                        else if ((p[0] == 'w' || p[0] == 'W') && p[1] == ' ') {
                            WriteVa(proc, p, le);
                        }
                        else if ((p[0] == 'p' || p[0] == 'P') && p[1] == ' ') {
                            U64 va2 = 0;
                            UCHAR* q2 = p + 2;
                            while (q2 < le && *q2 == ' ') q2++;
                            if (q2 + 1 < le && q2[0] == '0' && (q2[1] == 'x' || q2[1] == 'X')) q2 += 2;
                            while (q2 < le) {
                                UCHAR c = *q2; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (c | 0x20) - 'a' + 10;
                                else break;
                                va2 = va2 * 16 + d; q2++;
                            }
                            if (va2) ProbeVa(proc, va2, buf);
                        }
                        else if ((p[0] == 'b' || p[0] == 'B') && (p[1] == 'o' || p[1] == 'O')) {
                            U64 bi = 0; UCHAR* q4 = p;
                            while (q4 < le && *q4 != ' ') q4++;
                            while (q4 < le && *q4 == ' ') q4++;
                            if (q4 + 1 < le && q4[0]=='0' && (q4[1]=='x'||q4[1]=='X')) q4 += 2;
                            while (q4 < le) { UCHAR c=*q4; U64 d;
                                if (c>='0'&&c<='9') d=c-'0';
                                else if ((c|0x20)>='a'&&(c|0x20)<='f') d=(c|0x20)-'a'+10;
                                else break; bi=bi*16+d; q4++; }
                            if (bi) DumpBones(proc, bi, buf);
                        }
                        else if ((p[0] == 's' || p[0] == 'S') && (p[1] == 'i' || p[1] == 'I')) {
                            SigScan(proc, modBaseForNpc + RVA_ENTITY_ARRAY, buf, n);
                        }
                        else if ((p[0] == 'c' || p[0] == 'C') && (p[1] == 'l' || p[1] == 'L')) {
                            ClassPass(proc, modBaseForNpc + RVA_ENTITY_ARRAY, buf, 0, TRUE);
                        }
                        else if ((p[0] == 'e' || p[0] == 'E') && (p[1] == 'n' || p[1] == 'N')) {
                            U64 want2 = 0;
                            UCHAR* q3 = p;
                            while (q3 < le && *q3 != ' ') q3++;
                            while (q3 < le && *q3 == ' ') q3++;
                            if (q3 + 1 < le && q3[0] == '0' && (q3[1] == 'x' || q3[1] == 'X')) q3 += 2;
                            while (q3 < le) {
                                UCHAR c = *q3; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (c | 0x20) - 'a' + 10;
                                else break;
                                want2 = want2 * 16 + d; q3++;
                            }
                            KF("[mdump] ent req vt=0x%llX\n", want2);
                            if (want2) ClassPass(proc, modBaseForNpc + RVA_ENTITY_ARRAY, buf, want2, FALSE);
                        }
                        else if (p[0] == 'v' && (p[1] == 'd' || p[1] == 'D')) {
                            U64 want = 0;
                            UCHAR* q = p + 2;
                            while (q < le && *q == ' ') q++;
                            if (q + 1 < le && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
                            while (q < le) {
                                UCHAR c = *q; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (c | 0x20) - 'a' + 10;
                                else break;
                                want = want * 16 + d; q++;
                            }
                            if (want) DumpByVtable(proc, modBaseForNpc, want, buf, n);
                        }
                        else if (p[0] == 'n' || p[0] == 'N') {
                            DumpNpcPair(proc, modBaseForNpc, buf, n);
                        }
                        else if (p[0] == 'h' || p[0] == 'H') {
                            REG* hr = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(REG) * 256, 'hreg');
                            if (hr) {
                                ULONG hn = CollectRegions(proc, hr, 256, 0x00100000, 0x04000000ULL), hi, mb = 0;
                                KF("[mdump] snap %lu heap regions=%lu\n", n, hn);
                                for (hi = 0; hi < hn && mb < 300; hi++) {
                                    WCHAR path[128];
                                    ULONG wrote;
                                    RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%ws%lu_h%lu_%llX.bin",
                                                        OUT_DIR, n, hi, hr[hi].Base);
                                    wrote = DumpRegionToFile(proc, hr[hi].Base, (ULONG)hr[hi].Size, buf, path);
                                    if (wrote) {
                                        mb += wrote / (1024*1024);
                                        KF("[mdump] snap %lu heap %lu va=0x%llX size=0x%X\n",
                                           n, hi, hr[hi].Base, wrote);
                                    }
                                }
                                KF("[mdump] snap %lu heap total=%lu MB\n", n, mb);
                                ExFreePoolWithTag(hr, 'hreg');
                            }
                        }
                        else if (p[0] == 's' || p[0] == 'S') {
                            REG* sr = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(REG) * 4096, 'sreg');
                            if (sr) {
                                ULONG sn = CollectRegions(proc, sr, 4096, 0x1000, 0x00100000), si, mb = 0;
                                KF("[mdump] snap %lu small regions=%lu\n", n, sn);
                                for (si = 0; si < sn && mb < 300; si++) {
                                    WCHAR path[128];
                                    ULONG wrote;
                                    RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%ws%lu_s%lu_%llX.bin",
                                                        OUT_DIR, n, si, sr[si].Base);
                                    wrote = DumpRegionToFile(proc, sr[si].Base, (ULONG)sr[si].Size, buf, path);
                                    if (wrote) mb += wrote / (1024*1024);
                                }
                                KF("[mdump] snap %lu small total=%lu MB regions=%lu\n", n, mb, sn);
                                ExFreePoolWithTag(sr, 'sreg');
                            }
                        }
                        else if (p[0] == 'm' || p[0] == 'M') {
                            for (k = 0; k < modN; k++) {
                                WCHAR path[128];
                                RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%ws%lu_mod%lu.bin", OUT_DIR, n, k);
                                if (DumpRegionToFile(proc, modData[k], modSz[k], buf, path))
                                    KF("[mdump] snap %lu mod%lu va=0x%llX\n", n, k, modData[k]);
                            }
                        } else if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
                            U64 va = 0; U64 sz = 0; ULONG wrote2 = 0;
                            p += 2;
                            while (p < le) { UCHAR c = *p; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break;
                                va = va * 16 + d; p++; }
                            while (p < le && *p == ' ') p++;
                            if (p + 1 < le && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
                            while (p < le) { UCHAR c = *p; U64 d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
                                else break;
                                sz = sz * 16 + d; p++; }
                            if (va && sz) {
                                WCHAR path[128];
                                RtlStringCchPrintfW(path, RTL_NUMBER_OF(path), L"%ws%lu_%llX.bin", OUT_DIR, n, va);
                                wrote2 = DumpRegionToFile(proc, va, (ULONG)sz, buf, path);
                                if (wrote2 == 0) KF("[mdump] req FAIL va=0x%llX size=0x%llX\n", va, sz);
                                if (wrote2)
                                    KF("[mdump] snap %lu va=0x%llX size=0x%llX\n", n, va, sz);
                            }
                        }
                    }
                    p = le;
                    while (p < end && (*p == '\r' || *p == '\n')) p++;
                }   /* while 循环收尾（之前误删）*/
                if (!(len >= 3 && req[0] == 0x72 && req[1] == 0x64 && req[2] == 0x6d)) {
                    CHAR ack[256];
                    RtlStringCchPrintfA(ack, RTL_NUMBER_OF(ack),
                                        "id=%lu lines=%lu status=done\n", n, n);
                    WA(ACK_FILE, ack, (ULONG)strlen(ack));
                    KF("[mdump] req %lu done\n", n);
                }
            } else {
                K("[mdump] req: read/deleted failed\n");
            }
        }
        if (!FilePresent(REQ_FILE)) SleepMs(2);   /* 有请求时立刻处理，空闲才睡 2ms（1ms 纯睡会让内核空转抢 CPU） */
        if ((++hb % 600) == 0) K("[mdump] req loop alive\n");
    }
}

/* ---------- ESP: publish camera/player state to a feed file every 16ms ---------- */
#define FEED_FILE L"\\??\\C:\\ProgramData\\sc_feed.bin"

typedef struct _EINFO {
    ULONG Hp;
    ULONG HpMax;
    ULONG Sh;
    ULONG ShMax;
    UCHAR Team;
    UCHAR Life;
    UCHAR NameLen;
    UCHAR Flags;
    CHAR  Name[20];
} EINFO;   /* 36 ?? */

typedef struct _FEED {
    ULONG Magic;        /* 'FEED' */
    ULONG Version;      /* 4 */
    float Cam[3];
    float Ang[3];
    float Pos[3];
    ULONG Count;        /* players of the same class */
    ULONG Ok;
    U64   Inst;
    float Ent[FEED_MAX_ENT][3];
    EINFO Info[FEED_MAX_ENT];
} FEED;


/* ================= 共享内存发布器（overlay 用）================= */
#define SHM_NAME  L"\\BaseNamedObjects\\mdump_shmV1"
#define SHM_SIZE  0x20000
#define SHM_MAGIC 0x4853444DUL   /* 'MDSH' */
#define SHM_MAXENT 256
#define SHM_BONEMAX 18

#pragma pack(push, 8)
typedef struct _SHM_ENT {
    U64   Inst;        /* +0x00 */
    float X, Y, Z;     /* +0x08 */
    INT32 Hp;          /* +0x14 */
    INT32 Team;        /* +0x18 */
    ULONG Kind;        /* +0x1C  0=玩家 1=物资 2=交互物 3=其它 */
    CHAR  Name[24];    /* +0x20  m_iSignifierName 截断 */
    ULONG Pad[2];      /* +0x38 */
} SHM_ENT;             /* 64 字节 */

typedef struct _SHM {
    volatile LONG Seq;    /* +0x00 奇数=正在写 */
    ULONG  Magic;         /* +0x04 */
    ULONG  Version;       /* +0x08 */
    ULONG  Count;         /* +0x0C */
    float  Cam[3];        /* +0x10 */
    float  Ang[3];        /* +0x1C */
    float  Pos[3];        /* +0x28 */
    ULONG  Pad0;          /* +0x34 */
    U64    LocalInst;     /* +0x38 */
    U64    Tick;          /* +0x40 */
    ULONG  Ok;            /* +0x48 */
    ULONG  Pad1;          /* +0x4C */
    SHM_ENT Ent[SHM_MAXENT];
    /* +0x4050 recoil block: raw punch angles handed to the user-mode mover.
     * The driver only READS game memory; all mouse output happens in
     * user mode via SendInput.                                         */
    float   Punch[3];      /* m_vecPunchWeapon_Angle                */
    float   View[3];       /* current view angles (pitch, yaw, roll) */
    ULONG   RecoilOk;      /* 1 = punch readable this tick          */
    ULONG   RecoilPad;            /* +0x50  64*32 = 0x800  */
    ULONG   BoneOk[SHM_MAXENT];         /* +0x850 64*4  = 0x100  */
    float   Bones[SHM_MAXENT][SHM_BONEMAX][3]; /* +0x950 64*18*3*4 = 0x3600 */
} SHM;
#pragma pack(pop)

static HANDLE g_shmH = NULL;
static PVOID  g_shmV = NULL;
static SHM*   g_shm  = NULL;

static NTSTATUS ShmMapNamed(const WCHAR* name, SIZE_T size, HANDLE* outH, PVOID* outV)
{
    UNICODE_STRING nm; OBJECT_ATTRIBUTES oa; LARGE_INTEGER mx;
    NTSTATUS st; SIZE_T vs = size;
    HANDLE h = NULL;

    RtlInitUnicodeString(&nm, (PWSTR)name);
    InitializeObjectAttributes(&oa, &nm, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    mx.QuadPart = (LONGLONG)size;
    st = ZwCreateSection(&h, SECTION_ALL_ACCESS, &oa, &mx, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st)) {
        if (!NT_SUCCESS(ZwOpenSection(&h, SECTION_ALL_ACCESS, &oa))) return st;
    }
    {
        PVOID secObj = NULL;
        st = ObReferenceObjectByHandle(h, SECTION_ALL_ACCESS, NULL, KernelMode, &secObj, NULL);
        if (!NT_SUCCESS(st) || !secObj) { ZwClose(h); return st; }
        vs = size;
        st = MmMapViewInSystemSpace(secObj, outV, &vs);
        ObDereferenceObject(secObj);
        if (!NT_SUCCESS(st) || !*outV) { ZwClose(h); *outV = NULL; return st; }
    }
    *outH = h;
    return STATUS_SUCCESS;
}

/* 每代实例创建自己的段 \BaseNamedObjects\mdump_shm_v<BUILD_GEN>，
 * 并把代号写进 \BaseNamedObjects\mdump_shm_current。
 * 这样旧实例（无法卸载）继续写自己的段也不会污染新实例的数据。
 */
static BOOLEAN ShmInit(void)
{
    WCHAR nameBuf[64];
    const WCHAR* pre = L"\\BaseNamedObjects\\mdump_shm_v";
    ULONG i = 0, gen = (ULONG)BUILD_GEN;
    WCHAR dg[8]; ULONG gl = 0;

    if (g_shm) return TRUE;

    while (pre[i] && i < 40) { nameBuf[i] = pre[i]; i++; }
    do { dg[gl++] = (WCHAR)(L'0' + (gen % 10)); gen /= 10; } while (gen);
    while (gl) nameBuf[i++] = dg[--gl];
    nameBuf[i] = 0;

    if (!NT_SUCCESS(ShmMapNamed(nameBuf, SHM_SIZE, &g_shmH, &g_shmV))) {
        K("[shm] map own section failed\n");
        g_shmH = NULL; g_shmV = NULL; return FALSE;
    }
    RtlZeroMemory(g_shmV, SHM_SIZE);
    g_shm = (SHM*)g_shmV;
    g_shm->Magic = SHM_MAGIC;
    g_shm->Version = 3;   /* 3 = + recoil block at 0x4050 */
    KF("[shm] own section ready view=%p gen=%lu\n", g_shmV, (ULONG)BUILD_GEN);

    /* 发布当前代号 */
    {
        HANDLE ch = NULL; PVOID cv = NULL;
        if (NT_SUCCESS(ShmMapNamed(L"\\BaseNamedObjects\\mdump_shm_current", 0x1000, &ch, &cv)) && cv) {
            *(ULONG*)((PUCHAR)cv + 0) = SHM_MAGIC;
            *(ULONG*)((PUCHAR)cv + 4) = (ULONG)BUILD_GEN;
            KF("[shm] current gen published = %lu\n", (ULONG)BUILD_GEN);
        } else {
            K("[shm] publish current failed\n");
        }
    }
    return TRUE;
}


#define ENT_STRIDE       0x20ULL
#define OFF_CAMERA       0x1F78ULL
#define OFF_ANGLES       0x1F84ULL
#define OFF_ORIGIN       0x376CULL

int _fltused = 0;
NTSYSAPI NTSTATUS NTAPI PsGetProcessExitStatus(PEPROCESS Process);
static NTSTATUS MemRead(PEPROCESS proc, U64 va, PVOID dst, SIZE_T len);

static NTSTATUS MemRead(PEPROCESS proc, U64 va, PVOID dst, SIZE_T len)
{
    SIZE_T done = 0;
    /* 用户态地址范围校验：内核地址/低地址交给 MmCopyVirtualMemory 会触发
       0x50 PAGE_FAULT_IN_NONPAGED_AREA 蓝屏（实测 va=0xFFFFFFFF00000008） */
    if (va < 0x10000 || va >= 0x00007FFFFFFF0000ULL) return STATUS_ACCESS_VIOLATION;
    return SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)va, PsGetCurrentProcess(), dst, len, KernelMode, &done);
}



static NTSTATUS MemWrite(PEPROCESS proc, U64 va, PVOID src, SIZE_T len)
{
    /* ===== 纯只读模式 =====
     * 本项目走「驱动只读 + 共享内存 + 外部 overlay」的架构，
     * 完全不需要写游戏内存。这里做入口级硬拦截，
     * 无论哪条遗留路径（glow/aim/team/byte patch）想写都写不进去。
     * 拦截次数计入 g_wrBlocked，成功次数计入 g_wrDone，都必须是 0。 */
    if (g_readOnly) {
        if (g_wrBlocked < 0xFFFFFFFFu) g_wrBlocked++;
        return STATUS_ACCESS_DENIED;
    }
    SIZE_T done = 0;
    {
        NTSTATUS st2 = SafeMmCopyVirtualMemory(PsGetCurrentProcess(), src, proc, (PVOID)(ULONG_PTR)va, len, KernelMode, &done);
        if (NT_SUCCESS(st2) && g_wrDone < 0xFFFFFFFFu) g_wrDone++;
        return st2;
    }
}

static ULONG HexNib(UCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') return (c | 0x20) - 'a' + 10;
    return 0xFF;
}

/* w 0x<va> <hexbytes>   e.g.  w 0x1234ABCD 0102FF  */
static VOID WriteVa(PEPROCESS proc, UCHAR* p, UCHAR* le)
{
    U64 va = 0;
    UCHAR* q = p;
    UCHAR bytes[64];
    ULONG  n = 0, hi, lo;
    NTSTATUS st;

    while (q < le && *q != ' ') q++;
    while (q < le && *q == ' ') q++;
    if (q + 1 < le && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
    while (q < le) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') d = (c | 0x20) - 'a' + 10;
        else break;
        va = va * 16 + d; q++;
    }
    while (q < le && *q == ' ') q++;
    while (q < le && n < sizeof(bytes)) {
        hi = HexNib(*q); if (hi == 0xFF) break;
        lo = (q + 1 < le) ? HexNib(q[1]) : 0xFF; if (lo == 0xFF) break;
        bytes[n++] = (UCHAR)((hi << 4) | lo);
        q += 2;
    }
    if (!va || !n) { K("[mdump] w: bad args\n"); return; }
    st = MemWrite(proc, va, bytes, n);
    KF("[mdump] w 0x%llX len=%lu status=0x%X\n", va, n, st);
}

static ULONG StartsWithStr(const char* hay, const char* needle)
{
    return hay && needle && strncmp(hay, needle, strlen(needle)) == 0;
}
static ULONG ContainsStr(const char* hay, const char* needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* collect instances whose vtable equals the local player's (other C_Player) */
/* Scan all instances for a plausible world position at entity+0x978 */

/* ================= batch class tooling ================= */
#define CLS_MAX 512
typedef struct _CLSREC { U64 Vt; ULONG Count; U64 Sample[3]; } CLSREC;

static CHAR* AppendFmt(CHAR* p, CHAR* end, const CHAR* fmt, ...)
{
    CHAR tmp[256];
    va_list ap;
    size_t n = 0;
    va_start(ap, fmt);
    p = AppendFmtV(p, end, fmt, ap);
    va_end(ap);
    (void)tmp; (void)n;
    return p;
}

/* float -> 十进制字符串。内核 printf 不支持 %f，这里手动实现。
 * dec >= 0 表示小数位数（最多 6） */
static VOID F2S(float v, int dec, CHAR* out, int outLen)
{
    CHAR  buf[80];
    CHAR* q = buf;
    ULONG ip, scale, fp, i;
    int   neg = 0;

    if (outLen <= 0) return;
    out[0] = 0;
    if (v != v) { RtlStringCchCopyA(out, (size_t)outLen, "nan"); return; }
    if (v > 3.0e9f)  { RtlStringCchCopyA(out, (size_t)outLen, "inf");  return; }
    if (v < -3.0e9f) { RtlStringCchCopyA(out, (size_t)outLen, "-inf"); return; }
    if (dec < 0) dec = 0;
    if (dec > 6) dec = 6;

    if (v < 0.0f) { neg = 1; v = -v; }

    scale = 1;
    for (i = 0; i < (ULONG)dec; i++) scale *= 10;

    ip = (ULONG)v;
    fp = (ULONG)((v - (float)ip) * (float)scale + 0.5f);
    if (fp >= scale) { fp -= scale; ip++; }

    if (neg) *q++ = '-';
    /* 整数部分（倒序写入再翻转） */
    {
        CHAR iv[24];
        int  ii = 0;
        if (ip == 0) iv[ii++] = '0';
        while (ip && ii < 23) { iv[ii++] = (CHAR)('0' + (ip % 10)); ip /= 10; }
        while (ii > 0) *q++ = iv[--ii];
    }
    if (dec > 0) {
        CHAR fv[8];
        int  ii;
        *q++ = '.';
        for (ii = dec - 1; ii >= 0; ii--) { fv[ii] = (CHAR)('0' + (fp % 10)); fp /= 10; }
        for (ii = 0; ii < dec; ii++) *q++ = fv[ii];
    }
    *q = 0;
    RtlStringCchCopyA(out, (size_t)outLen, buf);
}

/* 支持 %f / %.Nf 的格式化；其余转换交给 RtlStringCchPrintfA 单参数处理 */
static CHAR* AppendFmtV(CHAR* p, CHAR* end, const CHAR* fmt, va_list ap)
{
    while (*fmt && p < end) {
        CHAR  spec[24];
        CHAR  tmp[160];
        int   si = 0;
        int   prec = -1;
        int   lcount = 0;
        char  conv;

        if (*fmt != '%') { *p++ = *fmt++; continue; }
        if (fmt[1] == '%') { *p++ = '%'; fmt += 2; continue; }

        spec[si++] = *fmt++;                       /* '%' */
        while (*fmt && (*fmt == '-' || *fmt == '+' || *fmt == ' ' ||
                        *fmt == '#' || *fmt == '0') && si < 8) spec[si++] = *fmt++;
        if (*fmt == '.') {
            spec[si++] = *fmt++;
            prec = 0;
            while (*fmt >= '0' && *fmt <= '9' && si < 12) {
                prec = prec * 10 + (*fmt - '0');
                spec[si++] = *fmt++;
            }
        }
        while (*fmt >= '0' && *fmt <= '9' && si < 14) spec[si++] = *fmt++;
        while (*fmt == 'l' && si < 18) { lcount++; spec[si++] = *fmt++; }
        conv = *fmt ? *fmt++ : 0;
        if (conv && conv != 'f' && conv != 'F') spec[si++] = conv;
        spec[si] = 0;

        if (conv == 'f' || conv == 'F') {
            double d = va_arg(ap, double);
            F2S((float)d, prec < 0 ? 6 : prec, tmp, (int)sizeof(tmp));
        } else if (conv == 'd' || conv == 'i') {
            if (lcount >= 2) {
                long long v = va_arg(ap, long long);
                RtlStringCchPrintfA(tmp, sizeof(tmp), spec, v);
            } else {
                int v = va_arg(ap, int);
                if (lcount == 1) {
                    CHAR s2[24]; int k = 0, m2 = 0;
                    s2[k++] = '%';
                    while (spec[m2] && spec[m2] != 'l' && k < 20) s2[k++] = spec[m2++];
                    if (spec[m2] == 'l') m2++;
                    while (spec[m2] && k < 20) s2[k++] = spec[m2++];
                    s2[k] = 0;
                    RtlStringCchPrintfA(tmp, sizeof(tmp), s2, v);
                } else {
                    RtlStringCchPrintfA(tmp, sizeof(tmp), spec, v);
                }
            }
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            if (lcount >= 2) {
                unsigned __int64 v = va_arg(ap, unsigned __int64);
                RtlStringCchPrintfA(tmp, sizeof(tmp), spec, v);
            } else {
                unsigned int v = va_arg(ap, unsigned int);
                /* RtlStringCchPrintfA 不认 'l' 修饰符（32 位时等同无修饰）
                 * 传 "%lu" 会输出字面 'u' ⇒ 去掉 l 再格式化 */
                RtlStringCchPrintfA(tmp, sizeof(tmp), spec + 0, v);
                if (tmp[0] == 0 || (tmp[0] == 'u' && tmp[1] == 0)) {
                    CHAR s2[24]; int k = 0, m2 = 0;
                    s2[k++] = '%';
                    while (spec[m2] && spec[m2] != 'l' && k < 20) s2[k++] = spec[m2++];
                    if (spec[m2] == 'l') m2++;
                    while (spec[m2] && k < 20) s2[k++] = spec[m2++];
                    s2[k] = 0;
                    RtlStringCchPrintfA(tmp, sizeof(tmp), s2, v);
                }
            }
        } else if (conv == 'c') {
            int v = va_arg(ap, int); tmp[0] = (CHAR)v; tmp[1] = 0;
        } else if (conv == 's') {
            char* v = va_arg(ap, char*); RtlStringCchPrintfA(tmp, sizeof(tmp), spec, v ? v : (char*)"(null)");
        } else if (conv == 'p') {
            void* v = va_arg(ap, void*); RtlStringCchPrintfA(tmp, sizeof(tmp), spec, v);
        } else {
            tmp[0] = 0;
        }

        {   CHAR* t = tmp;
            while (*t && p < end) *p++ = *t++;
        }
    }
    if (p <= end) *p = 0;
    return p;
}

/* ?????????? vtable ???cls ?????ent ??????? + ?? */
static VOID ClassPass(PEPROCESS proc, U64 arrVa, PUCHAR buf, U64 wantVt, BOOLEAN census)
{
    CLSREC* rec = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(CLSREC) * CLS_MAX, 'clsr');
    CHAR*    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'clst');
    ULONG    ncls = 0, off;
    CHAR*    w;

    if (!rec || !txt) { if (rec) ExFreePoolWithTag(rec,'clsr'); if (txt) ExFreePoolWithTag(txt,'clst'); return; }
    RtlZeroMemory(rec, sizeof(CLSREC) * CLS_MAX);
    RtlZeroMemory(txt, 0x10000);
    w = txt; w[0] = 0;

    for (off = 0; off < 0x200000; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || !vt) continue;

            if (!census) {
                float v[3];
                if (vt != wantVt) continue;
                RtlZeroMemory(v, sizeof(v));
                MemRead(proc, inst + 0x978, v, 12);
                w = AppendFmt(w, txt + 0x10000, "0x%llX 0x%llX %.2f %.2f %.2f\n",
                              inst, vt, v[0], v[1], v[2]);
                continue;
            }
            {   ULONG i;
                for (i = 0; i < ncls; i++) if (rec[i].Vt == vt) break;
                if (i == ncls) {
                    if (ncls >= CLS_MAX) continue;
                    rec[ncls].Vt = vt; rec[ncls].Count = 0;
                    ncls++;
                }
                if (rec[i].Count < 3) rec[i].Sample[rec[i].Count] = inst;
                rec[i].Count++;
            }
        }
    }

    if (census) {
        ULONG i, j;
        for (i = 0; i < ncls; i++)
            for (j = i + 1; j < ncls; j++)
                if (rec[j].Count > rec[i].Count) { CLSREC t = rec[i]; rec[i] = rec[j]; rec[j] = t; }
        w = AppendFmt(w, txt + 0x10000, "# classes=%lu\n", ncls);
        for (i = 0; i < ncls && i < 200; i++)
            w = AppendFmt(w, txt + 0x10000, "0x%llX %lu 0x%llX 0x%llX 0x%llX\n",
                          rec[i].Vt, rec[i].Count, rec[i].Sample[0], rec[i].Sample[1], rec[i].Sample[2]);
        WriteFileAt(L"\\??\\C:\\ProgramData\\sc_classes.txt", txt,
                    (ULONG)(w - txt) + 1);
        KF("[mdump] cls done classes=%lu\n", ncls);
    } else {
        WriteFileAt(L"\\??\\C:\\ProgramData\\sc_ents.txt", txt, (ULONG)(w - txt) + 1);
        KF("[mdump] ent done vt=0x%llX bytes=%Id\n", wantVt, (INT_PTR)(w - txt));
    }
    ExFreePoolWithTag(txt, 'clst');
    ExFreePoolWithTag(rec, 'clsr');
}

static ULONG ScanWorldPos(PEPROCESS proc, U64 arrVa, const float cam[3], float out[][3], ULONG max)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'scnW');
    ULONG found = 0;
    U64 off;
    if (!buf) return 0;
    for (off = 0; off < 0x200000 && found < max; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000 && found < max; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            float p[3];
            float dx, dy, dz, d2;
            U64 vt = 0;
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!ReadEntPos(proc, inst, p)) continue;
            dx = p[0]-cam[0]; dy = p[1]-cam[1]; dz = p[2]-cam[2];
            d2 = dx*dx + dy*dy + dz*dz;
            if (d2 < 400.0f || d2 > 4.0e9f) continue;   /* 0.4m ~ 1100m???????? */
            out[found][0] = p[0]; out[found][1] = p[1]; out[found][2] = p[2];
            found++;
        }
    }
    ExFreePoolWithTag(buf, 'scnW');
    return found;
}

/* cached entity addresses: rebuilt occasionally, positions refreshed every tick */


/* ?????????????????? keep ? */
static VOID NearestSort(U64* addr, float* dist, ULONG n, ULONG keep)
{
    ULONG i, j;
    for (i = 1; i < n; i++) {
        U64  a = addr[i];
        float d = dist[i];
        j = i;
        while (j > 0 && dist[j - 1] > d) {
            addr[j] = addr[j - 1];
            dist[j] = dist[j - 1];
            j--;
        }
        addr[j] = a;
        dist[j] = d;
    }
    if (n > keep) {
        for (i = keep; i < n; i++) { addr[i] = 0; dist[i] = 0; }
    }
}


/* ?????????????????????????
 *   ????? / ??? : +0x978
 *   ??????        : +0x7830
 *   ????            : +0x376C
 * ????????????? */
/* 单个偏移尝试：读 12 字节 vec3 并做合理性校验 */
static BOOLEAN TryPosAt(PEPROCESS proc, U64 inst, ULONG off, float* out)
{
    float t[3];
    if (!NT_SUCCESS(MemRead(proc, inst + off, t, 12))) return FALSE;
    if (t[0] != t[0] || t[1] != t[1] || t[2] != t[2]) return FALSE;
    if (t[0] < -60000.0f || t[0] > 60000.0f) return FALSE;
    if (t[1] < -60000.0f || t[1] > 60000.0f) return FALSE;
    if (t[2] < -60000.0f || t[2] > 60000.0f) return FALSE;
    if (t[0] > -1.0f && t[0] < 1.0f && t[1] > -1.0f && t[1] < 1.0f) return FALSE;
    out[0] = t[0]; out[1] = t[1]; out[2] = t[2];
    return TRUE;
}

static BOOLEAN ReadEntPos(PEPROCESS proc, U64 inst, float* out)
{
    static const ULONG kOff[3] = { 0x978, 0x7830, 0x376C };
    ULONG i;

    /* possel candidate first, fall back to default chain */
    if (g_posOff) {
        if (TryPosAt(proc, inst, g_posOff, out)) {
            if (g_posHit[0] < 0xFFFFFFFFu) g_posHit[0]++;
            return TRUE;
        }
    }
    for (i = 0; i < 3; i++) {
        if (TryPosAt(proc, inst, kOff[i], out)) {
            if (g_posHit[1] < 0xFFFFFFFFu) g_posHit[1]++;
            return TRUE;
        }
    }
    return FALSE;
}

static VOID RebuildEntAddrs(PEPROCESS proc, U64 arrVa, const float cam[3], U64 wantVt)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'rebA');
    static U64   s_candAddr[256];
    static float s_candDist[256];
    ULONG found = 0;
    U64 off;
    if (!buf) return;
    for (off = 0; off < 0x200000 && found < 64; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000 && found < 64; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            float p[3];
            float dx, dy, dz, d2;
            U64 vt = 0;
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            /* ???"???"??????????????????? npc_dummie??
             * ???????????????????????
             * ???????????????? */
            if (wantVt) {
                if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || !vt) continue;
                if (vt != wantVt && vt != g_vtExtra && vt != g_vtExtra2
                    && vt != g_vtExtra3 && vt != g_vtExtra4) continue;
            }
            if (!ReadEntPos(proc, inst, p)) continue;
            if (p[0] > -1.0f && p[0] < 1.0f && p[1] > -1.0f && p[1] < 1.0f) continue;
            dx = p[0]-cam[0]; dy = p[1]-cam[1]; dz = p[2]-cam[2];
            d2 = dx*dx + dy*dy + dz*dz;
            if (d2 < 400.0f || d2 > 4.0e9f) continue;   /* 0.4m ~ 1100m???????? */
            if (found < 256) {
                s_candAddr[found] = inst;
                s_candDist[found] = d2;
                found++;
            }
        }
    }
    NearestSort(s_candAddr, s_candDist, found, 64);
    {
        ULONG k2;
        ULONG keep = found > 64 ? 64 : found;
        g_entAddrCount = 0;
        for (k2 = 0; k2 < keep; k2++) {
            if (!s_candAddr[k2]) break;
            g_entAddr[g_entAddrCount++] = s_candAddr[k2];
        }
    }
    ExFreePoolWithTag(buf, 'rebA');
}

static ULONG RefreshEntPositions(PEPROCESS proc, const float cam[3], float out[][3], EINFO* info, ULONG max, U64 wantVt)
{
    ULONG i, n = 0;
    for (i = 0; i < g_entAddrCount && n < max; i++) {
        float p[3];
        float dx, dy, dz;
        UCHAR blk[0x520];
        if (!ReadEntPos(proc, g_entAddr[i], p)) continue;
        dx = p[0]-cam[0]; dy = p[1]-cam[1]; dz = p[2]-cam[2];
        if (dx*dx + dy*dy + dz*dz < 400.0f) continue;
        out[n][0] = p[0]; out[n][1] = p[1]; out[n][2] = p[2];
        /* ??? 0x520 ???????????+0x18C ~ +0x69C? */
        RtlZeroMemory(info[n].Name, sizeof(info[n].Name));
        info[n].Hp = info[n].HpMax = info[n].Sh = info[n].ShMax = 0;
        info[n].Team = 0; info[n].Life = 0; info[n].NameLen = 0; info[n].Flags = 0;
        {
            U64 vt = 0;
            BOOLEAN isPlayer = FALSE;
            if (NT_SUCCESS(MemRead(proc, g_entAddr[i], &vt, 8)) && vt) {
                if (wantVt && vt == wantVt) isPlayer = TRUE;
                if (g_vtExtra && vt == g_vtExtra) isPlayer = TRUE;
            }
            if (isPlayer && NT_SUCCESS(MemRead(proc, g_entAddr[i] + 0x18C, blk, sizeof(blk)))) {
            info[n].Sh    = *(ULONG*)(blk + 0x000);   /* +0x18C m_shieldHealth */
            info[n].ShMax = *(ULONG*)(blk + 0x004);   /* +0x190 m_shieldHealthMax */
            info[n].Hp    = *(ULONG*)(blk + 0x1A4);   /* +0x330 m_iHealth */
            info[n].HpMax = *(ULONG*)(blk + 0x2E4);   /* +0x470 m_iMaxHealth */
            info[n].Team  = *(UCHAR*)(blk + 0x1B4);   /* +0x340 m_iTeamNum */
            info[n].Life  = *(UCHAR*)(blk + 0x50C);   /* +0x698 m_lifeState */
            {
                ULONG k;
                for (k = 0; k < sizeof(info[n].Name) - 1; k++) {
                    UCHAR c = *(UCHAR*)(blk + 0x2F5 + k);   /* +0x481 m_iName */
                    if (c < 32 || c > 126) break;
                    info[n].Name[k] = (CHAR)c;
                    info[n].NameLen++;
                }
                info[n].Name[info[n].NameLen] = 0;
            }
                info[n].Flags = 1;
            }
        }
        n++;
    }
    return n;
}

static ULONG ScanSameClass(PEPROCESS proc, U64 arrVa, U64 vt, U64 self, float out[][3], ULONG max)
{
    PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'scnS');
    ULONG found = 0;
    U64 off;
    if (!buf) return 0;
    for (off = 0; off < 0x200000 && found < max; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000 && found < max; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 ivt = 0;
            float p[3];
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (inst == self) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &ivt, 8)) || ivt != vt) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x376C, p, 12))) continue;
            if (!(p[0] > -100000.0f && p[0] < 100000.0f && p[1] > -100000.0f && p[1] < 100000.0f)) continue;
            out[found][0] = p[0]; out[found][1] = p[1]; out[found][2] = p[2];
            found++;
        }
    }
    ExFreePoolWithTag(buf, 'scnS');
    return found;
}


static U64 g_modBase = 0;

static U64 ComputeModBase(PEPROCESS proc, PCWSTR name)
{
    U64 modBase = 0;
    KAPC_STATE apc; PPEB peb;
    KeStackAttachProcess(proc, &apc);
    peb = (PPEB)PsGetProcessPeb(proc);
    if (peb) {
        PVOID ldr = *(PVOID*)((PUCHAR)peb + 0x18);
        if (ldr) {
            LIST_ENTRY* head = (LIST_ENTRY*)((PUCHAR)ldr + 0x10);
            LIST_ENTRY* cur;
            UNICODE_STRING want;
            RtlInitUnicodeString(&want, name);
            for (cur = head->Flink; cur != head && cur; cur = cur->Flink) {
                PUCHAR e = (PUCHAR)cur; UNICODE_STRING bn;
                bn.Length = *(USHORT*)(e + 0x58); bn.MaximumLength = bn.Length;
                bn.Buffer = *(PWCH*)(e + 0x60);
                if (bn.Buffer && bn.Length && RtlEqualUnicodeString(&bn, &want, TRUE)) {
                    modBase = *(U64*)(e + 0x30); break;
                }
            }
        }
    }
    KeUnstackDetachProcess(&apc);
    return modBase;
}

/* ?????????????????????? */
static BOOLEAN TryReattach(void)
{
    LARGE_INTEGER ct; ULONG pid; PEPROCESS np = NULL; U64 nb;
    RtlZeroMemory(&ct, sizeof(ct));
    pid = FindPid(L"wgprojectm.exe", &ct);
    if (!pid) return FALSE;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &np))) return FALSE;
    if (PsGetProcessExitStatus(np) != STATUS_PENDING) { ObDereferenceObject(np); return FALSE; }
    nb = ComputeModBase(np, L"wgprojectm.exe");
    if (!nb) { ObDereferenceObject(np); return FALSE; }
    if (g_espProc) ObDereferenceObject(g_espProc);
    g_espProc = np;
    g_modBase = nb;
    if (!g_vtManual) {
        g_vtExtra  = nb + RVA_VT_NPC_DUMMIE;
        g_vtExtra2 = nb + RVA_VT_PLAYER;
        KF("[mdump] vtExtra reattach = 0x%llX / 0x%llX\n", g_vtExtra, g_vtExtra2);
    }
    KF("[mdump] reattached pid=%lu base=0x%llX\n", pid, nb);
    return TRUE;
}


/* ??????????????
 * ???????? parity???????????? contexts/focused/fade? */

/* ================= 整行高亮样式（HighlightSettings_t, stride 0x34）=================
 * 依据 UC [DX12] Highlight System 帖：
 *   +0x00 uint32 functionBits = {insideFunction, outsideFunction, outlineRadius, state|shouldDraw|postProcess}
 *   +0x04 Color color  (3 float)
 *   +0x10 Color color2 (3 float)
 *   +0x1C float nearFadeDist
 *   +0x20 float farFadeDist
 *   +0x24 uint32 focusedInside
 *   +0x28 uint32 focusedOutside
 *   +0x2C uint32 Flags          (eHIGHLIGHT_FLAG)
 *   +0x30 uint32 DrawFunc       (eHIGHLIGHT_VIS)
 *
 * 我们原来只改 RGB，Flags/DrawFunc/farFadeDist 全是行 50 的原生值，
 * 那些值带着视线检查/队伍要求/远距离淡出 —— 这就是高亮"有时出有时不出"的根因。
 */

static BOOLEAN PrefixIs(const UCHAR* p, const UCHAR* end, const char* tag)
{
    while (*tag) {
        if (p >= end || ((*p | 0x20) != (UCHAR)(*tag | 0x20))) return FALSE;
        p++; tag++;
    }
    return TRUE;
}

static U64 ParseHexU64(const UCHAR** pq, const UCHAR* end)
{
    const UCHAR* q = *pq;
    U64 v = 0;
    while (q < end && (*q == ' ' || *q == '\t')) q++;
    if (q + 1 < end && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
    while (q < end) {
        UCHAR c = *q; U64 d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
        else break;
        v = v * 16 + d; q++;
    }
    *pq = q;
    return v;
}

static U64 ParseNumU64(const UCHAR** pq, const UCHAR* end)
{
    const UCHAR* q = *pq;
    U64 v = 0;
    while (q < end && (*q == ' ' || *q == '\t')) q++;
    if (q + 1 < end && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
        q += 2;
        while (q < end) {
            UCHAR c = *q; U64 d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
            else break;
            v = v * 16 + d; q++;
        }
    } else {
        while (q < end && *q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; }
    }
    *pq = q;
    return v;
}

static BOOLEAN ParseUOpt(const UCHAR** pp, const UCHAR* end, ULONG* out)
{
    const UCHAR* p = *pp;
    ULONG v = 0; BOOLEAN seen = FALSE;
    while (p < end && *p == ' ') p++;
    while (p < end) {
        UCHAR c = *p;
        if (c >= '0' && c <= '9') { v = v * 10 + (ULONG)(c - '0'); seen = TRUE; p++; }
        else break;
    }
    *pp = p;
    if (seen) *out = v;
    return seen;
}


/* 带符号整数解析（支持前导负号），用于高度差等可负参数 */
static BOOLEAN ParseIOpt(const UCHAR** pp, const UCHAR* end, int* out)
{
    const UCHAR* p = *pp;
    BOOLEAN neg = FALSE, seen = FALSE;
    int v = 0;
    while (p < end && *p == ' ') p++;
    if (p < end && *p == '-') { neg = TRUE; p++; }
    else if (p < end && *p == '+') { p++; }
    while (p < end) {
        UCHAR c = *p;
        if (c >= '0' && c <= '9') {
            if (v < 100000) v = v * 10 + (int)(c - '0');
            seen = TRUE; p++;
        } else break;
    }
    *pp = p;
    if (seen) *out = neg ? -v : v;
    return seen;
}

static BOOLEAN GlowRowAddr(PEPROCESS proc, U64 globalVa, ULONG row, U64* entry)
{
    U64 tbl = 0;
    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) return FALSE;
    *entry = tbl + (U64)row * 0x34ULL;
    return TRUE;
}

/* 整行写入：保留 functionBits 的 mode 位，强制 shouldDraw|postProcess，清掉距离/视线限制 */
static VOID GlowSetupRow(PEPROCESS proc, U64 globalVa, ULONG row,
                         float r, float g, float b, ULONG flags, ULONG vis)
{
    U64 e = 0;
    ULONG bits = 0;
    float nf = 0.0f, ff = 200000.0f;

    if (!GlowRowAddr(proc, globalVa, row, &e)) {
        K("[mdump] glowrow: table ptr null\n");
        return;
    }
    if (!NT_SUCCESS(MemRead(proc, e, &bits, 4))) bits = 0xC040670Fu;   /* 行 50 原生值兜底 */
    {
        UCHAR b0 = (UCHAR)(bits & 0xFF);            /* insideFunction  */
        UCHAR b1 = (UCHAR)((bits >> 8) & 0xFF);     /* outsideFunction */
        UCHAR b2 = (UCHAR)((bits >> 16) & 0xFF);    /* outlineRadius   */
        UCHAR b3 = (UCHAR)((bits >> 24) & 0xFF);    /* state|draw|pp   */
        if (b2 == 0) b2 = 0x40;                     /* 半径 0 = 画不出来 */
        b3 |= 0xC0;                                 /* shouldDraw | postProcess */
        bits = (ULONG)b0 | ((ULONG)b1 << 8) | ((ULONG)b2 << 16) | ((ULONG)b3 << 24);
    }
    MemWrite(proc, e + 0x00, &bits, 4);
    MemWrite(proc, e + 0x04, &r, 4);
    MemWrite(proc, e + 0x08, &g, 4);
    MemWrite(proc, e + 0x0C, &b, 4);
    /* +0x10/+0x14/+0x18 不再默认写入：
     * 行 50 的 functionBits=0xC040670F → inside=15 / outside=103
     * 与 void_vision_self 配置一致，其 param1={0.5,600,1000} 不是颜色
     * 覆盖成 RGB 会破坏该效果的参数 → 需要时用 glowparam 显式设置 */
    if (g_writeParam1) {
        MemWrite(proc, e + 0x10, &g_param1[0], 4);
        MemWrite(proc, e + 0x14, &g_param1[1], 4);
        MemWrite(proc, e + 0x18, &g_param1[2], 4);
    }
    MemWrite(proc, e + 0x1C, &nf, 4);               /* nearFadeDist = 0  */
    MemWrite(proc, e + 0x20, &ff, 4);               /* farFadeDist  = 200000 */
    if (g_writeFlags) MemWrite(proc, e + 0x2C, &flags, 4);
    if (g_writeVis)   MemWrite(proc, e + 0x30, &vis, 4);
    KF("[mdump] glowrow row=%lu rgb=(%ld,%ld,%ld) flags=0x%X vis=%lu bits=0x%08X entry=0x%llX [x100]\n",
       row, (long)(r * 100), (long)(g * 100), (long)(b * 100), flags, vis, bits, e);
}

static VOID GlowDumpRow(PEPROCESS proc, U64 globalVa, ULONG row)
{
    U64 e = 0;
    UCHAR buf[0x34];
    CHAR line[256];
    CHAR* w = line;
    ULONG i;
    if (!GlowRowAddr(proc, globalVa, row, &e)) { K("[mdump] glowdump: table null\n"); return; }
    if (!NT_SUCCESS(MemRead(proc, e, buf, 0x34))) { K("[mdump] glowdump: read fail\n"); return; }
    KF("[mdump] glowdump row=%lu entry=0x%llX\n", row, e);
    for (i = 0; i < 0x34; i++) {
        static const CHAR hx[] = "0123456789ABCDEF";
        *w++ = hx[buf[i] >> 4];
        *w++ = hx[buf[i] & 0xF];
        *w++ = (i % 16 == 15) ? '\n' : ' ';
        if (i % 16 == 15 || i == 0x33) { *w = 0; K(line); w = line; }
    }
    {
        ULONG bits; float rr, gg, bb;
        ULONG fl, vis;
        MemRead(proc, e + 0x00, &bits, 4);
        MemRead(proc, e + 0x04, &rr, 4); MemRead(proc, e + 0x08, &gg, 4); MemRead(proc, e + 0x0C, &bb, 4);
        MemRead(proc, e + 0x2C, &fl, 4); MemRead(proc, e + 0x30, &vis, 4);
        KF("[mdump]   functionBits=0x%08X  inside=%lu outside=%lu radius=%lu state=%lu shouldDraw=%lu pp=%lu\n",
           bits,
           (unsigned long)(bits & 0xFF),
           (unsigned long)((bits >> 8) & 0xFF),
           (unsigned long)((bits >> 16) & 0xFF),
           (unsigned long)((bits >> 24) & 0x3F),
           (unsigned long)((bits >> 30) & 1),
           (unsigned long)((bits >> 31) & 1));
        KF("[mdump]   color=(%.3f, %.3f, %.3f) [0..1]\n", rr, gg, bb);
        {
            float p0 = 0, p1 = 0, p2 = 0, nfd = 0, ffd = 0;
            ULONG fi = 0, fo = 0;
            MemRead(proc, e + 0x10, &p0, 4);
            MemRead(proc, e + 0x14, &p1, 4);
            MemRead(proc, e + 0x18, &p2, 4);
            MemRead(proc, e + 0x1C, &nfd, 4);
            MemRead(proc, e + 0x20, &ffd, 4);
            MemRead(proc, e + 0x24, &fi, 4);
            MemRead(proc, e + 0x28, &fo, 4);
            KF("[mdump]   param1=(%.4f, %.4f, %.4f)  [候选命名,待对照实验]\n", p0, p1, p2);
            KF("[mdump]   nearFade=%.2f farFade=%.2f focusedIn=0x%X focusedOut=0x%X\n",
               nfd, ffd, fi, fo);
        }
        KF("[mdump]   flags=0x%X drawFunc=%lu  [candidate name, needs A/B test]\n", fl, vis);
    }
}

/* 找全零行（可安全克隆） */
static VOID GlowFindFree(PEPROCESS proc, U64 globalVa)
{
    U64 tbl = 0;
    ULONG row, limit = 256, hdrCnt = 0;
    CHAR line[512];
    CHAR* w = line;
    ULONG n = 0, nzero = 0, fails = 0;

    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) {
        K("[mdump] glowfind: table null\n");
        return;
    }
    /* 表头 +0x18 可能是实际行数（UC 帖记录）。合理范围才采信 */
    if (NT_SUCCESS(MemRead(proc, tbl + 0x18, &hdrCnt, 4))) {
        if (hdrCnt > 0 && hdrCnt <= 256) limit = hdrCnt;
    }
    KF("[mdump] glowfind table=0x%llX hdrCnt=%lu limit=%lu\n", tbl, hdrCnt, limit);

    for (row = 0; row < limit; row++) {
        UCHAR buf[0x34];
        ULONG i, bits = 0, vis = 0xFFFFFFFF;
        BOOLEAN zero = TRUE, freeRow = FALSE;

        RtlZeroMemory(buf, sizeof(buf));
        if (!NT_SUCCESS(MemRead(proc, tbl + (U64)row * 0x34ULL, buf, 0x34))) {
            /* 读失败不能当成空闲行，单独计数 */
            fails++;
            continue;
        }
        RtlCopyMemory(&bits, buf, 4);
        RtlCopyMemory(&vis, buf + 0x30, 4);

        for (i = 0; i < 0x34; i++) if (buf[i] != 0) { zero = FALSE; break; }

        /* 更可靠的空闲判据：无绘制位 且 DrawFunc==0 */
        if ((bits & 0xC0000000u) == 0 && vis == 0) freeRow = TRUE;

        if (zero) nzero++;
        if (freeRow) {
            w += RtlStringCchPrintfA(w, (size_t)(line + sizeof(line) - w), "%lu%s ",
                                     row, zero ? "" : "*");
            n++;
            if (n % 18 == 0) { *w = 0; K(line); w = line; }
        }
    }
    if (w != line) { *w = 0; K(line); }
    KF("[mdump] glowfind free_rows=%lu (all_zero=%lu read_fail=%lu)  *=残留非零但无绘制位\n", n, nzero, fails);
}

static VOID GlowCloneRow(PEPROCESS proc, U64 globalVa, ULONG src, ULONG dst)
{
    U64 tbl = 0;
    UCHAR buf[0x34];
    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) { K("[mdump] glowclone: table null\n"); return; }
    if (!NT_SUCCESS(MemRead(proc, tbl + (U64)src * 0x34ULL, buf, 0x34))) { K("[mdump] glowclone: src read fail\n"); return; }
    MemWrite(proc, tbl + (U64)dst * 0x34ULL, buf, 0x34);
    KF("[mdump] glowclone %lu -> %lu (0x34 bytes)\n", src, dst);
}


/* ============ 骨骼矩阵数组搜索（依据 UC Wiki 骨骼索引表）============
 * 索引: 0=delta 根, 4=hip, 7=spineC, 11=neckB, 12=head, 共 176 根
 * 每个骨骼是一条 3x4 矩阵，平移分量在矩阵内 +0x0C（float[3], [7], [11]）
 */

static float FabsF(float v) { return (v < 0.0f) ? -v : v; }

static BOOLEAN ReadBoneTrans(PEPROCESS proc, U64 base, ULONG stride, ULONG idx, float* out)
{
    return NT_SUCCESS(MemRead(proc, base + (U64)idx * stride + 0x0C, out, 12));
}

static BOOLEAN BoneChainSig(PEPROCESS proc, U64 base, ULONG stride, float* headOut, float* originOut)
{
    float t0[3], t4[3], t7[3], t11[3], t12[3];
    float dz1, dz2, dz3, height;
    if (!ReadBoneTrans(proc, base, stride, 0, t0))  return FALSE;
    if (!ReadBoneTrans(proc, base, stride, 4, t4))  return FALSE;
    if (!ReadBoneTrans(proc, base, stride, 7, t7))  return FALSE;
    if (!ReadBoneTrans(proc, base, stride, 11, t11)) return FALSE;
    if (!ReadBoneTrans(proc, base, stride, 12, t12)) return FALSE;

    /* 全部有限且在合理地图范围内 */
    if (!(t0[0] > -40000.0f && t0[0] < 40000.0f)) return FALSE;
    if (!(t12[2] > -5000.0f && t12[2] < 5000.0f)) return FALSE;
    if (t0[0] != t0[0] || t12[0] != t12[0]) return FALSE;

    /* 垂直链：x/y 相近 */
    if (FabsF(t4[0] - t7[0]) > 12.0f) return FALSE;
    if (FabsF(t4[1] - t7[1]) > 12.0f) return FALSE;
    if (FabsF(t7[0] - t12[0]) > 25.0f) return FALSE;
    if (FabsF(t7[1] - t12[1]) > 25.0f) return FALSE;

    /* z 单调递增 */
    dz1 = t7[2] - t4[2];
    dz2 = t11[2] - t7[2];
    dz3 = t12[2] - t11[2];
    if (dz1 <= 0.0f || dz3 <= 0.0f) return FALSE;
    height = t12[2] - t4[2];
    if (height < 20.0f || height > 120.0f) return FALSE;

    if (headOut)   { headOut[0] = t12[0]; headOut[1] = t12[1]; headOut[2] = t12[2]; }
    if (originOut) { originOut[0] = t0[0]; originOut[1] = t0[1]; originOut[2] = t0[2]; }
    return TRUE;
}

static VOID BoneScan(PEPROCESS proc, U64 ent)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'bsct');
    CHAR* w;
    ULONG off, hits = 0;
    static const ULONG strides[2] = { 0x30, 0x40 };

    if (!txt) return;
    RtlZeroMemory(txt, 0x8000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x8000, "bonescan ent=0x%llX\n", ent);

    for (off = 0x10; off < 0x2000; off += 8) {
        U64 p = 0;
        ULONG si;
        if (!NT_SUCCESS(MemRead(proc, ent + off, &p, 8))) continue;
        if (!p || p < 0x10000 || (p >> 47)) continue;
        for (si = 0; si < 2; si++) {
            float head[3], orig[3];
            if (BoneChainSig(proc, p, strides[si], head, orig)) {
                w = AppendFmt(w, txt + 0x8000,
                    "HIT field+0x%X -> 0x%llX stride=0x%X\n", off, p, strides[si]);
                w = AppendFmt(w, txt + 0x8000,
                    "    origin=(%.1f,%.1f,%.1f) head=(%.1f,%.1f,%.1f) h=%.1f\n",
                    orig[0], orig[1], orig[2], head[0], head[1], head[2], head[2] - orig[2]);
                hits++;
                if (hits >= 8) goto done;
            }
        }
    }
done:
    w = AppendFmt(w, txt + 0x8000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_bonescan.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] bonescan done hits=%lu\n", hits);
    ExFreePoolWithTag(txt, 'bsct');
}

/* 指定数组直接按骨骼索引读位置（验证用） */
static VOID BoneDump(PEPROCESS proc, U64 base, ULONG stride, ULONG idx)
{
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'bdmp');
    CHAR* w;
    ULONG i;
    if (!txt) return;
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "bonedump base=0x%llX stride=0x%X idx=%lu\n", base, stride, idx);
    for (i = 0; i < 176; i++) {
        float t[3];
        if (!ReadBoneTrans(proc, base, stride, i, t)) { w = AppendFmt(w, txt + 0x4000, "read fail at %lu\n", i); break; }
        if (i == 0 || i == 4 || i == 7 || i == 11 || i == 12 ||
            (idx && i == idx)) {
            w = AppendFmt(w, txt + 0x4000, "  [%3lu] (%.2f, %.2f, %.2f)\n", i, t[0], t[1], t[2]);
        }
        if (w > txt + 0x3800) break;
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_bonedump.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] bonedump written\n");
    ExFreePoolWithTag(txt, 'bdmp');
}


/* dump 实体 0x280~0x2C4，帮助定位 selector / contexts / focused / parity */
static VOID GlowFields(PEPROCESS proc, U64 ent)
{
    UCHAR buf[0x108];      /* 0x1C0 ~ 0x2C7，覆盖队伍字段 */
    CHAR* txt;
    CHAR* w;
    ULONG i;
    const ULONG BASE = 0x1C0;

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'gfld');
    if (!txt) return;
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;

    w = AppendFmt(w, txt + 0x4000, "glowfields ent=0x%llX  [0x1C0..0x2C7]\n", ent);
    if (!NT_SUCCESS(MemRead(proc, ent + BASE, buf, sizeof(buf)))) {
        w = AppendFmt(w, txt + 0x4000, "read fail\n");
        WriteFileAt(L"\\??\\C:\\ProgramData\\sc_glowfields.txt", txt, (ULONG)(w - txt) + 1);
        ExFreePoolWithTag(txt, 'gfld');
        return;
    }
    for (i = 0; i < sizeof(buf); i += 16) {
        w = AppendFmt(w, txt + 0x4000, "  +0x%03X  %02X %02X %02X %02X  %02X %02X %02X %02X  %02X %02X %02X %02X  %02X %02X %02X %02X\n",
            (unsigned)(BASE + i),
            buf[i+0], buf[i+1], buf[i+2], buf[i+3], buf[i+4], buf[i+5], buf[i+6], buf[i+7],
            buf[i+8], buf[i+9], buf[i+10], buf[i+11], buf[i+12], buf[i+13], buf[i+14], buf[i+15]);
    }
    /* 逐候选解释 */
    {
        ULONG cand[13] = { 0x1D4, 0x1E4, 0x294, 0x29D, 0x29F, 0x2A0, 0x2A1, 0x2A4, 0x2A8, 0x2AC, 0x2B0, 0x2B4, 0x2B8 };
        for (i = 0; i < 13; i++) {
            ULONG off = cand[i];
            if (off < BASE || off - BASE + 4 > sizeof(buf)) continue;
            {
                ULONG d; float f;
                UCHAR by = buf[off - BASE];
                RtlCopyMemory(&d, buf + (off - BASE), 4);
                RtlCopyMemory(&f, buf + (off - BASE), 4);
                w = AppendFmt(w, txt + 0x4000,
                    "  +0x%03X  byte=0x%02X(%3u)  dword=0x%08X(%u)  float=%.4f\n",
                    off, by, (unsigned)by, d, d, f);
            }
        }
        w = AppendFmt(w, txt + 0x4000,
            "\n当前驱动使用: sel=0x%X ctx=0x%X focus=0x%X fade=0x%X parity=0x%X\n",
            g_selOff, g_ctxOff, g_focusOff, g_fadeOff, g_parOff);
        w = AppendFmt(w, txt + 0x4000,
            "判定: selector 通常是 0xFF(无效) 或 0..127 的小整数\n");
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_glowfields.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] glowfields written\n");
    ExFreePoolWithTag(txt, 'gfld');
}


/* hptest <ent>?? DT_Player ???? dump ????/????
 * ??????????????????????? */
static VOID HpTest(PEPROCESS proc, U64 ent)
{
    CHAR* txt;
    CHAR* w;
    struct { const char* name; ULONG off; int kind; } f[] = {
        { "m_iHealth",                  0x330,  1 },
        { "m_iMaxHealth",               0x470,  1 },
        { "m_shieldHealth",             0x18C,  1 },
        { "m_shieldHealthMax",          0x190,  1 },
        { "m_iTeamNum",                 0x340,  1 },
        { "m_lifeState",                0x698,  2 },
        { "m_bleedoutState",            0x27A8, 2 },
        { "m_bleedoutStartTime",        0x27AC, 3 },
        { "m_damageComboLatestUpdateTime", 0x2964, 3 },
        { "m_damageComboStartHealth",   0x2968, 1 },
        { "m_shadowShieldActive",       0x3030, 2 },
        { "m_tempShieldHealth",         0x3034, 1 },
        { "m_extraShieldHealth",        0x3038, 1 },
        { "m_extraShieldTier",          0x303C, 1 },
        { "lastVisibleTime",            0x1A6C, 3 },
        { "m_vecAbsOrigin(0x170)",      0x170,  4 },
        { "m_vecAbsVelocity(0x160)",    0x160,  5 }
    };
    ULONG i, n = sizeof(f) / sizeof(f[0]);

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'hptt');
    if (!txt) return;
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "hptest ent=0x%llX\n", ent);
    for (i = 0; i < n; i++) {
        if (f[i].kind == 1) {
            ULONG v = 0;
            if (NT_SUCCESS(MemRead(proc, ent + f[i].off, &v, 4)))
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s %u\n", f[i].off, f[i].name, v);
            else
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s <read fail>\n", f[i].off, f[i].name);
        } else if (f[i].kind == 2) {
            UCHAR v = 0;
            if (NT_SUCCESS(MemRead(proc, ent + f[i].off, &v, 1)))
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s %u\n", f[i].off, f[i].name, (unsigned)v);
            else
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s <read fail>\n", f[i].off, f[i].name);
        } else if (f[i].kind == 4 || f[i].kind == 5) {
            float vx = 0, vy = 0, vz = 0;
            if (NT_SUCCESS(MemRead(proc, ent + f[i].off, &vx, 4)) &&
                NT_SUCCESS(MemRead(proc, ent + f[i].off + 4, &vy, 4)) &&
                NT_SUCCESS(MemRead(proc, ent + f[i].off + 8, &vz, 4)))
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s (%.1f, %.1f, %.1f)\n",
                              f[i].off, f[i].name, vx, vy, vz);
            else
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s <read fail>\n", f[i].off, f[i].name);
        } else {
            float v = 0;
            if (NT_SUCCESS(MemRead(proc, ent + f[i].off, &v, 4)))
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s %.3f\n", f[i].off, f[i].name, v);
            else
                w = AppendFmt(w, txt + 0x4000, "  +0x%04X %-32s <read fail>\n", f[i].off, f[i].name);
        }
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_hp.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] hptest done ent=0x%llX\n", ent);
    ExFreePoolWithTag(txt, 'hptt');
}


/* ================= 指针扫描（找 reconScanRUIs 字典）================= */

static VOID XrefScan(PEPROCESS proc, U64 base, ULONG size, U64 value)
{
    CHAR* txt;
    CHAR* w;
    PUCHAR buf;
    ULONG off, hits = 0;
    const ULONG CHUNK = 0x10000;

    if (!size || size > 0x4000000) size = 0x10000;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'xrfp');
    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'xrft');
    if (!buf || !txt) { if (buf) ExFreePool(buf); if (txt) ExFreePool(txt); return; }
    RtlZeroMemory(txt, 0x8000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x8000, "xref base=0x%llX size=0x%X value=0x%llX\n", base, size, value);

    for (off = 0; off < size; off += CHUNK) {
        ULONG want = size - off; ULONG i;
        SIZE_T got = 0;
        NTSTATUS st;
        if (want > CHUNK) want = CHUNK;
        st = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                 buf, want, KernelMode, &got);
        if (!NT_SUCCESS(st)) continue;
        for (i = 0; i + 8 <= got; i += 8) {
            U64 v;
            RtlCopyMemory(&v, buf + i, 8);
            if (v == value) {
                w = AppendFmt(w, txt + 0x8000, "  hit +0x%X (abs 0x%llX)\n", off + i, base + off + i);
                if (++hits >= 200) goto done;
            }
        }
    }
done:
    w = AppendFmt(w, txt + 0x8000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_xref.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] xref done hits=%lu\n", hits);
    ExFreePool(buf);
    ExFreePool(txt);
}

/* 在 [base, base+size) 里找同时包含多个目标指针的区域
 * 命中后进一步检查 0x18 步长（IL2CPP Dictionary Entry: hashCode/next/key/value） */
static VOID FindDict(PEPROCESS proc, U64 base, ULONG size, U64* vals, ULONG nvals)
{
    CHAR* txt;
    CHAR* w;
    PUCHAR buf;
    ULONG off, strong = 0;
    const ULONG CHUNK = 0x10000;

    if (!size || size > 0x200000) size = 0x20000;
    if (nvals == 0) return;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'fdbp');
    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'fdbt');
    if (!buf || !txt) { if (buf) ExFreePool(buf); if (txt) ExFreePool(txt); return; }
    RtlZeroMemory(txt, 0x8000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x8000, "finddict base=0x%llX size=0x%X nvals=%lu\n", base, size, nvals);
    {
        ULONG k;
        for (k = 0; k < nvals; k++)
            w = AppendFmt(w, txt + 0x8000, "  target[%lu]=0x%llX\n", k, vals[k]);
    }

    for (off = 0; off < size; off += CHUNK) {
        ULONG want = size - off; ULONG i;
        SIZE_T got = 0;
        NTSTATUS st;
        if (want > CHUNK) want = CHUNK;
        st = SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                 buf, want, KernelMode, &got);
        if (!NT_SUCCESS(st)) continue;
        for (i = 0; i + 8 <= got; i += 8) {
            U64 v;
            ULONG k, found = 0;
            RtlCopyMemory(&v, buf + i, 8);
            if (v != vals[0]) continue;
            /* 附近 ±0x400 内找其它目标值 */
            {
                LONG d;
                for (d = -0x400; d <= 0x400; d += 8) {
                    LONG j = (LONG)i + d;
                    U64 vv;
                    if (j < 0 || j + 8 > (LONG)got) continue;
                    RtlCopyMemory(&vv, buf + j, 8);
                    for (k = 1; k < nvals; k++) if (vv == vals[k]) found++;
                }
            }
            w = AppendFmt(w, txt + 0x8000,
                          "  +0x%X (abs 0x%llX) 附近匹配其它目标 %lu 次\n",
                          off + i, base + off + i, found);
            if (found >= (nvals - 1)) strong++;
            if (++strong > 60) goto done;
        }
    }
done:
    w = AppendFmt(w, txt + 0x8000, "strong=%lu （>=nvals-1 视为强候选）\n", strong);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_finddict.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] finddict done strong=%lu\n", strong);
    ExFreePool(buf);
    ExFreePool(txt);
}


/* 同时验证多个候选的本地玩家句柄偏移 */
static VOID LocDump(PEPROCESS proc, U64 modBase)
{
    CHAR* txt;
    CHAR* w;
    struct { const char* name; U64 rva; int isHandle; } c[] = {
        { "driver 0x3D3DCD0",        0x3D3DCD0ULL, 1 },
        { "table  localplayerHandle", 0x3D3A8D0ULL, 1 },
        { "table  LocalPlayer(ptr)",  0x3EAC668ULL, 0 },
    };
    ULONG i, n = sizeof(c) / sizeof(c[0]);

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'locd');
    if (!txt) return;
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "locdump module=0x%llX\n", modBase);
    w = AppendFmt(w, txt + 0x4000, "  possel=0x%X 命中 posOff=%lu 回退=%lu\n",
                  g_posOff, g_posHit[0], g_posHit[1]);

    for (i = 0; i < n; i++) {
        if (c[i].isHandle) {
            ULONG h = 0;
            if (!NT_SUCCESS(MemRead(proc, modBase + c[i].rva, &h, 4))) {
                w = AppendFmt(w, txt + 0x4000, "  %-26s rva=0x%llX  <read fail>\n", c[i].name, c[i].rva);
                continue;
            }
            {
                ULONG idx = h & 0xFFFF, ser = h >> 16;
                U64 entry = modBase + RVA_ENTITY_ARRAY + (U64)idx * ENT_STRIDE;
                U64 inst = 0; ULONG eser = 0;
                BOOLEAN ok = FALSE;
                if (NT_SUCCESS(MemRead(proc, entry, &inst, 8)) &&
                    NT_SUCCESS(MemRead(proc, entry + 8, &eser, 4)) && inst && eser == ser) ok = TRUE;
                w = AppendFmt(w, txt + 0x4000,
                    "  %-26s rva=0x%llX  h=0x%08X idx=%lu ser=%lu  ent=0x%llX ser_match=%d\n",
                    c[i].name, c[i].rva, h, idx, ser, inst, ok ? 1 : 0);
                if (ok) {
                    float cam[3];
                    if (NT_SUCCESS(MemRead(proc, inst + OFF_CAMERA, cam, 12)))
                        w = AppendFmt(w, txt + 0x4000, "        cam=(%.1f,%.1f,%.1f) [x10]\n",
                                      cam[0], cam[1], cam[2]);
                }
            }
        } else {
            U64 p = 0;
            if (NT_SUCCESS(MemRead(proc, modBase + c[i].rva, &p, 8)))
                w = AppendFmt(w, txt + 0x4000, "  %-26s rva=0x%llX  ptr=0x%llX\n", c[i].name, c[i].rva, p);
            else
                w = AppendFmt(w, txt + 0x4000, "  %-26s rva=0x%llX  <read fail>\n", c[i].name, c[i].rva);
        }
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_loc.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] locdump written\n");
    ExFreePoolWithTag(txt, 'locd');
}


/* ???????????PEB ?? vs PsGetProcessSectionBaseAddress
 * ???? Haeryz/Apex-external-driver ???????? */
static VOID ModBaseCmp(PEPROCESS proc)
{
    CHAR* txt;
    CHAR* w;
    U64 pebBase = 0;
    U64 secBase = 0;

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x2000, 'mbcp');
    if (!txt) return;
    RtlZeroMemory(txt, 0x2000); w = txt; w[0] = 0;

    pebBase = modBaseForNpc;   /* ??????? PEB ???? GameAssembly.dll */
    secBase = (U64)(ULONG_PTR)PsGetProcessSectionBaseAddress(proc);

    w = AppendFmt(w, txt + 0x2000, "modbase compare\n");
    w = AppendFmt(w, txt + 0x2000, "  PEB ?? GameAssembly.dll = 0x%llX\n", pebBase);
    w = AppendFmt(w, txt + 0x2000, "  SectionBaseAddress(exe)  = 0x%llX\n", secBase);
    w = AppendFmt(w, txt + 0x2000, "  ???SectionBaseAddress ?? exe ?????? DLL\n");
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_modbase.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] modbase written\n");
    ExFreePoolWithTag(txt, 'mbcp');
}


/* 样式行单字段读写：只碰指定区间，其余字节原样保留
 * rowset <row> <fieldoff> <hexbytes>
 * rowget <row> <fieldoff> <len>
 */
static VOID RowSet(PEPROCESS proc, U64 globalVa, ULONG row, ULONG fieldOff, const UCHAR* hex, ULONG hexLen)
{
    U64 tbl = 0;
    UCHAR buf[8];
    ULONG i, n = hexLen / 2;

    if (n == 0 || n > 8) { K("[mdump] rowset: 字节数 1~8\n"); return; }
    if (fieldOff >= 0x34) { K("[mdump] rowset: 偏移需 < 0x34\n"); return; }
    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) { K("[mdump] rowset: table null\n"); return; }

    for (i = 0; i < n; i++) {
        UCHAR hi = hex[i*2], lo = hex[i*2+1];
        UCHAR hv = (hi >= '0' && hi <= '9') ? (hi - '0') : ((hi | 0x20) - 'a' + 10);
        UCHAR lv = (lo >= '0' && lo <= '9') ? (lo - '0') : ((lo | 0x20) - 'a' + 10);
        buf[i] = (UCHAR)((hv << 4) | lv);
    }
    {
        NTSTATUS st = MemWrite(proc, tbl + (U64)row * 0x34ULL + fieldOff, buf, n);
        KF("[mdump] rowset row=%lu off=0x%X n=%lu status=0x%08X\n", row, fieldOff, n, (unsigned)st);
    }
}

static VOID RowGet(PEPROCESS proc, U64 globalVa, ULONG row, ULONG fieldOff, ULONG len)
{
    U64 tbl = 0;
    UCHAR buf[16];
    ULONG i;
    CHAR* txt;
    CHAR* w;

    if (len == 0 || len > 16) len = 4;
    if (fieldOff >= 0x34) { K("[mdump] rowget: 偏移需 < 0x34\n"); return; }
    if (!NT_SUCCESS(MemRead(proc, globalVa, &tbl, 8)) || !tbl) { K("[mdump] rowget: table null\n"); return; }
    RtlZeroMemory(buf, sizeof(buf));
    {
        NTSTATUS st = MemRead(proc, tbl + (U64)row * 0x34ULL + fieldOff, buf, len);
        txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'rgtd');
        if (!txt) return;
        RtlZeroMemory(txt, 0x1000); w = txt;
        w = AppendFmt(w, txt + 0x1000, "rowget row=%lu off=0x%X len=%lu status=0x%08X\n",
                      row, fieldOff, len, (unsigned)st);
        w = AppendFmt(w, txt + 0x1000, "  bytes:");
        for (i = 0; i < len; i++) w = AppendFmt(w, txt + 0x1000, " %02X", buf[i]);
        w = AppendFmt(w, txt + 0x1000, "\n");
        if (len >= 4) {
            ULONG u; float f;
            RtlCopyMemory(&u, buf, 4);
            RtlCopyMemory(&f, buf, 4);
            w = AppendFmt(w, txt + 0x1000, "  as u32 = %lu (0x%X)   as f32 = %.6f\n", u, u, f);
        }
        WriteFileAt(L"\\??\\C:\\ProgramData\\sc_rowget.txt", txt, (ULONG)(w - txt) + 1);
        ExFreePoolWithTag(txt, 'rgtd');
        K("[mdump] rowget written\n");
    }
}


/* 从模块 PE 头读 SizeOfImage */
static ULONG ModImageSize(PEPROCESS proc, U64 modBase)
{
    ULONG lfanew = 0, sizeOfImage = 0;
    if (!NT_SUCCESS(MemRead(proc, modBase + 0x3C, &lfanew, 4))) return 0;
    if (lfanew < 0x40 || lfanew > 0x1000) return 0;
    if (!NT_SUCCESS(MemRead(proc, modBase + lfanew + 0x50, &sizeOfImage, 4))) return 0;
    return sizeOfImage;
}

/* 在模块内搜索 HighlightSettings 表 */
static VOID GlowSearch(PEPROCESS proc, U64 modBase)
{
    ULONG imgSize = ModImageSize(proc, modBase);
    CHAR* txt;
    CHAR* w;
    PUCHAR buf;
    const ULONG CHUNK = 0x100000;      /* 1MB 一块 */
    const ULONG ROWS    = 8;           /* 连续 8 行取样 */
    const ULONG STRIDE  = 0x34;
    ULONG off, found = 0;

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'gstx');
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'gsbf');
    if (!txt || !buf) { if (txt) ExFreePoolWithTag(txt, 'gstx'); if (buf) ExFreePoolWithTag(buf, 'gsbf'); return; }
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;

    w = AppendFmt(w, txt + 0x4000, "glowsearch mod=0x%llX size=0x%X\n", modBase, imgSize);
    if (!imgSize) { w = AppendFmt(w, txt + 0x4000, "  SizeOfImage 读取失败\n"); goto done; }

    for (off = 0; off + CHUNK <= imgSize && off < 0x8000000; off += CHUNK) {
        SIZE_T got = 0;
        ULONG i;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(modBase + off), PsGetCurrentProcess(),
                                            buf, CHUNK, KernelMode, &got)) || got < CHUNK)
            continue;
        /* 以 4 字节对齐滑动，检查 ROWS 行
         * 严格判据：每一行必须同时满足
         *   ① +0x04 / +0x08 / +0x0C 三个 float 在 [0,1] 且非 NaN
         *   ② functionBits 最高位（postProcess）置位
         *   ③ +0x30 <= 8（DrawFunc / vis 小整数）
         * 连续 ROWS 行全部满足才判为候选。
         * 旧判据只要求「8 行里至少 3 行有 postProcess」，
         * 在模块 .data 里会大量误报。 */
        for (i = 0; i + ROWS * STRIDE + 0x34 <= CHUNK; i += 4) {
            ULONG r, ok = 0;
            for (r = 0; r < ROWS; r++) {
                ULONG b, d;
                float cr, cg, cb;
                RtlCopyMemory(&b,  buf + i + r * STRIDE,        4);
                RtlCopyMemory(&cr, buf + i + r * STRIDE + 0x04, 4);
                RtlCopyMemory(&cg, buf + i + r * STRIDE + 0x08, 4);
                RtlCopyMemory(&cb, buf + i + r * STRIDE + 0x0C, 4);
                RtlCopyMemory(&d,  buf + i + r * STRIDE + 0x30, 4);
                if (!(b & 0x80000000u)) break;
                if (!(cr == cr) || !(cg == cg) || !(cb == cb)) break;   /* NaN */
                if (cr < 0.0f || cr > 1.0f) break;
                if (cg < 0.0f || cg > 1.0f) break;
                if (cb < 0.0f || cb > 1.0f) break;
                if (d > 8) break;
                ok++;
            }
            if (ok == ROWS) {
                w = AppendFmt(w, txt + 0x4000,
                              "  candidate rva=0x%X (all %lu rows valid)\n",
                              off + i, ROWS);
                found++;
                if (found >= 40) goto done;
            }
        }
    }
done:
    w = AppendFmt(w, txt + 0x4000, "candidates=%lu\n", found);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_glowsearch.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] glowsearch done candidates=%lu\n", found);
    ExFreePoolWithTag(txt, 'gstx');
    ExFreePoolWithTag(buf, 'gsbf');
}

/* 输出模块基本信息 */
static VOID ModInfo(PEPROCESS proc, U64 modBase)
{
    ULONG imgSize = ModImageSize(proc, modBase);
    CHAR* txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'mitx');
    CHAR* w;
    if (!txt) return;
    RtlZeroMemory(txt, 0x1000); w = txt;
    w = AppendFmt(w, txt + 0x1000, "modinfo\n");
    w = AppendFmt(w, txt + 0x1000, "  base         = 0x%llX\n", modBase);
    w = AppendFmt(w, txt + 0x1000, "  SizeOfImage  = 0x%X (%lu MB)\n", imgSize, imgSize / 0x100000);
    w = AppendFmt(w, txt + 0x1000, "  EntityList   = 0x%llX  (rva 0x6B515D8)\n", modBase + 0x6B515D8ULL);
    w = AppendFmt(w, txt + 0x1000, "  highlightTbl = 0x%llX  (rva 0x72BE6C0)\n", modBase + 0x72BE6C0ULL);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_modinfo.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] modinfo written\n");
    ExFreePoolWithTag(txt, 'mitx');
}


/* 沿数组扫描，找本地玩家：camera(+0x1F78) 与 origin(+0x376C) 都是合理坐标，
 * 且 Z 差在 30~100 之间（人眼高度与脚底原点之差）。
 * 不依赖 localplayerHandle 偏移。 */
static VOID FindLocal(PEPROCESS proc, U64 arrVa)
{
    CHAR* txt;
    CHAR* w;
    PUCHAR buf;
    const ULONG CHUNK = 0x10000;
    ULONG off, found = 0;
    ULONG s_slots = 0, s_nonnull = 0;   /* 统计：槽位数 / 非空指针数 */

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'fltx');
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'flbf');
    if (!txt || !buf) { if (txt) ExFreePoolWithTag(txt, 'fltx'); if (buf) ExFreePoolWithTag(buf, 'flbf'); return; }
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "findlocal arr=0x%llX\n", arrVa);

    /* 采纳策略：
     *   优先取「hp>0 且 team 合法」的第一个候选（真正在玩的玩家）
     *   如果都没有，退回最后一个几何候选（兼容旧行为） */
    {
    BOOLEAN haveGood = FALSE;
    ULONG   lastIdx = 0, lastSer = 0;
    BOOLEAN haveLast = FALSE;

    for (off = 0; off < 0x200000; off += CHUNK) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, CHUNK, KernelMode, &got)) || got != CHUNK)
            continue;
        for (k = 0; k + 0x20 <= CHUNK; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            float cam[3], org[3];
            ULONG idx = (off + k) / 0x20;
            s_slots++;
            if (inst && inst >= 0x10000 && !(inst >> 47)) s_nonnull++;
            ULONG ser = 0;
            int   hp = 0, team = 0;
            float dz;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x1F78, cam, 12))) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x376C, org, 12))) continue;

            if (cam[0] != cam[0] || cam[1] != cam[1] || cam[2] != cam[2]) continue;
            if (org[0] != org[0] || org[1] != org[1] || org[2] != org[2]) continue;
            if (cam[0] < -100000.f || cam[0] > 100000.f) continue;
            if (org[0] < -100000.f || org[0] > 100000.f) continue;
            if (cam[0] == 0.f && cam[1] == 0.f) continue;
            if (org[0] == 0.f && org[1] == 0.f) continue;

            dz = cam[2] - org[2];
            if (dz < 20.f || dz > 120.f) continue;
            if ((cam[0]-org[0])*(cam[0]-org[0]) + (cam[1]-org[1])*(cam[1]-org[1]) > 400.f*400.f) continue;

            MemRead(proc, inst + 0x330, &hp, 4);
            MemRead(proc, inst + 0x340, &team, 4);
            MemRead(proc, arrVa + (U64)(off + k) + 8, &ser, 4);

            w = AppendFmt(w, txt + 0x4000,
                "idx=%lu inst=0x%llX ser=%lu hp=%d team=%d cam=(%.2f,%.2f,%.2f) org=(%.2f,%.2f,%.2f) dz=%.2f\n",
                idx, inst, ser, hp, team, cam[0], cam[1], cam[2], org[0], org[1], org[2], dz);
            found++;
            /* 记下第一个命中（dz 最接近 56 的最优，这里取首个） */
            /* 每次都覆盖：换局后 index 会变，旧的必须废弃 */
            lastIdx = idx; lastSer = ser; haveLast = TRUE;
              if (!haveGood && hp > 0 && hp <= 200 && team >= 1 && team <= 60) {
                  g_localIdx = idx; g_localSer = ser; g_angInst = inst; haveGood = TRUE;
              }
            if (found >= 60) goto done;
        }
    }
done:
    if (!haveGood && haveLast) {
        g_localIdx = lastIdx;
        g_localSer = lastSer;
        KF("[mdump] findlocal 无活体候选，退回几何候选 idx=%lu\n", lastIdx);
    }
    w = AppendFmt(w, txt + 0x4000, "slots=%lu nonnull=%lu candidates=%lu chosen=%lu good=%lu\n",
                  s_slots, s_nonnull, found, g_localIdx, (ULONG)(haveGood ? 1 : 0));
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findlocal.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] findlocal slots=%lu nonnull=%lu candidates=%lu good=%lu\n",
       s_slots, s_nonnull, found, (ULONG)(haveGood ? 1 : 0));
    }
    ExFreePoolWithTag(txt, 'fltx');
    ExFreePoolWithTag(buf, 'flbf');
}


/* 按 team 值扫描实体数组，输出实体地址、vtable、hp、team、坐标
 * 用于定位假人类（team 常为 97） */
static VOID FindTeam(PEPROCESS proc, U64 arrVa, int wantTeam)
{
    CHAR* txt;
    CHAR* w;
    PUCHAR buf;
    const ULONG CHUNK = 0x10000;
    ULONG off, found = 0;

    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'fttx');
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'ftbf');
    if (!txt || !buf) { if (txt) ExFreePoolWithTag(txt, 'fttx'); if (buf) ExFreePoolWithTag(buf, 'ftbf'); return; }
    RtlZeroMemory(txt, 0x4000); w = txt; w[0] = 0;
    w = AppendFmt(w, txt + 0x4000, "findteam want=%d arr=0x%llX\n", wantTeam, arrVa);

    for (off = 0; off < 0x200000; off += CHUNK) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, CHUNK, KernelMode, &got)) || got != CHUNK)
            continue;
        for (k = 0; k + 0x20 <= CHUNK; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            int team = 0, hp = 0;
            float p[3];
            BOOLEAN posOk;
            ULONG idx = (off + k) / 0x20;
            ULONG ser = 0;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x340, &team, 4))) continue;
            if (team != wantTeam) continue;
            MemRead(proc, inst + 0x330, &hp, 4);
            MemRead(proc, inst, &vt, 8);
            MemRead(proc, arrVa + (U64)(off + k) + 8, &ser, 4);
            posOk = ReadEntPos(proc, inst, p);

            w = AppendFmt(w, txt + 0x4000,
                "idx=%lu ser=%lu inst=0x%llX vt=0x%llX hp=%d pos=(%.2f,%.2f,%.2f)%s\n",
                idx, ser, inst, vt, hp, p[0], p[1], p[2], posOk ? "" : " [pos fail]");
            found++;
            if (found >= 80) goto done;
        }
    }
done:
    w = AppendFmt(w, txt + 0x4000, "found=%lu\n", found);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findteam.txt", txt, (ULONG)(w - txt) + 1);
    KF("[mdump] findteam done found=%lu\n", found);
    ExFreePoolWithTag(txt, 'fttx');
    ExFreePoolWithTag(buf, 'ftbf');
}


/* scan32 <hexvalue>：在 RW private 堆里搜 32 位值
 * 命中后按「行 50」反推 HighlightSettings 表基址并做结构校验 */
static VOID Scan32(PEPROCESS proc, ULONG value)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG hits = 0;
    KAPC_STATE apc;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 's32B');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 's32O');
    if (!buf || !out) { if (buf) ExFreePoolWithTag(buf, 's32B'); if (out) ExFreePoolWithTag(out, 's32O'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x8000, "scan32 value=0x%X\n", value);

    while (addr < 0x00007FFFFFFF0000ULL && hits < 64) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04 && m.Type == 0x20000 && sz >= 0x10000) {
            off = 0;
            while (off < sz && hits < 64) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 4) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    for (i = 0; i + 4 <= chunk; i += 4) {
                        ULONG v;
                        RtlCopyMemory(&v, buf + i, 4);
                        if (v == value) {
                            U64 at = base + off + i;
                            U64 tbl = at - (U64)(50 * 0x34);
                            /* 结构校验：抽查 ±4 行的 DrawFunc(+0x30) 是否 <= 8 */
                            ULONG k, okDraw = 0, rows = 0;
                            for (k = 0; k < 9; k++) {
                                LONG r = (LONG)k - 4;
                                ULONG d = 0xFFFFFFFF;
                                if (NT_SUCCESS(MemRead(proc, tbl + (U64)(50 + r) * 0x34ULL + 0x30, &d, 4)) && d <= 8) okDraw++;
                                rows++;
                            }
                            w = AppendFmt(w, out + 0x8000,
                                "hit=0x%llX table=0x%llX drawOk=%lu/%lu\n", at, tbl, okDraw, rows);
                            /* 校验通过则采纳为表基址（供 glowauto 复用） */
                            if (okDraw >= 7 && !g_tabBase) {
                                ULONG fb = 0;
                                if (NT_SUCCESS(MemRead(proc, tbl + (U64)(50 * 0x34), &fb, 4)) && fb == 0xC040670F) {
                                    g_tabBase = tbl;
                                    KF("[mdump] scan32 采纳表基址 = 0x%llX\n", tbl);
                                }
                            }

                            hits++;
                            if (hits >= 64) break;
                        }
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
    }
    w = AppendFmt(w, out + 0x8000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scan32.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scan32 done hits=%lu\n", hits);
    ExFreePoolWithTag(buf, 's32B');
    ExFreePoolWithTag(out, 's32O');
}

/* ===== scanmat =====
 * A character skeleton is a long run of matrix3x4_t (0x30 bytes each) whose
 * 3x3 part is near orthonormal and whose translation column holds the bone
 * world position. That signature is unique enough to find in the heap without
 * a debugger. The buffer itself is a short-lived animation allocation, so the
 * address must be rediscovered after each map load -- never cache it.
 */
#define MAT_EPS   0.05f
#define MAT_LENLO 0.97f
#define MAT_LENHI 1.03f

static __inline float MatDot(const float* a, const float* b)
{
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
}

static BOOLEAN MatValid(const float* m12)
{
    const float* r0 = m12 + 0;
    const float* r1 = m12 + 4;
    const float* r2 = m12 + 8;
    float l0 = MatDot(r0, r0);
    float l1 = MatDot(r1, r1);
    float l2 = MatDot(r2, r2);
    if (l0 < MAT_LENLO*MAT_LENLO || l0 > MAT_LENHI*MAT_LENHI) return FALSE;
    if (l1 < MAT_LENLO*MAT_LENLO || l1 > MAT_LENHI*MAT_LENHI) return FALSE;
    if (l2 < MAT_LENLO*MAT_LENLO || l2 > MAT_LENHI*MAT_LENHI) return FALSE;
    if (FabsF(MatDot(r0, r1)) > MAT_EPS) return FALSE;
    if (FabsF(MatDot(r0, r2)) > MAT_EPS) return FALSE;
    if (FabsF(MatDot(r1, r2)) > MAT_EPS) return FALSE;
    return TRUE;
}

static VOID ScanMat(PEPROCESS proc, ULONG minCount, float eps)
{
    PUCHAR buf, mbuf;
    CHAR*  out;
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG found = 0;
    LARGE_INTEGER t0, now;
    KAPC_STATE apc;

    buf  = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'smtB');
    mbuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x6000,   'smtM');
    out  = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000,   'smtO');
    if (!buf || !mbuf || !out) {
        if (buf)  ExFreePoolWithTag(buf,  'smtB');
        if (mbuf) ExFreePoolWithTag(mbuf, 'smtM');
        if (out)  ExFreePoolWithTag(out,  'smtO');
        return;
    }
    RtlZeroMemory(out, 0x4000);
    w = out;
    w = AppendFmt(w, out + 0x4000, "scanmat min=%lu eps=%.3f\n", minCount, eps);
    KeQuerySystemTime(&t0);

    while (addr < 0x00007FFFFFFF0000ULL && found < 24) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;

        KeQuerySystemTime(&now);
        if ((now.QuadPart - t0.QuadPart) / 10000ULL > 90000ULL) {
            w = AppendFmt(w, out + 0x4000, "timeout after 90s\n");
            break;
        }

        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(),
                (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000;
            continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        /* committed, readable, user pages only */
        if (m.State == 0x1000 && (m.Protect & 0x100) == 0 &&
            (m.Protect & 0xFF) != 0 && sz >= 0x1000) {
            off = 0;
            while (off + 0x30 < sz && found < 24) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG i;

                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 0x30) break;

                if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc,
                        (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                        buf, chunk, KernelMode, &got)) || got != chunk) {
                    off += chunk;
                    continue;
                }

                i = 0;
                while (i + 0x30 <= chunk && found < 24) {
                    if (MatValid((const float*)(buf + i))) {
                        ULONG streak = 1, k;
                        U64 nxt = i + 0x30;
                        while (nxt + 0x30 <= chunk &&
                               MatValid((const float*)(buf + nxt))) {
                            streak++; nxt += 0x30;
                        }
                        if (streak >= minCount) {
                            /* translations must belong to one skeleton */
                            float t0x, t0y, t0z;
                            RtlCopyMemory(&t0x, buf + i + 0x0C, 4);
                            RtlCopyMemory(&t0y, buf + i + 0x1C, 4);
                            RtlCopyMemory(&t0z, buf + i + 0x2C, 4);
                            if (t0x == t0x && t0y == t0y && t0z == t0z &&
                                FabsF(t0x) < 1e6f && FabsF(t0y) < 1e6f &&
                                FabsF(t0z) < 1e6f) {
                                U64 at = base + off + i;
                                ULONG ns = streak < 8 ? streak : 8;
                                w = AppendFmt(w, out + 0x4000,
                                    "cand=0x%llX count=%lu t0=(%.2f,%.2f,%.2f)\n",
                                    at, streak, t0x, t0y, t0z);
                                for (k = 0; k < ns; k++) {
                                    float fx, fy, fz;
                                    RtlCopyMemory(&fx, buf + i + k*0x30 + 0x0C, 4);
                                    RtlCopyMemory(&fy, buf + i + k*0x30 + 0x1C, 4);
                                    RtlCopyMemory(&fz, buf + i + k*0x30 + 0x2C, 4);
                                    w = AppendFmt(w, out + 0x4000,
                                        "  b%lu (%.2f,%.2f,%.2f)\n", k, fx, fy, fz);
                                }
                                found++;
                            }
                        }
                        i = (ULONG)nxt;
                    } else {
                        i += 4;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
    }

    w = AppendFmt(w, out + 0x4000, "found=%lu\n", found);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanmat.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanmat done found=%lu\n", found);
    ExFreePoolWithTag(buf,  'smtB');
    ExFreePoolWithTag(mbuf, 'smtM');
    ExFreePoolWithTag(out,  'smtO');
}

/* ===== scanptr =====
 * Reverse-reference search: walk the whole user address space looking for a
 * qword that equals a target address. Bone matrices live in a heap allocation
 * owned by an anim/render sub-object, so the owning structure is reached from
 * the bone buffer backwards, not from the entity forwards.
 *
 * For each hit the surrounding 0x40 bytes are dumped so the owning structure
 * can be recognised (vtable pointer, nearby entity back-reference).
 */
static VOID ScanPtr(PEPROCESS proc, U64 target)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG hits = 0;
    LARGE_INTEGER t0, now;
    KAPC_STATE apc;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'sptB');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000,   'sptO');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'sptB');
        if (out) ExFreePoolWithTag(out, 'sptO');
        return;
    }
    RtlZeroMemory(out, 0x8000);
    w = out;
    w = AppendFmt(w, out + 0x8000, "scanptr target=0x%llX\n", target);
    KeQuerySystemTime(&t0);

    while (addr < 0x00007FFFFFFF0000ULL && hits < 60) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;

        KeQuerySystemTime(&now);
        if ((now.QuadPart - t0.QuadPart) / 10000ULL > 120000ULL) {
            w = AppendFmt(w, out + 0x8000, "timeout 120s\n");
            break;
        }

        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(),
                (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000;
            continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0x100) == 0 &&
            (m.Protect & 0xFF) != 0 && sz >= 0x1000) {
            off = 0;
            while (off + 8 < sz && hits < 60) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG i;

                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 8) break;

                if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc,
                        (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                        buf, chunk, KernelMode, &got)) || got != chunk) {
                    off += chunk;
                    continue;
                }

                for (i = 0; i + 8 <= chunk; i += 8) {
                    U64 v;
                    RtlCopyMemory(&v, buf + i, 8);
                    if (v == target) {
                        U64 at = base + off + i;
                        w = AppendFmt(w, out + 0x8000, "hit=0x%llX\n", at);
                        /* dump 0x20 bytes either side so the owner is visible */
                        {
                            ULONG d;
                            w = AppendFmt(w, out + 0x8000, "  ctx:");
                            for (d = 1; d <= 4; d++) {
                                if (i >= (U64)d * 8) {
                                    U64 pv;
                                    RtlCopyMemory(&pv, buf + i - d * 8, 8);
                                    w = AppendFmt(w, out + 0x8000, " -0x%X=0x%llX",
                                                  d * 8, pv);
                                }
                            }
                            for (d = 1; d <= 4; d++) {
                                if (i + d * 8 + 8 <= chunk) {
                                    U64 nv;
                                    RtlCopyMemory(&nv, buf + i + d * 8, 8);
                                    w = AppendFmt(w, out + 0x8000, " +0x%X=0x%llX",
                                                  d * 8, nv);
                                }
                            }
                            w = AppendFmt(w, out + 0x8000, "\n");
                        }
                        hits++;
                        if (hits >= 60) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
    }

    w = AppendFmt(w, out + 0x8000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanptr.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanptr done hits=%lu\n", hits);
    ExFreePoolWithTag(buf, 'sptB');
    ExFreePoolWithTag(out, 'sptO');
}




/* ================= 批量读：rdm =================
 * rdm <n> <addrHex> <lenDec> [<addrHex> <lenDec> ...]
 * 输出到 sc_rd.bin:
 *   [u32 magic 'RD01'][u32 n][u32 len1][data1][u32 len2][data2]...
 * 一次往返读多段，供用户态解析
 */
static VOID MultiRead(PEPROCESS proc, UCHAR* p, UCHAR* le)
{
    UCHAR* out;
    ULONG  cap = 0x400000;   /* 4MB */
    ULONG  wpos = 0, n = 0, i;
    UCHAR* q = p;
    ULONG  want = 0;

    /* 跳过 "rdm" */
    while (q < le && *q != ' ') q++;
    while (q < le && *q == ' ') q++;
    /* 解析 n */
    while (q < le && *q >= '0' && *q <= '9') { want = want * 10 + (*q - '0'); q++; }
    if (!want || want > 128) { K("[rdm] bad count\n"); return; }

    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, cap, 'mrdO');
    if (!out) return;
    RtlZeroMemory(out, 64);

    /* 头部占位 */
    wpos = 8;

    for (i = 0; i < want && wpos + 0x20000 < cap; i++) {
        U64 va = 0; ULONG len = 0;
        ULONG got = 0;

        while (q < le && *q == ' ') q++;
        if (q + 1 < le && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
        while (q < le) {
            UCHAR c = *q; U64 d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
            else break;
            va = va * 16 + d; q++;
        }
        while (q < le && *q == ' ') q++;
        while (q < le && *q >= '0' && *q <= '9') { len = len * 10 + (*q - '0'); q++; }
        if (!va || !len) break;
        if (len > 0x200000) len = 0x200000;
        if (wpos + 4 + len >= cap) len = cap - wpos - 4;

        /* 关键：长度字段只能代表"真实写入的数据量"。
         * 原实现先写 len 再读，读失败时 got=0 但长度字段仍写着 len，
         * 用户态就会按 len 去找根本没有的字节 → 整包解析失败。
         * 表现：rdm 一次带多段、其中一段不可读时，整批全部超时（8s）。
         * 现在失败段写 0，用户态即可正常拿到 None。 */
        {
            NTSTATUS rs = MemRead(proc, va, out + wpos + 4, len);
            if (NT_SUCCESS(rs)) {
                RtlCopyMemory(out + wpos, &len, 4);
                wpos += 4 + len;
            } else {
                ULONG zero = 0;
                RtlCopyMemory(out + wpos, &zero, 4);
                wpos += 4;
            }
        }
        n++;
    }

    {
        ULONG magic = 0x31304452;   /* 'RD01' */
        RtlCopyMemory(out, &magic, 4);
        RtlCopyMemory(out + 4, &n, 4);
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_rd.bin", out, wpos);
    /* 热路径日志已禁用 */
    ExFreePoolWithTag(out, 'mrdO');
}

/* ================= 批量写：wrm =================
 * wrm <n> <addrHex> <hexBytes> [<addrHex> <hexBytes> ...]
 * 一次往返写多处
 */
static VOID MultiWrite(PEPROCESS proc, UCHAR* p, UCHAR* le)
{
    UCHAR* q = p;
    ULONG  want = 0, i, done = 0;

    while (q < le && *q != ' ') q++;
    while (q < le && *q == ' ') q++;
    while (q < le && *q >= '0' && *q <= '9') { want = want * 10 + (*q - '0'); q++; }
    if (!want || want > 128) { K("[wrm] bad count\n"); return; }

    for (i = 0; i < want; i++) {
        U64 va = 0;
        UCHAR bytes[64];
        ULONG n = 0, hi, lo;

        while (q < le && *q == ' ') q++;
        if (q + 1 < le && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
        while (q < le) {
            UCHAR c = *q; U64 d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if ((c|0x20) >= 'a' && (c|0x20) <= 'f') d = (c|0x20) - 'a' + 10;
            else break;
            va = va * 16 + d; q++;
        }
        while (q < le && *q == ' ') q++;
        while (q < le && n < sizeof(bytes)) {
            hi = HexNib(*q); if (hi == 0xFF) break;
            lo = (q + 1 < le) ? HexNib(q[1]) : 0xFF; if (lo == 0xFF) break;
            bytes[n++] = (UCHAR)((hi << 4) | lo);
            q += 2;
        }
        if (!va || !n) break;
        if (NT_SUCCESS(MemWrite(proc, va, bytes, n))) done++;
    }
    KF("[mdump] wrm done %lu/%lu\n", done, want);
}

/* ================= fast angle read =================
 * ang <nonce> 0x<inst>
 * read pitch(+0x1F84) + yaw(+0x1F88)
 * persistent handle, write 12 bytes: [nonce][pitch][yaw]
 */
static VOID AngFast(PEPROCESS proc, ULONG nonce, U64 inst)
{
    static HANDLE hAng = NULL;
    UCHAR rec[12];
    float pitch = 0.0f, yaw = 0.0f;
    NTSTATUS st1, st2, st;
    IO_STATUS_BLOCK io;
    LARGE_INTEGER off;

    st1 = MemRead(proc, inst + 0x1F84ULL, &pitch, 4);
    st2 = MemRead(proc, inst + 0x1F88ULL, &yaw, 4);
    RtlCopyMemory(rec + 0, &nonce, 4);
    if (NT_SUCCESS(st1)) RtlCopyMemory(rec + 4, &pitch, 4); else RtlZeroMemory(rec + 4, 4);
    if (NT_SUCCESS(st2)) RtlCopyMemory(rec + 8, &yaw, 4);   else RtlZeroMemory(rec + 8, 4);

    if (!hAng) {
        UNICODE_STRING up; OBJECT_ATTRIBUTES oa;
        RtlInitUnicodeString(&up, L"\\??\\C:\\ProgramData\\sc_ang.bin");
        InitializeObjectAttributes(&oa, &up, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
        st = ZwCreateFile(&hAng, GENERIC_WRITE|SYNCHRONIZE, &oa, &io, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ|FILE_SHARE_WRITE,
                          FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (!NT_SUCCESS(st)) { hAng = NULL; return; }
    }
    off.QuadPart = 0;
    st = ZwWriteFile(hAng, NULL, NULL, NULL, &io, rec, 12, &off, NULL);
    if (!NT_SUCCESS(st)) { ZwClose(hAng); hAng = NULL; }
}

/* ================= generic value scan =================
 * find32 0x<val>  /  find64 0x<val>
 * scan all committed private memory, report raw hit addresses
 * output: C:\ProgramData\sc_findval.txt
 */
static VOID FindVal(PEPROCESS proc, U64 value, int bits)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG hits = 0;
    KAPC_STATE apc;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'fvBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'fvOU');
    if (!buf || !out) { if (buf) ExFreePoolWithTag(buf,'fvBF'); if (out) ExFreePoolWithTag(out,'fvOU'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x7000, "findval bits=%d value=0x%llX\n", bits, value);

    while (addr < 0x1000000000ULL && hits < 256) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0xFF) == 0x04) {
            off = 0;
            while (off < sz && hits < 256) {
                SIZE_T got = 0;
                ULONG chunk = 0x100000;
                ULONG i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 8) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    if (bits == 32) {
                        for (i = 0; i + 4 <= chunk; i += 4) {
                            ULONG v;
                            RtlCopyMemory(&v, buf + i, 4);
                            if ((U64)v == value) {
                                w = AppendFmt(w, out + 0x7000, "hit32 0x%llX\n", base + off + i);
                                hits++;
                                if (hits >= 256) break;
                            }
                        }
                    } else {
                        for (i = 0; i + 8 <= chunk; i += 4) {
                            U64 v;
                            RtlCopyMemory(&v, buf + i, 8);
                            if (v == value) {
                                w = AppendFmt(w, out + 0x7000, "hit64 0x%llX\n", base + off + i);
                                hits++;
                                if (hits >= 256) break;
                            }
                        }
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
    }
    w = AppendFmt(w, out + 0x7000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findval.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] findval done bits=%d hits=%lu\n", bits, hits);
    ExFreePoolWithTag(buf, 'fvBF');
    ExFreePoolWithTag(out, 'fvOU');
}

/* ================= findstr：字符串（字节模式）扫描 =================
 * 用途：在目标进程可读内存里搜 ASCII 字节串，例如 reconScanRUIs
 * 与 find32/find64 的区别：按字节模式匹配，不受对齐限制
 * 保护属性放宽到只读 / 写拷贝等（字符串常量通常在 .rdata）
 */
static VOID FindStr(PEPROCESS proc, const UCHAR* pat, ULONG patLen)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 addr = 0x10000;
    ULONG hits = 0;
    KAPC_STATE apc;
    ULONG i;

    if (!patLen || patLen > 64) { K("[findstr] pattern 1..64 bytes\n"); return; }

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x400000, 'fsBF');   /* 4 MB */
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'fsOU');
    if (!buf || !out) { if (buf) ExFreePoolWithTag(buf,'fsBF'); if (out) ExFreePoolWithTag(out,'fsOU'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x7000, "findstr len=%lu\n", patLen);

    while (addr < 0x1000000000ULL && hits < 256) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        /* 只扫已提交、且可读的区域（含只读 / 可执行） */
        if (m.State == 0x1000 && (m.Protect & 0x100) == 0 &&
            ((m.Protect & 0xFF) == 0x02 || (m.Protect & 0xFF) == 0x04 ||
             (m.Protect & 0xFF) == 0x08 || (m.Protect & 0xFF) == 0x20 ||
             (m.Protect & 0xFF) == 0x40 || (m.Protect & 0xFF) == 0x80)) {
            off = 0;
            while (off < sz && hits < 256) {
                SIZE_T got = 0;
                ULONG chunk = 0x400000;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < patLen + 1) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    for (i = 0; i + patLen <= chunk; i++) {
                        if (buf[i] != pat[0]) continue;
                        if (RtlCompareMemory(buf + i, pat, patLen) == patLen) {
                            w = AppendFmt(w, out + 0x7000, "hit 0x%llX\n", base + off + i);
                            hits++;
                            if (hits >= 256) break;
                        }
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
    }
    w = AppendFmt(w, out + 0x7000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findstr.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] findstr done len=%lu hits=%lu\n", patLen, hits);
    ExFreePoolWithTag(buf, 'fsBF');
    ExFreePoolWithTag(out, 'fsOU');
}

/* findq <u64> : 8 字节对齐扫 qword 值，覆盖全部已提交区域 -> sc_findq.txt
 * 用于快速找 UClass 指针（如 Level 类 0x1CA77C00）的实例字段（obj+0x10） */
static VOID FindQ(PEPROCESS proc, U64 value)
{
    PUCHAR buf;
    CHAR* out;
    CHAR* w;
    U64 addr = 0x10000;
    ULONG hits = 0;
    KAPC_STATE apc;
    const ULONG CHUNK = 0x400000;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, CHUNK, 'fqBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'fqOU');
    if (!buf || !out) { if (buf) ExFreePoolWithTag(buf, 'fqBF'); if (out) ExFreePoolWithTag(out, 'fqOU'); return; }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x7000, "findq value=0x%llX\n", value);

    while (addr < 0x00007FFFFFFF0000ULL && hits < 512) {
        MBINF m; SIZE_T rr = 0;
        U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc);
            addr += 0x10000;
            continue;
        }
        base = (U64)m.Base; sz = m.Size;
        KeUnstackDetachProcess(&apc);

        if (m.State == 0x1000 && (m.Protect & 0x100) == 0 &&
            ((m.Protect & 0xFF) == 0x02 || (m.Protect & 0xFF) == 0x04 ||
             (m.Protect & 0xFF) == 0x08 || (m.Protect & 0xFF) == 0x20 ||
             (m.Protect & 0xFF) == 0x40 || (m.Protect & 0xFF) == 0x80)) {
            off = (8 - (base & 7)) & 7;
            while (off + 8 <= sz && hits < 512) {
                SIZE_T got = 0;
                ULONG n = (ULONG)((sz - off < CHUNK) ? (sz - off) : CHUNK);
                ULONG i;
                if (n < 8) break;
                n &= ~7u;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                       buf, n, KernelMode, &got)) && got == n) {
                    for (i = 0; i + 8 <= n; i += 8) {
                        if (*(U64*)(buf + i) == value) {
                            w = AppendFmt(w, out + 0x7000, "hit 0x%llX\n", base + off + i);
                            hits++;
                            if (hits >= 512) break;
                        }
                    }
                }
                off += n;
            }
        }
        addr = base + sz;
    }
    w = AppendFmt(w, out + 0x7000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findq.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] findq done value=0x%llX hits=%lu\n", value, hits);
    ExFreePoolWithTag(buf, 'fqBF');
    ExFreePoolWithTag(out, 'fqOU');
}

/* ================= sigscan：带通配符的字节模式扫描 =================
 * 用途：在模块代码里定位函数/全局变量引用
 *   例：sigscan 0x<base> <size> 48 83 EC 28 48 8B 05 ?? ?? ?? ??
 * mask[i] = 1 表示该字节要比较，0 表示通配符
 */
static VOID FindSig(PEPROCESS proc, U64 base, U64 size, const UCHAR* pat, const UCHAR* mask, ULONG patLen)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    ULONG  hits = 0;
    U64    off = 0;
    ULONG  i;

    if (!patLen || patLen > 64 || !size) { K("[sigscan] bad args\n"); return; }

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x400000, 'sgBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'sgOU');
    if (!buf || !out) { if (buf) ExFreePoolWithTag(buf,'sgBF'); if (out) ExFreePoolWithTag(out,'sgOU'); return; }
    RtlZeroMemory(out, 0x4000); w = out;
    w = AppendFmt(w, out + 0x3000, "sigscan base=0x%llX size=0x%llX len=%lu\n", base, size, patLen);

    while (off < size && hits < 64) {
        SIZE_T got = 0;
        ULONG chunk = 0x400000;
        if (off + chunk > size) chunk = (ULONG)(size - off);
        if (chunk < patLen) break;

        if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                           buf, chunk, KernelMode, &got)) && got == chunk) {
            for (i = 0; i + patLen <= chunk; i++) {
                ULONG k;
                BOOLEAN ok = TRUE;
                if (buf[i] != pat[0]) continue;
                for (k = 0; k < patLen; k++) {
                    if (mask[k] && buf[i + k] != pat[k]) { ok = FALSE; break; }
                }
                if (ok) {
                    w = AppendFmt(w, out + 0x3000, "hit 0x%llX\n", base + off + i);
                    hits++;
                    if (hits >= 64) break;
                }
            }
        }
        /* 重叠 patLen-1 字节，避免跨块漏报 */
        off += chunk - (patLen > 1 ? patLen - 1 : 0);
    }

    w = AppendFmt(w, out + 0x3000, "hits=%lu\n", hits);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_sig.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] sigscan done len=%lu hits=%lu\n", patLen, hits);
    ExFreePoolWithTag(buf, 'sgBF');
    ExFreePoolWithTag(out, 'sgOU');
}


/* 字节级备份/回滚：写全局表前先备份，出问题立刻还原 */
#define BAK_MAX 0x200
static UCHAR g_bak[BAK_MAX];
static ULONG g_bakLen = 0;
static U64   g_bakAddr = 0;

static VOID ByteBackup(PEPROCESS proc, U64 addr, ULONG len)
{
    if (!addr || !len || len > BAK_MAX) { K("[mdump] bak: bad args (len <= 0x200)\n"); return; }
    RtlZeroMemory(g_bak, sizeof(g_bak));
    if (!NT_SUCCESS(MemRead(proc, addr, g_bak, len))) {
        K("[mdump] bak: read fail\n"); g_bakLen = 0; g_bakAddr = 0; return;
    }
    g_bakLen = len; g_bakAddr = addr;
    KF("[mdump] bak ok addr=0x%llX len=%lu\n", addr, len);
}

static VOID ByteRestore(PEPROCESS proc)
{
    NTSTATUS st;
    if (!g_bakLen || !g_bakAddr) { K("[mdump] restore: no backup\n"); return; }
    st = MemWrite(proc, g_bakAddr, g_bak, g_bakLen);
    KF("[mdump] restore addr=0x%llX len=%lu status=0x%08X\n", g_bakAddr, g_bakLen, (unsigned)st);
}

static VOID ByteBackupInfo(VOID)
{
    ULONG i; CHAR* txt; CHAR* w;
    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'bkin');
    if (!txt) return;
    RtlZeroMemory(txt, 0x1000); w = txt;
    w = AppendFmt(w, txt + 0x1000, "backup addr=0x%llX len=%lu\n", g_bakAddr, g_bakLen);
    if (g_bakLen) {
        w = AppendFmt(w, txt + 0x1000, "bytes:");
        for (i = 0; i < g_bakLen && i < 0x40; i++)
            w = AppendFmt(w, txt + 0x1000, " %02X", g_bak[i]);
        w = AppendFmt(w, txt + 0x1000, "\n");
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_backup.txt", txt, (ULONG)(w - txt) + 1);
    K("[mdump] bakinfo written\n");
    ExFreePoolWithTag(txt, 'bkin');
}


/* ================= glowhit：一键高亮模板 + 实体级回滚 ================= */

#define EB_MAX 0x1C
static UCHAR g_eb[EB_MAX];
static ULONG g_ebLen = 0;
static U64   g_ebAddr = 0;

static VOID EntBackup(PEPROCESS proc, U64 ent)
{
    RtlZeroMemory(g_eb, sizeof(g_eb));
    if (!NT_SUCCESS(MemRead(proc, ent + 0x2A0, g_eb, EB_MAX))) {
        K("[glowhit] 备份读取失败\n"); g_ebLen = 0; g_ebAddr = 0; return;
    }
    g_ebLen = EB_MAX; g_ebAddr = ent + 0x2A0;
}

static VOID EntRestore(PEPROCESS proc)
{
    NTSTATUS st;
    if (!g_ebLen || !g_ebAddr) { K("[glowhit] 无实体备份\n"); return; }
    st = MemWrite(proc, g_ebAddr, g_eb, g_ebLen);
    KF("[glowhit] restoree addr=0x%llX len=%lu status=0x%08X\n",
       g_ebAddr, g_ebLen, (unsigned)st);
}

static VOID GlowHit(PEPROCESS proc, U64 ent, ULONG row)
{
    UCHAR  ctx[4];
    ULONG  focused = 3, parity = 0, rb = 0;
    float  fd = 1.0f;
    NTSTATUS st;

    if (!ent || row > 127) { K("[glowhit] 参数非法（row 需 0~127）\n"); return; }

    /* 1. 备份 */
    EntBackup(proc, ent);
    if (!g_ebLen) return;

    /* 2. 写入 */
    ctx[0] = 50;
    ctx[1] = (UCHAR)(row & 0xFF);
    ctx[2] = 0xFF;
    ctx[3] = 0x08;
    st = MemWrite(proc, ent + 0x2A0, ctx, 4);
    KF("[glowhit] contexts 写入 status=0x%08X  (50, %lu, FF, 08)\n", (unsigned)st, row);

    MemWrite(proc, ent + 0x2A8, &focused, 4);
    MemWrite(proc, ent + 0x2AC, &fd, 4);

    if (NT_SUCCESS(MemRead(proc, ent + 0x2B4, &parity, 4))) {
        parity ^= 1;
        MemWrite(proc, ent + 0x2B4, &parity, 4);
    }

    /* 3. 回读校验 */
    {
        UCHAR  c2[4] = {0,0,0,0};
        ULONG  f2 = 0, p2 = 0;
        float  d2 = 0.0f;
        MemRead(proc, ent + 0x2A0, c2, 4);
        MemRead(proc, ent + 0x2A8, &f2, 4);
        MemRead(proc, ent + 0x2AC, &d2, 4);
        MemRead(proc, ent + 0x2B4, &p2, 4);
        KF("[glowhit] 回读 contexts=%02X %02X %02X %02X  focused=%lu  fade=%.3f  parity=%lu\n",
           c2[0], c2[1], c2[2], c2[3], f2, d2, p2);
        rb = (c2[0] == 50 && c2[1] == (UCHAR)(row & 0xFF) && f2 != 0) ? 1 : 0;
    }

    if (rb)
        K("[glowhit] === 写入成功 ===\n"
          "[glowhit] 下一步：对目标造成伤害（不要击杀），触发高亮 gather\n"
          "[glowhit] 然后等待 10 秒以上，观察是否有描边\n"
          "[glowhit] 还原命令: restoree\n");
    else
        K("[glowhit] === 回读校验未通过，请检查实体地址是否有效 ===\n");
}

static VOID EntBackupInfo(PROCESSOR_NUMBER* dummy)
{
    ULONG i; CHAR* txt; CHAR* w;
    (void)dummy;
    txt = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'ebin');
    if (!txt) return;
    RtlZeroMemory(txt, 0x1000); w = txt;
    w = AppendFmt(w, txt + 0x1000, "entity backup addr=0x%llX len=%lu\n", g_ebAddr, g_ebLen);
    if (g_ebLen) {
        w = AppendFmt(w, txt + 0x1000, "bytes:");
        for (i = 0; i < g_ebLen; i++) w = AppendFmt(w, txt + 0x1000, " %02X", g_eb[i]);
        w = AppendFmt(w, txt + 0x1000, "\n");
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_entbackup.txt", txt, (ULONG)(w - txt) + 1);
    K("[glowhit] einfo written\n");
    ExFreePoolWithTag(txt, 'ebin');
}


/* ======================= 内存写入型 ESP ======================= */

/* 从表里读一行到 buf（0x34 字节） */
static BOOLEAN TabReadRow(PEPROCESS proc, ULONG row, UCHAR* buf)
{
    if (!g_tabBase) return FALSE;
    return NT_SUCCESS(MemRead(proc, g_tabBase + (U64)row * 0x34ULL, buf, 0x34));
}

/* 把 buf 写到表的一行 */
static NTSTATUS TabWriteRow(PEPROCESS proc, ULONG row, const UCHAR* buf)
{
    if (!g_tabBase) return STATUS_UNSUCCESSFUL;
    return MemWrite(proc, g_tabBase + (U64)row * 0x34ULL, (PVOID)buf, 0x34);
}

/* 复制 row 28 到 row 100~103，分别染色 */
static VOID GlowSetup(PEPROCESS proc)
{
    /* 只把 row 70 的颜色改成金黄（保留 functionBits / visibility=2 不变）
     * 依据 UC 外部 ESP 做法：直接改原生行的 RGB，不新建行
     *   row 82 = 红  vis=2  → 敌人
     *   row 70 = 金黄 vis=2 → 倒地（穿墙）
     */
    UCHAR row[0x34];
    float c[3] = { 1.0f, 0.95f, 0.40f };   /* 荧光金黄 */
    NTSTATUS st;
    ULONG fb0 = 0, vis = 0;

    if (!g_tabBase) { K("[glowsetup] 表基址未设置\n"); return; }

    if (!NT_SUCCESS(MemRead(proc, g_tabBase + (U64)(70 * 0x34), row, 0x34))) {
        K("[glowsetup] 读取 row 70 失败\n"); return;
    }
    /* 安全校验：必须是预期的原生行 */
    RtlCopyMemory(&fb0, row + 0x00, 4);
    RtlCopyMemory(&vis, row + 0x30, 4);
    if (vis != 2) {
        KF("[glowsetup] 拒绝：row70 visibility=%lu（应为 2），不改\n", vis);
        return;
    }
    KF("[glowsetup] row70 functionBits=0x%X vis=%lu → 改色为金黄\n", fb0, vis);

    /* 备份整行到字节备份槽（可用 restore 还原） */
    ByteBackup(proc, g_tabBase + (U64)(70 * 0x34), 0x34);

    RtlCopyMemory(row + 0x04, &c[0], 4);
    RtlCopyMemory(row + 0x08, &c[1], 4);
    RtlCopyMemory(row + 0x0C, &c[2], 4);

    st = MemWrite(proc, g_tabBase + (U64)(70 * 0x34), row, 0x34);
    KF("[glowsetup] row70 写入 status=0x%08X  color=(1.00,0.80,0.24) 穿墙\n", (unsigned)st);
    K("[glowsetup] 完成：敌人 row82 红/穿墙   倒地 row70 金黄/穿墙   队友不动\n");
}

static VOID GlowSetupOld(PEPROCESS proc)
{
    UCHAR base[0x34];
    static const float colors[3][3] = {
        { 1.0f, 0.0f, 0.0f },   /* 100 红：敌人 */
        { 0.0f, 1.0f, 0.0f },   /* 101 绿：队友 */
        { 1.0f, 1.0f, 0.0f }    /* 102 黄：倒地 */
    };
    ULONG i;

    if (!g_tabBase) { K("[glowsetup] 表基址未设置，先执行 tabbase\n"); return; }
    if (!TabReadRow(proc, 28, base)) { K("[glowsetup] 读取 row 28 失败\n"); return; }

    for (i = 0; i < 3; i++) {
        UCHAR buf[0x34];
        RtlCopyMemory(buf, base, 0x34);
        RtlCopyMemory(buf + 0x04, &colors[i][0], 4);
        RtlCopyMemory(buf + 0x08, &colors[i][1], 4);
        RtlCopyMemory(buf + 0x0C, &colors[i][2], 4);
        {
            NTSTATUS st = TabWriteRow(proc, 100 + i, buf);
            KF("[glowsetup] row %lu 写入 status=0x%08X  color=(%.2f,%.2f,%.2f)\n",
               100 + i, (unsigned)st, colors[i][0], colors[i][1], colors[i][2]);
        }
    }
    K("[glowsetup] 完成：100红(敌) 101绿(友) 102黄(倒地)  row 28 原生未动\n");
}

/* 选行：仅使用游戏原生的有效行（复制行引擎不认）
 *   row 82  (1,0,0)   vis=2 ALWAYS  → 敌人，穿墙
 *   row 63  (0,1,0)   vis=0         → 队友，绿
 *   row 43  (1,0.8,0.24) vis=0      → 倒地，金黄
 */

static UCHAR SysPickRow(int team, ULONG sysTeam, ULONG bleed, int hp)
{
    if ((ULONG)team == sysTeam) return ROW_SKIP;   /* 队友不动 */
    /* 本版本 m_bleedoutState 对倒地玩家恒为 0（实测），
     * 改用 hp==0 作为倒地判据（倒地掉血到 0，但实体仍在列表里） */
    if (bleed != 0 || hp == 0)  return ROW_DOWN;
    return ROW_ENEMY;
}

/* 查/更新实体的行缓存，返回旧行号（0 表示首次） */
static UCHAR SysRowGet(U64 inst)
{
    ULONG i;
    for (i = 0; i < SYS_MAX; i++) {
        if (g_sysRow[i].Used && g_sysRow[i].Inst == inst) return g_sysRow[i].Row;
    }
    return 0;
}
static VOID SysRowSetEx(U64 inst, UCHAR row, UCHAR team)
{
    ULONG i, slot = SYS_MAX;
    for (i = 0; i < SYS_MAX; i++) {
        if (g_sysRow[i].Used && g_sysRow[i].Inst == inst) {
            g_sysRow[i].Row = row; g_sysRow[i].Team = team; return;
        }
        if (!g_sysRow[i].Used && slot == SYS_MAX) slot = i;
    }
    if (slot < SYS_MAX) {
        g_sysRow[slot].Inst = inst; g_sysRow[slot].Row = row;
        g_sysRow[slot].Team = team; g_sysRow[slot].Used = 1;
    }
}

/* 查缓存的真实队伍；返回 0 表示没有缓存 */
static UCHAR SysTeamGet(U64 inst)
{
    ULONG i;
    for (i = 0; i < SYS_MAX; i++)
        if (g_sysRow[i].Used && g_sysRow[i].Inst == inst) return g_sysRow[i].Team;
    return 0;
}
static VOID SysRowClear(VOID)
{
    RtlZeroMemory(g_sysRow, sizeof(g_sysRow));
}

/* 关闭伪装时把所有被改过的队伍号写回去
 * 只写缓存里有记录、且与当前伪装值不同的实体
 * 写之前重新校验 vtable，实体已失效就跳过 */
static VOID SysRestoreAll(PEPROCESS proc)
{
    ULONG i, n = 0, skip = 0;
    if (!proc) return;
    for (i = 0; i < SYS_MAX; i++) {
        U64 vt = 0;
        ULONG ot;
        if (!g_sysRow[i].Used) continue;
        if (!g_sysRow[i].Inst || g_sysRow[i].Inst < 0x10000) { skip++; continue; }
        if (g_sysRow[i].Team < 1 || g_sysRow[i].Team > 60) { skip++; continue; }
        if ((ULONG)g_sysRow[i].Team == g_sysTeam) { skip++; continue; }
        if (!NT_SUCCESS(MemRead(proc, g_sysRow[i].Inst, &vt, 8)) || !vt) { skip++; continue; }
        ot = (ULONG)g_sysRow[i].Team;
        if (NT_SUCCESS(MemWrite(proc, g_sysRow[i].Inst + 0x340, &ot, 4))) n++;
        else skip++;
    }
    SysRowClear();
    KF("[mdump] SysRestoreAll 还原 %lu 个，跳过 %lu 个\n", n, skip);
}

/* 主循环：每调用一次扫描一遍玩家实体 */
static VOID GlowSysTick(PEPROCESS proc, U64 modBase)
{
    PUCHAR buf;
    U64 arrVa, localInst = 0, playerVt = 0;
    ULONG off, written = 0, skipped = 0, mates = 0, far = 0, capped = 0, stable_skip = 0;

    if (!g_sysOn) return;
    if (!g_tabBase) { K("[glowsys] 表基址未设置\n"); return; }
    if (g_localIdx == 0xFFFFFFFFu) { K("[glowsys] 本地玩家未确定，先 findlocal\n"); return; }

    arrVa = modBase + RVA_ENTITY_ARRAY;

    /* 读本地玩家坐标，用于距离限制 */
    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        U64 li = 0;
        MemRead(proc, entry, &li, 8);
        if (li) {
            float sp[3] = {0,0,0};
            if (ReadEntPos(proc, li, sp)) {
                g_sysSelfPos[0] = sp[0]; g_sysSelfPos[1] = sp[1]; g_sysSelfPos[2] = sp[2];
            }
        }
    }

    /* 本地玩家实体 → 玩家 vtable */
    {
        ULONG h = (g_sysTeam << 0) | 0;   /* 占位，下面直接用索引 */
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        ULONG ser = 0;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8))) return;
        MemRead(proc, entry + 8, &ser, 4);
        if (!localInst) return;
        if (!NT_SUCCESS(MemRead(proc, localInst, &playerVt, 8)) || !playerVt) return;
        (void)h;
    }

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'sysB');
    if (!buf) return;

    for (off = 0; off < 0x200000; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            int team = 0, hp = 0, sh = 0;
            UCHAR row;
            ULONG focused = 3, parity = 0;
            float fd = 1.0f;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (inst == localInst) continue;                 /* 跳过自己 */

            /* ===== 校验：vtable 必须匹配玩家类 ===== */
            if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || vt != playerVt) continue;

            /* ===== 取真实队伍：优先用缓存，避免读到我们自己伪装后的值 ===== */
            {
                UCHAR cachedTeam = SysTeamGet(inst);
                if (cachedTeam) {
                    team = (int)cachedTeam;
                } else {
                    if (!NT_SUCCESS(MemRead(proc, inst + 0x340, &team, 4))) continue;
                    if (team < 1 || team > 60) { skipped++; continue; }
                    SysRowSetEx(inst, 0, (UCHAR)team);   /* 只缓存队伍 */
                }
            }
            if (!NT_SUCCESS(MemRead(proc, inst + 0x330, &hp, 4))) continue;
            if (hp < 0 || hp > 200) { skipped++; continue; }
            MemRead(proc, inst + 0x18C, &sh, 4);
            if (sh < 0 || sh > 200) sh = 0;

            /* ===== 距离过滤：超过阈值不碰，避免小队面板被塞满 ===== */
            if (g_sysSelfPos[0] != 0.0f || g_sysSelfPos[1] != 0.0f) {
                float ep[3] = {0,0,0};
                if (ReadEntPos(proc, inst, ep)) {
                    float dx = ep[0] - g_sysSelfPos[0];
                    float dy = ep[1] - g_sysSelfPos[1];
                    float dz = ep[2] - g_sysSelfPos[2];
                    float d2 = dx*dx + dy*dy + dz*dz;
                    if (d2 > g_sysMaxDist * g_sysMaxDist) {
                        /* 走出范围：把队伍号还原，否则它会保持 team=我方 → 被当成队友显示蓝色描边 */
                        UCHAR orig = SysTeamGet(inst);
                        if (orig && orig != (UCHAR)g_sysTeam) {
                            ULONG ot = (ULONG)orig;
                            MemWrite(proc, inst + 0x340, &ot, 4);
                        }
                        far++;
                        continue;
                    }
                }
            }

            /* ===== 选行；队友直接跳过，保持原生 ===== */
            {
                ULONG bleed = 0;
                if ((ULONG)team == g_sysTeam) { mates++; continue; }
                MemRead(proc, inst + 0x27A8, &bleed, 4);
                if (bleed > 8) bleed = 0;      /* 异常值忽略 */
                row = SysPickRow(team, g_sysTeam, bleed, hp);
                if (!row) continue;
            }

            /* ===== 队伍处理 =====
             * 模式 0（默认）：完全不碰队伍相关字段
             *   理由：改 m_iTeamNum 会让实体掉进引擎「友方高亮分支」，
             *        该分支硬编码蓝色描边且忽略 contexts[]，自定义 glow 全部失效
             * 模式 1：改 m_iTeamNum（高副作用，仅调试用） */
            if (g_sysSpoof == 1) {
                /* 模式 1：改实体 m_iTeamNum，会污染小队面板 / 地图 */
                MemWrite(proc, inst + 0x340, &g_sysTeam, 4);
            }

            /* ===== 写高亮字段 ===== */
            {
UCHAR blk[0x18];
                  UCHAR cur[4] = {0,0,0,0};

                  /* 一次性写 0x2A0~0x2B7 共 0x18 字节，把多步写入压成单次，
                     大幅缩小「实体中途被回收导致写坏内存」的窗口 */
                  RtlZeroMemory(blk, sizeof(blk));
                  blk[0x00] = (UCHAR)row;
                  blk[0x01] = (UCHAR)row;
                  blk[0x02] = 0xFF;
                  blk[0x03] = 0x08;
                  blk[0x04] = (UCHAR)row;
                  blk[0x05] = (UCHAR)row;
                  blk[0x06] = 0xFF;
                  blk[0x07] = 0x08;
                  RtlCopyMemory(blk + 0x08, &focused, 4);
                  RtlCopyMemory(blk + 0x0C, &fd, 4);
                  RtlCopyMemory(blk + 0x14, &parity, 4);

                  /* 1) 读当前状态，判断是否需要写 */
                  MemRead(proc, inst + 0x2A0, cur, 4);
                  {
                      ULONG curFoc = 0, pcur = 0;
                      float curFade = 0.0f;
                      BOOLEAN needWrite = FALSE;

                      MemRead(proc, inst + 0x2A8, &curFoc, 4);
                      MemRead(proc, inst + 0x2AC, &curFade, 4);
                      MemRead(proc, inst + 0x2B4, &pcur, 4);

                      /* contexts 不对 / focused 不对 / fade 不对 → 需要写 */
                      if (cur[0] != (UCHAR)row || cur[1] != (UCHAR)row) needWrite = TRUE;
                      if (curFoc != 3) needWrite = TRUE;
                      if (curFade < 0.99f || curFade > 1.01f) needWrite = TRUE;

                      if (!needWrite) {
                          /* 状态已正确，本实体本轮跳过，不做任何写入 */
                          stable_skip++;
                          SysRowSetEx(inst, (UCHAR)row, (UCHAR)team);
                          continue;
                      }

                      /* 行号变了才翻转 parity */
                      if (cur[1] != (UCHAR)row) pcur ^= 1;
                      RtlCopyMemory(blk + 0x14, &pcur, 4);
                  }

                  /* 单轮写入数量限制：超出就跳过，下一轮再处理 */
                  if (written >= SYS_MAX_PER_PASS) { capped++; continue; }

                  /* 写前最后确认 vtable，实体已回收就放弃 */
                  {
                      U64 vtNow = 0;
                      if (!NT_SUCCESS(MemRead(proc, inst, &vtNow, 8)) || vtNow != playerVt) {
                          far++; continue;
                      }
                  }
                  MemWrite(proc, inst + 0x2A0, blk, sizeof(blk));

                  /* 模式 2：复制本地玩家的 m_highlightTeamIndex(+0x1D4)
                   * / m_highlightTeamBits(+0x1E4) 到目标实体
                   * 这两个字段属于 DT_HighlightSettings，只被高亮 selector 读，
                   * 不影响小队面板 / 小地图 / 大地图（它们读 m_iTeamNum） */
                  if (g_sysSpoof == 2) {
                      ULONG ltIdx = 0, ltBits = 0;
                      if (NT_SUCCESS(MemRead(proc, localInst + 0x1D4, &ltIdx, 4)) &&
                          NT_SUCCESS(MemRead(proc, localInst + 0x1E4, &ltBits, 4))) {
                          MemWrite(proc, inst + 0x1D4, &ltIdx, 4);
                          MemWrite(proc, inst + 0x1E4, &ltBits, 4);
                      }
                  }
                  SleepMs(2);   /* 实体之间留间隔，降低瞬时压力 */
            }
            SysRowSetEx(inst, (UCHAR)row, (UCHAR)team);
            written++;
        }
    }
    ExFreePoolWithTag(buf, 'sysB');

    if ((g_sysPass % 8) == 0)
        KF("[glowsys] pass=%lu 已写=%lu 已就绪=%lu 队友=%lu 距离外=%lu 限流=%lu\n",
           g_sysPass, written, stable_skip, mates, far, capped);
    g_sysPass++;
    (void)SysRowGet;
}


/* 校验表基址是否有效：读 row50 的 functionBits == 0xC040670F */
static BOOLEAN TabValid(PEPROCESS proc)
{
    ULONG fb = 0;
    if (!g_tabBase) return FALSE;
    if (!NT_SUCCESS(MemRead(proc, g_tabBase + (U64)(50 * 0x34), &fb, 4))) return FALSE;
    return (fb == 0xC040670F) ? TRUE : FALSE;
}

/* 一条命令完成全部设置 */
static VOID GlowAuto(PEPROCESS proc, U64 modBase, ULONG team)
{
    ULONG t0, t1;

    if (team < 1 || team > 60) { K("[glowauto] 队伍号需 1~60\n"); return; }
    g_sysTeam = team;

    /* ---- 1. 本地玩家 ---- */
    if (g_localIdx == 0xFFFFFFFFu) {
        K("[glowauto] 本地玩家未确定，自动执行 findlocal...\n");
        KF("[glowauto] findlocal arr=0x%llX\n", modBase + RVA_ENTITY_ARRAY);
        FindLocal(proc, modBase + RVA_ENTITY_ARRAY);
    }
    if (g_localIdx == 0xFFFFFFFFu) {
        K("[glowauto] 失败：找不到本地玩家，请进对局后重试\n");
        return;
    }
    KF("[glowauto] 本地玩家 idx=%lu ser=%lu\n", g_localIdx, g_localSer);

    /* ---- 2. 表基址 ---- */
    if (TabValid(proc)) {
        KF("[glowauto] 表基址缓存有效 tabbase=0x%llX（跳过扫描）\n", g_tabBase);
    } else {
        K("[glowauto] 表基址无效，自动扫描（约 90~120 秒）...\n");
        t0 = (ULONG)(KeQueryInterruptTime() / 10000ULL);
        Scan32(proc, 0xC040670F);
        t1 = (ULONG)(KeQueryInterruptTime() / 10000ULL);
        KF("[glowauto] 扫描耗时 %lu ms\n", t1 - t0);
        if (!TabValid(proc)) {
            K("[glowauto] 扫描后仍无效，请手动 tabbase\n");
            return;
        }
        KF("[glowauto] 新表基址 = 0x%llX\n", g_tabBase);
    }

    /* ---- 3. 开启主循环 ---- */
    g_sysOn = 1;
    g_sysPass = 0;
    SysRowClear();
    KF("[glowauto] 已开启  team=%lu  spoof=%lu（0=不碰队伍字段 1=改team）\n",
       g_sysTeam, g_sysSpoof);
    K("[glowauto] 敌人 row82 红/穿墙  倒地 row43 黄  队友保持原生\n");
}


/* glowcolor R G B（0~255）：运行时改 row 70 的颜色，不用重编译
 * 例：glowcolor 255 242 102  → (1.00, 0.95, 0.40) 荧光金黄
 */
static VOID GlowColor(PEPROCESS proc, ULONG r, ULONG g, ULONG b)
{
    UCHAR row[0x34];
    float c[3];
    ULONG vis = 0;
    NTSTATUS st;

    if (!g_tabBase) { K("[glowcolor] 表基址未设置\\n"); return; }
    if (r > 255 || g > 255 || b > 255) { K("[glowcolor] 分量需 0~255\\n"); return; }

    if (!NT_SUCCESS(MemRead(proc, g_tabBase + (U64)(70 * 0x34), row, 0x34))) {
        K("[glowcolor] 读取 row70 失败\\n"); return;
    }
    RtlCopyMemory(&vis, row + 0x30, 4);
    if (vis != 2) {
        KF("[glowcolor] 拒绝：row70 vis=%lu（应为 2）\\n", vis);
        return;
    }

    c[0] = (float)r / 255.0f;
    c[1] = (float)g / 255.0f;
    c[2] = (float)b / 255.0f;
    RtlCopyMemory(row + 0x04, &c[0], 4);
    RtlCopyMemory(row + 0x08, &c[1], 4);
    RtlCopyMemory(row + 0x0C, &c[2], 4);

    st = MemWrite(proc, g_tabBase + (U64)(70 * 0x34), row, 0x34);
    KF("[glowcolor] row70 = (%.2f,%.2f,%.2f)  status=0x%08X\\n",
       c[0], c[1], c[2], (unsigned)st);
}


/* dumpblk 0x<addr> <len>：把一段内存以 dword 列表写到 sc_dump.txt
 * 用于离线分析实体内存（例如查找第二份队伍副本） */
static VOID DumpBlk(PEPROCESS proc, U64 addr, ULONG len)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    ULONG  i;

    if (len == 0 || len > 0x4000) { K("[dumpblk] len 需 1~16384\n"); return; }
    len &= ~3u;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, len, 'dmpB');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'dmpO');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'dmpB');
        if (out) ExFreePoolWithTag(out, 'dmpO');
        return;
    }
    if (!NT_SUCCESS(MemRead(proc, addr, buf, len))) {
        K("[dumpblk] 读取失败\n");
        ExFreePoolWithTag(buf, 'dmpB');
        ExFreePoolWithTag(out, 'dmpO');
        return;
    }

    w = out;
    w = AppendFmt(w, out + 0xF000, "base=0x%llX len=0x%X\n", addr, len);
    for (i = 0; i + 4 <= len; i += 4) {
        ULONG v;
        RtlCopyMemory(&v, buf + i, 4);
        w = AppendFmt(w, out + 0xF000, "0x%04X 0x%08X %ld\n", i, v, (long)(INT32)v);
    }
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_dump.txt", out, (ULONG)(w - out) + 1);
    KF("[dumpblk] done addr=0x%llX len=0x%X\n", addr, len);

    ExFreePoolWithTag(buf, 'dmpB');
    ExFreePoolWithTag(out, 'dmpO');
}


/* ===== 自动初始化 =====
 * 驱动自己完成：找本地玩家 → 读我方队伍 → 定位表 → 开循环
 * 用户不需要在落地后做任何操作
 */
static VOID GlowAutoTick(PEPROCESS proc, U64 modBase)
{
    U64 arrVa = modBase + RVA_ENTITY_ARRAY;

    if (g_userOff) return;

    /* 1) 本地玩家：找不到时逐级退避，避免在大厅里每 2 秒白扫 2MB */
    if (g_localIdx == 0xFFFFFFFFu) {
        static ULONG s_backoff = 0;
        if (s_backoff > 0) { s_backoff--; return; }
        FindLocal(proc, arrVa);
        if (g_localIdx == 0xFFFFFFFFu) s_backoff = 15;   /* 失败后等 5 轮（约 10 秒）再试 */
        else s_backoff = 0;
        return;
    }

    /* 2) 校验本地实体是否还有效；顺便读我方队伍号 */
    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        U64 li = 0, vt = 0;
        int t = 0;
        if (!NT_SUCCESS(MemRead(proc, entry, &li, 8)) || !li) {
            g_localIdx = 0xFFFFFFFFu; g_sysOn = 0; return;
        }
        if (!NT_SUCCESS(MemRead(proc, li, &vt, 8)) || !vt) {
            g_localIdx = 0xFFFFFFFFu; g_sysOn = 0; return;
        }
        if (NT_SUCCESS(MemRead(proc, li + 0x340, &t, 4)) && t >= 1 && t <= 60) {
            if (g_sysTeam != (ULONG)t) {
                g_sysTeam = (ULONG)t;
                SysRowClear();
                KF("[auto] 我方队伍 = %d\n", t);
            }
        } else {
            g_localIdx = 0xFFFFFFFFu; g_sysOn = 0; return;
        }
    }

    /* 3) 表基址 */
    if (!TabValid(proc)) {
        ULONG t0, t1;
        if (g_sysOn) { g_sysOn = 0; K("[auto] 表失效，重新定位\n"); }
        K("[auto] 扫描高亮表（仅一次）...\n");
        t0 = (ULONG)(KeQueryInterruptTime() / 10000ULL);
        Scan32(proc, 0xC040670F);
        t1 = (ULONG)(KeQueryInterruptTime() / 10000ULL);
        if (!TabValid(proc)) {
            KF("[auto] 扫描失败（耗时 %lu ms），稍后重试\n", t1 - t0);
            return;
        }
        KF("[auto] 表基址 = 0x%llX  扫描耗时 %lu ms\n", g_tabBase, t1 - t0);
    }

    /* 4) 开启：只有显式要求时才开队伍伪装
     * 默认行为改为“只定位表”，避免污染 UI */
    if (!g_sysOn && g_autoSys) {
        g_sysOn = 1; g_sysPass = 0; SysRowClear();
        KF("[auto] 已自动开启 team=%lu maxDist=%lu米\n",
           g_sysTeam, (ULONG)(g_sysMaxDist / 100.0f));
    }
    if (!g_loggedInit) {
        g_loggedInit = 1;
        {
            ULONG up = (ULONG)(KeQueryInterruptTime() / 10000000ULL);
            KF("[auto] 表已就绪（队伍伪装=%lu）系统运行 %lu 秒\n",
               (ULONG)g_autoSys, up);
        }
    }
}


/* findptrs <value64>：在模块镜像里扫「等于 value 的 8 字节指针」
 * 输出 RVA，用于反查全局指针的 RVA（找到后就能像 DLL 一样一次解引用拿地址）
 */
static VOID FindPtrs(PEPROCESS proc, U64 modBase, U64 value)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    ULONG  hits = 0, scanned = 0, secs = 0;
    UCHAR  hdr[0x1000];
    ULONG  e_lfanew = 0, nsec = 0, i;
    U64    secTab = 0;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'fpBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'fpOU');
    if (!buf || !out) { if(buf)ExFreePoolWithTag(buf,'fpBF'); if(out)ExFreePoolWithTag(out,'fpOU'); return; }

    w = out;
    w = AppendFmt(w, out + 0xF000, "module=0x%llX target=0x%llX\n", modBase, value);

    /* 读 PE 头 */
    if (!NT_SUCCESS(MemRead(proc, modBase, hdr, sizeof(hdr)))) {
        K("[findptrs] PE 头读取失败\n");
        ExFreePoolWithTag(buf, 'fpBF'); ExFreePoolWithTag(out, 'fpOU'); return;
    }
    if (hdr[0] != 'M' || hdr[1] != 'Z') { K("[findptrs] 不是 MZ\n"); ExFreePoolWithTag(buf, 'fpBF'); ExFreePoolWithTag(out, 'fpOU'); return; }

    RtlCopyMemory(&e_lfanew, hdr + 0x3C, 4);
    if (e_lfanew + 0x18 + 40 * 4 >= 0x1000) { K("[findptrs] PE 头越界\n"); ExFreePoolWithTag(buf, 'fpBF'); ExFreePoolWithTag(out, 'fpOU'); return; }

    /* IMAGE_NT_HEADERS64: Signature(4) + FileHeader(20) + OptionalHeader */
    {
        UCHAR* nt = hdr + e_lfanew;
        USHORT magic = *(USHORT*)(nt + 0x18);
        ULONG  optSize = *(ULONG*)(nt + 0x14);
        UCHAR* oh = nt + 0x18;
        RtlCopyMemory(&nsec, nt + 0x06, 2);                 /* NumberOfSections */
        if (magic == 0x20B) {
            RtlCopyMemory(&secTab, (U64*)(0), 0);           /* 占位，下面计算 */
            secTab = modBase + e_lfanew + 0x18 + optSize;   /* 节表位置 */
        } else {
            secTab = modBase + e_lfanew + 0x18 + optSize;
        }
        (void)oh;
    }

    w = AppendFmt(w, out + 0xF000, "numberOfSections=%lu secTab=0x%llX\n", nsec, secTab);
    if (nsec > 96) nsec = 96;

    /* 遍历节表，只扫「可写 + 已初始化数据」的段 */
    for (i = 0; i < nsec && hits < 400; i++) {
        UCHAR sec[40];
        CHAR  nm[9];
        ULONG vsize = 0, vaddr = 0, chars = 0, rva, sz;
        ULONG off;

        if (!NT_SUCCESS(MemRead(proc, secTab + (U64)i * 40, sec, 40))) continue;
        RtlZeroMemory(nm, sizeof(nm));
        RtlCopyMemory(nm, sec, 8);
        RtlCopyMemory(&vsize, sec + 8, 4);
        RtlCopyMemory(&vaddr, sec + 12, 4);
        RtlCopyMemory(&chars, sec + 36, 4);

        /* 只要可写(0x80000000) 且 含已初始化数据(0x40) */
        if (!(chars & 0x80000000u) || !(chars & 0x40u)) continue;
        if (!vsize || vsize > 0x8000000u) continue;

        w = AppendFmt(w, out + 0xF000, "section %s rva=0x%X size=0x%X chars=0x%X\n",
                      nm, vaddr, vsize, chars);

        for (off = 0; off + 0x10000 <= vsize && hits < 400; off += 0x10000) {
            SIZE_T got = 0;
            ULONG k;
            rva = vaddr + off;
            sz = 0x10000;
            if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(modBase + rva), PsGetCurrentProcess(),
                                                buf, sz, KernelMode, &got)) || got != sz)
                continue;
            scanned += sz;
            for (k = 0; k + 8 <= sz; k += 8) {
                U64 v;
                RtlCopyMemory(&v, buf + k, 8);
                if (v == value) {
                    w = AppendFmt(w, out + 0xF000, "HIT rva=0x%X addr=0x%llX\n",
                                  rva + k, modBase + rva + k);
                    hits++;
                    if (hits >= 400) break;
                }
            }
        }
        secs++;
    }
    w = AppendFmt(w, out + 0xF000, "hits=%lu sectionsScanned=%lu bytesScanned=0x%X\n",
                  hits, secs, scanned);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findptrs.txt", out, (ULONG)(w - out) + 1);
    KF("[findptrs] done hits=%lu sections=%lu scanned=0x%X\n", hits, secs, scanned);
    ExFreePoolWithTag(buf, 'fpBF');
    ExFreePoolWithTag(out, 'fpOU');
}

/* near [米]：列出附近敌人（距离 / 高度差 / 水平角），用于高抛雷判断
 * 坐标单位是游戏单位，100 单位 ≈ 1 米
 */
static void NearList(PEPROCESS proc, U64 modBase, ULONG maxMeters)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 arrVa, localInst = 0, playerVt = 0;
    float selfP[3] = {0,0,0}, selfCam[3] = {0,0,0};
    ULONG off, cnt = 0;

    arrVa = modBase + RVA_ENTITY_ARRAY;

    /* 本地玩家 */
    if (g_localIdx == 0xFFFFFFFFu) {
        FindLocal(proc, arrVa);
        if (g_localIdx == 0xFFFFFFFFu) { K("[near] 本地玩家未确定\n"); return; }
    }
    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        U64 ser = 0;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8)) || !localInst) {
            K("[near] 本地实体读取失败\n"); return;
        }
        (void)ser;
        MemRead(proc, localInst, &playerVt, 8);
        ReadEntPos(proc, localInst, selfP);
        MemRead(proc, localInst + 0x1F78, selfCam, sizeof(selfCam));
    }

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'nrBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x6000, 'nrOU');
    if (!buf || !out) { if(buf)ExFreePoolWithTag(buf,'nrBF'); if(out)ExFreePoolWithTag(out,'nrOU'); return; }

    w = out;
    w = AppendFmt(w, out + 0x5000, "self=(%.0f,%.0f,%.0f) cam=(%.0f,%.0f,%.0f)\n",
                  selfP[0], selfP[1], selfP[2], selfCam[0], selfCam[1], selfCam[2]);

    for (off = 0; off < 0x200000 && cnt < 40; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            float ep[3] = {0,0,0};
            int hp = 0, team = 0;
            float dx, dy, dz, dist2, hdist;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (inst == localInst) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || vt != playerVt) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x340, &team, 4))) continue;
            if (team < 1 || team > 60) continue;
            if (!NT_SUCCESS(MemRead(proc, inst + 0x330, &hp, 4))) continue;
            if (hp < 0 || hp > 200) continue;
            if (!ReadEntPos(proc, inst, ep)) continue;

            dx = ep[0] - selfP[0];
            dy = ep[1] - selfP[1];
            dz = ep[2] - selfP[2];
            dist2 = dx*dx + dy*dy;
            hdist = dist2 > 0.0f ? dist2 : 0.0f;
            /* 手写开方，避免内核无 sqrtf */
            {
                float r = hdist;
                ULONG it;
                if (r > 0.0f) {
                    float x = r * 0.5f + 0.5f;
                    for (it = 0; it < 20; it++) x = 0.5f * (x + r / x);
                    hdist = x;
                }
            }
            if (hdist > (float)maxMeters * 100.0f) continue;

            w = AppendFmt(w, out + 0x5000,
                "dist=%lu m  dh=%lu m  hp=%d team=%d pos=(%.0f,%.0f,%.0f)\n",
                (ULONG)(hdist / 100.0f), (long)(dz / 100.0f), hp, team,
                ep[0], ep[1], ep[2]);
            cnt++;
        }
    }
    w = AppendFmt(w, out + 0x5000, "count=%lu\n", cnt);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_near.txt", out, (ULONG)(w - out) + 1);
    KF("[near] done count=%lu maxMeters=%lu\n", cnt, maxMeters);
    ExFreePoolWithTag(buf, 'nrBF');
    ExFreePoolWithTag(out, 'nrOU');
}


/* 查询/更新武器状态缓存（用于判断是否需要写入） */
static UCHAR WpCacheGet(U64 inst)
{
    ULONG i;
    for (i = 0; i < WP_CACHE; i++)
        if (g_wpCache[i].Used && g_wpCache[i].Inst == inst) return g_wpCache[i].Ctx;
    return 0;
}
static VOID WpCacheSet(U64 inst, UCHAR row)
{
    ULONG i, slot = WP_CACHE;
    for (i = 0; i < WP_CACHE; i++) {
        if (g_wpCache[i].Used && g_wpCache[i].Inst == inst) { g_wpCache[i].Ctx = row; return; }
        if (!g_wpCache[i].Used && slot == WP_CACHE) slot = i;
    }
    if (slot < WP_CACHE) { g_wpCache[slot].Inst = inst; g_wpCache[slot].Ctx = row; g_wpCache[slot].Used = 1; }
}
static VOID WpCacheClear(VOID) { RtlZeroMemory(g_wpCache, sizeof(g_wpCache)); }

/* 武器 glow 主循环
 * 与玩家 glow 的关键差异：不做 m_iTeamNum 伪装
 * 武器实体不会被注册进 squad 数组，因此没有小队面板 / 地图污染
 */
static VOID WeaponTick(PEPROCESS proc, U64 modBase)
{
    PUCHAR buf;
    U64 arrVa;
    ULONG off, written = 0, ready = 0, far = 0, capped = 0, invalid = 0;
    UCHAR row = (UCHAR)(ROW_ENEMY & 0xFF);

    if (!g_weaponOn || !g_weaponVt) return;
    arrVa = modBase + RVA_ENTITY_ARRAY;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'wpBF');
    if (!buf) return;

    for (off = 0; off < 0x200000; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            UCHAR blk[0x18], cur[4];
            ULONG focused = 3, parity = 0, curFoc = 0, pcur = 0;
            float fd = 1.0f, curFade = 0.0f;
            BOOLEAN needWrite = FALSE;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || vt != g_weaponVt) continue;

            /* 距离过滤：读不到坐标就不过滤（武器可能没有标准位置字段） */
            if (g_weaponMaxDist > 0.0f && g_sysSelfPos[0] != 0.0f) {
                float wp[3] = {0,0,0};
                if (ReadEntPos(proc, inst, wp)) {
                    float dx = wp[0]-g_sysSelfPos[0], dy = wp[1]-g_sysSelfPos[1], dz = wp[2]-g_sysSelfPos[2];
                    if (dx*dx + dy*dy + dz*dz > g_weaponMaxDist * g_weaponMaxDist) { far++; continue; }
                }
            }

            if (written >= WP_MAX_PER_PASS) { capped++; continue; }

            MemRead(proc, inst + 0x2A0, cur, 4);
            MemRead(proc, inst + 0x2A8, &curFoc, 4);
            MemRead(proc, inst + 0x2AC, &curFade, 4);
            MemRead(proc, inst + 0x2B4, &pcur, 4);

            if (cur[0] != row || cur[1] != row)     needWrite = TRUE;
            if (curFoc != 3)                        needWrite = TRUE;
            if (curFade < 0.99f || curFade > 1.01f) needWrite = TRUE;

            if (!needWrite) { ready++; WpCacheSet(inst, row); continue; }

            if (cur[1] != row) pcur ^= 1;

            RtlZeroMemory(blk, sizeof(blk));
            blk[0x00] = row; blk[0x01] = row; blk[0x02] = 0xFF; blk[0x03] = 0x08;
            blk[0x04] = row; blk[0x05] = row; blk[0x06] = 0xFF; blk[0x07] = 0x08;
            RtlCopyMemory(blk + 0x08, &focused, 4);
            RtlCopyMemory(blk + 0x0C, &fd, 4);
            RtlCopyMemory(blk + 0x14, &pcur, 4);

            /* 写前再确认一次 vtable，实体已回收就放弃 */
            {
                U64 vtNow = 0;
                if (!NT_SUCCESS(MemRead(proc, inst, &vtNow, 8)) || vtNow != g_weaponVt) { invalid++; continue; }
            }
            MemWrite(proc, inst + 0x2A0, blk, sizeof(blk));
            SleepMs(1);
            WpCacheSet(inst, row);
            written++;
        }
    }
    ExFreePoolWithTag(buf, 'wpBF');

    if ((g_wpPass % 8) == 0)
        KF("[weapon] pass=%lu 已写=%lu 已就绪=%lu 距离外=%lu 限流=%lu 失效=%lu\n",
           g_wpPass, written, ready, far, capped, invalid);
    g_wpPass++;
}


/* weaponprobe：对指定 vtable 的实体 dump 高亮结构 + 位置，验证偏移是否与玩家一致 */
static VOID WeaponProbe(PEPROCESS proc, U64 modBase, U64 vt)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 arrVa;
    ULONG off, cnt = 0, hit = 0;

    arrVa = modBase + RVA_ENTITY_ARRAY;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'wpPB');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'wpPO');
    if (!buf || !out) { if(buf)ExFreePoolWithTag(buf,'wpPB'); if(out)ExFreePoolWithTag(out,'wpPO'); return; }

    w = out;
    w = AppendFmt(w, out + 0x7000, "weaponprobe vt=0x%llX\n", vt);

    for (off = 0; off < 0x200000 && cnt < 24; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000 && cnt < 24; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 v = 0;
            UCHAR ctx[4] = {0,0,0,0};
            ULONG foc = 0, par = 0;
            float fd = 0.0f, pos[3] = {0,0,0};
            BOOLEAN posOk;

            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &v, 8)) || v != vt) continue;
            hit++;

            MemRead(proc, inst + 0x2A0, ctx, 4);
            MemRead(proc, inst + 0x2A8, &foc, 4);
            MemRead(proc, inst + 0x2AC, &fd, 4);
            MemRead(proc, inst + 0x2B4, &par, 4);
            posOk = ReadEntPos(proc, inst, pos);

            w = AppendFmt(w, out + 0x7000,
                "0x%llX ctx=%02X %02X %02X %02X foc=%lu fade=%.2f par=%lu pos=%s(%.0f,%.0f,%.0f)\n",
                inst, ctx[0], ctx[1], ctx[2], ctx[3], foc, fd, par,
                posOk ? "" : "INVALID", pos[0], pos[1], pos[2]);
            cnt++;
        }
    }
    w = AppendFmt(w, out + 0x7000, "matched=%lu\n", hit);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_weaponprobe.txt", out, (ULONG)(w - out) + 1);
    KF("[weaponprobe] done vt=0x%llX matched=%lu\n", vt, hit);
    ExFreePoolWithTag(buf, 'wpPB');
    ExFreePoolWithTag(out, 'wpPO');
}


/* findweapon：从本地玩家内存里找「实体句柄」，反查目标实体的 vtable
 * 原理：手里拿着/瞄准的武器必然有一个句柄指向武器实体
 * 输出 (本地偏移, 句柄, 目标实体, 目标vtable)，vtable 频次最高的就是武器类
 */
static VOID FindWeapon(PEPROCESS proc, U64 modBase)
{
    U64 arrVa, localInst = 0, playerVt = 0;
    PUCHAR lbuf;
    CHAR*  out;
    CHAR*  w;
    ULONG  off, hits = 0;

    arrVa = modBase + RVA_ENTITY_ARRAY;
    if (g_localIdx == 0xFFFFFFFFu) { K("[findweapon] 本地玩家未确定\n"); return; }
    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8)) || !localInst) {
            K("[findweapon] 本地实体读取失败\n"); return;
        }
        MemRead(proc, localInst, &playerVt, 8);
    }

    lbuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'fwLB');
    out  = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'fwOU');
    if (!lbuf || !out) { if(lbuf)ExFreePoolWithTag(lbuf,'fwLB'); if(out)ExFreePoolWithTag(out,'fwOU'); return; }

    w = out;
    w = AppendFmt(w, out + 0xF000, "local=0x%llX playerVt=0x%llX arr=0x%llX\n",
                  localInst, playerVt, arrVa);

    if (!NT_SUCCESS(MemRead(proc, localInst, lbuf, 0x4000))) {
        K("[findweapon] 本地玩家内存读取失败\n");
        ExFreePoolWithTag(lbuf, 'fwLB'); ExFreePoolWithTag(out, 'fwOU'); return;
    }

    for (off = 0; off + 4 <= 0x4000 && hits < 400; off += 4) {
        ULONG h;
        ULONG idx, ser;
        U64 entry, inst2 = 0, vt = 0;
        ULONG ser2 = 0;

        RtlCopyMemory(&h, lbuf + off, 4);
        idx = h & 0xFFFF;
        ser = h >> 16;
        if (idx == 0 || idx > 8192) continue;
        if (ser == 0) continue;

        entry = arrVa + (U64)idx * ENT_STRIDE;
        if (!NT_SUCCESS(MemRead(proc, entry, &inst2, 8))) continue;
        if (!inst2 || inst2 < 0x10000 || (inst2 >> 47)) continue;
        if (!NT_SUCCESS(MemRead(proc, entry + 8, &ser2, 4))) continue;
        if (ser2 != ser) continue;
        if (!NT_SUCCESS(MemRead(proc, inst2, &vt, 8)) || !vt) continue;
        if (vt == playerVt) continue;
        /* vtable 应该落在模块镜像范围内 */
        if (vt < modBase || vt > modBase + 0xE000000ULL) continue;

        w = AppendFmt(w, out + 0xF000, "off=0x%04X h=0x%08X inst=0x%llX vt=0x%llX\n",
                      off, h, inst2, vt);
        hits++;
    }
    w = AppendFmt(w, out + 0xF000, "hits=%lu\n\n", hits);

    /* vtable 频次统计：出现次数多的才是 CWeaponX，viewmodel 频次低 */
    {
        U64  vtList[64];
        ULONG vtCnt[64];
        U64  vtPos[64];
        BOOLEAN vtHasPos[64];
        ULONG nvt = 0, p;
        LPSTR p2 = out;
        ULONG ln;

        RtlZeroMemory(vtList, sizeof(vtList));
        RtlZeroMemory(vtCnt, sizeof(vtCnt));
        RtlZeroMemory(vtPos, sizeof(vtPos));
        RtlZeroMemory(vtHasPos, sizeof(vtHasPos));

        /* 重新走一遍候选，统计 */
        for (p = 0; p + 4 <= 0x4000; p += 4) {
            ULONG h, idx, ser, ser2 = 0, i2, slot = 64;
            U64 entry, inst2 = 0, vt = 0;
            float pos[3] = {0,0,0};
            BOOLEAN ok;

            RtlCopyMemory(&h, lbuf + p, 4);
            idx = h & 0xFFFF; ser = h >> 16;
            if (idx == 0 || idx > 8192 || ser == 0) continue;
            entry = arrVa + (U64)idx * ENT_STRIDE;
            if (!NT_SUCCESS(MemRead(proc, entry, &inst2, 8))) continue;
            if (!inst2 || inst2 < 0x10000 || (inst2 >> 47)) continue;
            if (!NT_SUCCESS(MemRead(proc, entry + 8, &ser2, 4)) || ser2 != ser) continue;
            if (!NT_SUCCESS(MemRead(proc, inst2, &vt, 8)) || !vt) continue;
            if (vt == playerVt) continue;
            if (vt < modBase || vt > modBase + 0xE000000ULL) continue;

            for (i2 = 0; i2 < nvt; i2++) if (vtList[i2] == vt) break;
            if (i2 == nvt) {
                if (nvt >= 64) continue;
                vtList[nvt] = vt; vtCnt[nvt] = 0; vtHasPos[nvt] = 0;
                vtPos[nvt * 3] = 0; vtPos[nvt*3+1] = 0; vtPos[nvt*3+2] = 0;
                nvt++;
            }
            vtCnt[i2]++;
            ok = ReadEntPos(proc, inst2, pos);
            if (ok) {
                vtHasPos[i2] = 1;
                vtPos[i2 * 3] = (U64)(UINT32)pos[0];
                vtPos[i2 * 3 + 1] = (U64)(UINT32)pos[1];
                vtPos[i2 * 3 + 2] = (U64)(UINT32)pos[2];
            }
        }

        w = AppendFmt(w, out + 0xF000, "# vtable 频次统计（次数多 = 世界武器类；无坐标 = viewmodel）\n");
        for (p = 0; p < nvt; p++) {
            w = AppendFmt(w, out + 0xF000, "vt=0x%llX count=%lu hasWorldPos=%s\n",
                          vtList[p], vtCnt[p], vtHasPos[p] ? "YES" : "NO");
        }
        if (nvt == 0) w = AppendFmt(w, out + 0xF000, "（无候选）\n");

        ln = (ULONG)(w - out);
        (void)p2; (void)ln;
    }

    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_findweapon.txt", out, (ULONG)(w - out) + 1);
    KF("[findweapon] done local=0x%llX hits=%lu\n", localInst, hits);
    ExFreePoolWithTag(lbuf, 'fwLB');
    ExFreePoolWithTag(out, 'fwOU');
}


/* 把表的某一行颜色改成 (r,g,b)，各分量 0~255
 * 只改 +0x04/+0x08/+0x0C 三个 float，不动 functionBits / visibility */
/* 设置行外观：主色 + 外发光色 + 描边粗细 + 绘制样式
 *   r/g/b       主色（内层轮廓）
 *   gr/gg/gb    外发光色（+0x10/+0x14/+0x18），传 0xFFFFFFFF 表示不改
 *   radius      描边粗细（functionBits byte2），0 表示不改
 *   style       functionBits byte1（绘制样式 id），0 表示不改
 */
static NTSTATUS SetRowStyle(PEPROCESS proc, ULONG row,
                            ULONG r, ULONG g, ULONG b,
                            ULONG gr, ULONG gg, ULONG gb,
                            ULONG radius, ULONG throughWall)
{
    float c[3], c2[3];
    UCHAR buf[0x34];
    ULONG fb = 0;
    BOOLEAN hasGlow = !(gr == 0xFFFFFFFFUL && gg == 0xFFFFFFFFUL && gb == 0xFFFFFFFFUL);

    if (!g_tabBase) return STATUS_UNSUCCESSFUL;
    if (row > 127) return STATUS_INVALID_PARAMETER;

    if (!NT_SUCCESS(MemRead(proc, g_tabBase + (U64)row * 0x34ULL, buf, 0x34)))
        return STATUS_UNSUCCESSFUL;
    RtlCopyMemory(&fb, buf + 0x00, 4);
    if (fb == 0) return STATUS_NOT_FOUND;      /* 空行不碰 */

    c[0] = (float)r / 255.0f;
    c[1] = (float)g / 255.0f;
    c[2] = (float)b / 255.0f;
    RtlCopyMemory(buf + 0x04, &c[0], 4);
    RtlCopyMemory(buf + 0x08, &c[1], 4);
    RtlCopyMemory(buf + 0x0C, &c[2], 4);

    if (hasGlow) {
        c2[0] = (float)gr / 255.0f;
        c2[1] = (float)gg / 255.0f;
        c2[2] = (float)gb / 255.0f;
        RtlCopyMemory(buf + 0x10, &c2[0], 4);
        RtlCopyMemory(buf + 0x14, &c2[1], 4);
        RtlCopyMemory(buf + 0x18, &c2[2], 4);
    }

    if (radius) buf[0x02] = (UCHAR)(radius & 0xFF);
    if (throughWall) {
        /* 穿墙配方：必须同时满足 inside=0x0F + outside=0x67 + byte3 含 postProcess
         * 实测：只改 byte3 不够，必须整套切到 void_vision 分支 */
        buf[0x00] = 0x0F;
        buf[0x01] = 0x67;
        buf[0x03] |= 0xC0;
    }

    return MemWrite(proc, g_tabBase + (U64)row * 0x34ULL, buf, 0x34);
}

/* lootcolor <类型> <R> <G> <B>
 * 类型：weapon / dummy / tier1 / legend / airdrop / t234 / ammo
 * 单行类型直接改；段类型遍历整个区间 */
static VOID LootColor(PEPROCESS proc, const UCHAR* name, ULONG nameLen,
                      ULONG r, ULONG g, ULONG b, ULONG gr, ULONG gg, ULONG gb)
{
    ULONG lo = 0, hi = 0, row, ok = 0;

    if (!g_tabBase) { K("[lootcolor] 表基址未设置\n"); return; }

    #define NMIS(s) (nameLen == (sizeof(s)-1) && !strnicmp_((const char*)name, (s), sizeof(s)-1))

    /* 本版本实测精确行号映射（2026-12-01 逐行二分确认） */
    if      (NMIS("weapon"))  { lo = 20; hi = 20; }   /* 世界武器：枪架 / 地上枪 */
    else if (NMIS("tier5"))   { lo = 27; hi = 27; }   /* 五级：金色光束武器 */
    else if (NMIS("airdrop")) { lo = 54; hi = 54; }   /* 空投武器（= 四级） */
    else if (NMIS("tier3"))   { lo = 60; hi = 60; }   /* 三级道具 */
    else if (NMIS("tier2"))   { lo = 67; hi = 67; }   /* 二级道具 */
    else if (NMIS("ammo"))    { lo = 71; hi = 71; }   /* 子弹 */
    else if (NMIS("tier1"))   { lo = 79; hi = 79; }   /* 一级道具 */
    else if (NMIS("dummy"))   { lo = 80; hi = 80; }   /* 训练场假人 */
    else if (NMIS("tier4"))   { lo = 54; hi = 54; }   /* 四级 = 空投（同一行） */
    else {
        K("[lootcolor] 未知类型。可用: weapon tier1 tier2 tier3 tier4 tier5 ammo airdrop dummy\n");
        return;
    }

    for (row = lo; row <= hi; row++) {
        if (NT_SUCCESS(SetRowStyle(proc, row, r, g, b, gr, gg, gb, 0xA0, 1))) ok++;
        if ((row % 8) == 0) SleepMs(1);
    }
    KF("[lootcolor] rows %lu~%lu → (%lu,%lu,%lu) glow(%lu,%lu,%lu) 成功 %lu 行\n", lo, hi, r, g, b, gr, gg, gb, ok);
}


static int strnicmp_(const char* a, const char* b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        if (!ca) return 0;
    }
    return 0;
}


/* ===== 手雷弹道计算（纯读取 + 数学，无 overlay） =====
 * 物理量全部用引擎单位：v0=1100 u/s, g=785 u/s^2
 * 显示时同时给出 meter@39.37（标准）与 meter@100（本项目既有约定）
 */


/* ===== 内核无数学库，自行实现 ===== */

/* 牛顿迭代开方 */
static float SqrtF(float x)
{
    float r;
    int i;
    if (x <= 0.0f) return 0.0f;
    r = x * 0.5f + 0.5f;
    if (r < 0.001f) r = 0.001f;
    for (i = 0; i < 24; i++) r = 0.5f * (r + x / r);
    return r;
}

/* 反正切（多项式近似 + 范围归约），返回弧度 */
static float AtanF(float x)
{
    float sign = 1.0f, inv = 0.0f, x2, r;
    const float PI_2 = 1.5707963f;
    if (x < 0.0f) { x = -x; sign = -1.0f; }
    if (x > 1.0f) { x = 1.0f / x; inv = 1.0f; }
    x2 = x * x;
    r = x * (0.9998660f - 0.3302995f * x2 + 0.1801410f * x2 * x2
             - 0.0851330f * x2 * x2 * x2 + 0.0208351f * x2 * x2 * x2 * x2);
    if (inv) r = PI_2 - r;
    return r * sign;
}

/* 弧度 → 角度 */
static float AtanDeg(float u)
{
    return AtanF(u) * 57.2957795f;
}

static VOID GrenadeReport(float d2, float h, U64 target)
{
    float v02 = g_grenV0 * g_grenV0;
    float disc = v02 * v02 - g_grenG * (g_grenG * d2 * d2 + 2.0f * h * v02);
    float maxR = v02 / g_grenG;
    float d2m  = d2 / GREN_U_PER_M;
    CHAR bs[24], bt[24], bd[24], bm[24], bh[24], bmax[24], bmaxm[24], bf[24];

    F2S(d2, 1, bd, sizeof(bd));
    F2S(d2m, 1, bm, sizeof(bm));
    F2S(h, 1, bh, sizeof(bh));
    F2S(maxR, 1, bmax, sizeof(bmax));
    F2S(maxR / GREN_U_PER_M, 1, bmaxm, sizeof(bmaxm));
    F2S(g_grenFuse, 1, bf, sizeof(bf));

    KF("[grenade] target=0x%llX horiz=%s u (%s m) height=%s u %s\n",
       target, bd, bm, bh,
       (d2m <= GREN_SAFE_M) ? "[OK]" :
       (d2m <= GREN_EDGE_M) ? "[EDGE]" : "[OUT]");

    if (d2 < 1.0f) { K("[grenade] distance too small\n"); return; }

    /* float32 的 v02*v02 量级约 1e12，绝对误差约 1e5
     * d 恰好等于 R_max 时 disc 可能算成微小负数，用相对容限归零 */
    {
        float eps = v02 * v02 * 1.0e-6f;
        if (disc < 0.0f) {
            if (disc > -eps) {
                disc = 0.0f;
            } else {
                KF("[grenade] NO SOLUTION: max flat range %s u (%s m), now %s m\n",
                   bmax, bmaxm, bm);
                return;
            }
        }
    }

    {
        float root = SqrtF(disc);
        float uLow  = (v02 - root) / (g_grenG * d2);
        float uHigh = (v02 + root) / (g_grenG * d2);
        float tLow, tHigh;

        tLow  = d2 * SqrtF(1.0f + uLow  * uLow ) / g_grenV0;
        tHigh = d2 * SqrtF(1.0f + uHigh * uHigh) / g_grenV0;

        F2S(AtanDeg(uLow),  1, bs, sizeof(bs));
        F2S(tLow, 2, bt, sizeof(bt));
        KF("[grenade]   LOW  arc pitch=%s deg  t=%s s %s\n",
           bs, bt, (tLow <= g_grenFuse) ? "" : "(exceeds fuse)");

        F2S(AtanDeg(uHigh), 1, bs, sizeof(bs));
        F2S(tHigh, 2, bt, sizeof(bt));
        if (tHigh > g_grenFuse) {
            KF("[grenade]   HIGH arc pitch=%s deg  t=%s s  INVALID: exceeds fuse %s s\n",
               bs, bt, bf);
        } else {
            KF("[grenade]   HIGH arc pitch=%s deg  t=%s s  * usable\n", bs, bt);
        }

        if (v02 > 0.0f) {
            F2S(AtanDeg(root / (g_grenG * d2)), 1, bs, sizeof(bs));
        }
    }
}


/* 手雷计算主入口：targetIdx = 0xFFFFFFFF 表示自动选最近的敌人 */
static VOID GrenadeCalc(PEPROCESS proc, U64 modBase, ULONG targetIdx)
{
    U64 arrVa, localInst = 0, playerVt = 0;
    float lp[3], tp[3];
    BOOLEAN haveLocal = FALSE;

    arrVa = modBase + RVA_ENTITY_ARRAY;
    if (g_localIdx == 0xFFFFFFFFu) { K("[grenade] 本地玩家未确定，先 findlocal\n"); return; }

    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8)) || !localInst) {
            K("[grenade] 本地实体读取失败\n"); return;
        }
        MemRead(proc, localInst, &playerVt, 8);
        if (ReadEntPos(proc, localInst, lp)) haveLocal = TRUE;
        else if (g_sysSelfPos[0] != 0.0f || g_sysSelfPos[1] != 0.0f) {
            lp[0] = g_sysSelfPos[0]; lp[1] = g_sysSelfPos[1]; lp[2] = g_sysSelfPos[2];
            haveLocal = TRUE;
        }
    }
    if (!haveLocal) { K("[grenade] 本地玩家坐标读取失败\n"); return; }

    if (targetIdx != 0xFFFFFFFFu) {
        U64 entry = arrVa + (U64)(targetIdx & 0xFFFF) * ENT_STRIDE;
        U64 inst = 0;
        if (!NT_SUCCESS(MemRead(proc, entry, &inst, 8)) || !inst) {
            K("[grenade] 目标实体为空\n"); return;
        }
        if (!ReadEntPos(proc, inst, tp)) { K("[grenade] 目标坐标读取失败\n"); return; }
        {
            float dx = tp[0]-lp[0], dy = tp[1]-lp[1], dz = tp[2]-lp[2];
            GrenadeReport(SqrtF(dx*dx+dy*dy), dz, inst);
        }
        return;
    }

    /* 自动选最近的敌人 */
    {
        PUCHAR buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'gdB');
        ULONG off;
        U64   best = 0;
        float bestD2 = 1.0e30f, bestH = 0.0f;
        if (!buf) return;

        for (off = 0; off < 0x200000; off += 0x10000) {
            SIZE_T got = 0;
            ULONG k;
            if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                                buf, 0x10000, KernelMode, &got)) || got != 0x10000)
                continue;
            for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
                U64 inst = *(U64*)(buf + k);
                U64 vt = 0;
                int team = 0, hp = 0;
                float p[3], dx, dy, d2;
                if (!inst || inst < 0x10000 || (inst >> 47)) continue;
                if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || vt != playerVt) continue;
                if (inst == localInst) continue;
                if (!NT_SUCCESS(MemRead(proc, inst + 0x340, &team, 4))) continue;
                if (!NT_SUCCESS(MemRead(proc, inst + 0x330, &hp, 4))) continue;
                if (team < 1 || team > 60 || hp <= 0 || hp > 200) continue;
                if ((ULONG)team == g_sysTeam) continue;     /* 跳过队友 */
                if (!ReadEntPos(proc, inst, p)) continue;
                dx = p[0]-lp[0]; dy = p[1]-lp[1];
                d2 = dx*dx + dy*dy;
                if (d2 < bestD2) { bestD2 = d2; best = inst; bestH = p[2]-lp[2]; }
            }
        }
        ExFreePoolWithTag(buf, 'gdB');

        if (!best) { K("[grenade] 附近没有可用目标\n"); return; }
        GrenadeReport(SqrtF(bestD2), bestH, best);
    }
}


/* nearall <米>：列出半径内【所有类】的实体及距离（不按玩家 vtable 过滤）
 * 用于训练场假人等非玩家类的距离测量
 */
static VOID NearAll(PEPROCESS proc, U64 modBase, ULONG maxMeters)
{
    PUCHAR buf;
    CHAR*  out;
    CHAR*  w;
    U64 arrVa, localInst = 0;
    float lp[3];
    ULONG off, cnt = 0;
    float maxU = (float)maxMeters * 100.0f;

    arrVa = modBase + RVA_ENTITY_ARRAY;
    if (g_localIdx == 0xFFFFFFFFu) { K("[nearall] local player unknown, run findlocal\n"); return; }

    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8)) || !localInst) {
            K("[nearall] local entity read failed\n"); return;
        }
        if (!ReadEntPos(proc, localInst, lp) && g_sysSelfPos[0] == 0.0f) {
            K("[nearall] local position unavailable\n"); return;
        }
        if (ReadEntPos(proc, localInst, lp) == FALSE) {
            lp[0] = g_sysSelfPos[0]; lp[1] = g_sysSelfPos[1]; lp[2] = g_sysSelfPos[2];
        }
    }

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'naBF');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x10000, 'naOU');
    if (!buf || !out) { if(buf)ExFreePoolWithTag(buf,'naBF'); if(out)ExFreePoolWithTag(out,'naOU'); return; }

    w = out;
    {
        CHAR sx[20], sy[20], sz[20];
        F2S(lp[0], 0, sx, sizeof(sx));
        F2S(lp[1], 0, sy, sizeof(sy));
        F2S(lp[2], 0, sz, sizeof(sz));
        w = AppendFmt(w, out + 0xF000, "# self=(%s,%s,%s)\n", sx, sy, sz);
    }

    for (off = 0; off < 0x200000; off += 0x10000) {
        SIZE_T got = 0;
        ULONG k;
        if (!NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(arrVa + off), PsGetCurrentProcess(),
                                            buf, 0x10000, KernelMode, &got)) || got != 0x10000)
            continue;
        for (k = 0; k + 0x20 <= 0x10000; k += 0x20) {
            U64 inst = *(U64*)(buf + k);
            U64 vt = 0;
            float p[3], dx, dy, dz2, d2;
            ULONG arrIdx;
            if (!inst || inst < 0x10000 || (inst >> 47)) continue;
            if (inst == localInst) continue;
            if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || !vt) continue;
            if (vt < modBase || vt > modBase + 0xE000000ULL) continue;
            if (!ReadEntPos(proc, inst, p)) continue;
            dx = p[0]-lp[0]; dy = p[1]-lp[1]; dz2 = p[2]-lp[2];
            d2 = dx*dx + dy*dy + dz2*dz2;
            if (d2 > maxU * maxU) continue;
            arrIdx = (ULONG)(off / ENT_STRIDE + k / ENT_STRIDE);
            {
                CHAR bd[20], bx[20], by[20], bz[20];
                F2S(SqrtF(d2), 0, bd, sizeof(bd));
                F2S(p[0], 0, bx, sizeof(bx));
                F2S(p[1], 0, by, sizeof(by));
                F2S(p[2], 0, bz, sizeof(bz));
                w = AppendFmt(w, out + 0xF000, "idx=%-6lu vt=0x%llX d=%su pos=(%s,%s,%s) inst=0x%llX\n",
                              arrIdx, vt, bd, bx, by, bz, inst);
            }
            cnt++;
            if (cnt >= 120) goto done;
        }
    }
done:
    w = AppendFmt(w, out + 0xF000, "count=%lu\n", cnt);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_nearall.txt", out, (ULONG)(w - out) + 1);
    KF("[nearall] done count=%lu\n", cnt);
    ExFreePoolWithTag(buf, 'naBF');
    ExFreePoolWithTag(out, 'naOU');
}


/* 手持物品识别
 *   localPlayer + 0x19D4 低字节 = 大类 (0 = 枪械, 5 = 投掷物)
 *   localPlayer + 0x0E30        = 物品定义 ID
 *     1770 = 步枪   329 = 破片手雷   331 = 电弧星   332 = 铝热剂
 *     329/331/332 连续编号，确认为物品表相邻条目
 * 全部由差分实验确认（枪 / 破片雷 / 铝热剂 三态对比）
 */
static VOID HeldItem(PEPROCESS proc, U64 modBase)
{
    U64 arrVa, localInst = 0;
    ULONG cat = 0, defId = 0;
    const CHAR* catName;

    arrVa = modBase + RVA_ENTITY_ARRAY;
    if (g_localIdx == 0xFFFFFFFFu) { K("[held] local player unknown, run findlocal\n"); return; }

    {
        U64 entry = arrVa + (U64)(g_localIdx & 0xFFFF) * ENT_STRIDE;
        if (!NT_SUCCESS(MemRead(proc, entry, &localInst, 8)) || !localInst) {
            K("[held] local entity read failed\n"); return;
        }
    }
    if (!NT_SUCCESS(MemRead(proc, localInst + 0x19D4, &cat, 4))) {
        K("[held] read +0x19D4 failed\n"); return;
    }
    if (!NT_SUCCESS(MemRead(proc, localInst + 0x0E30, &defId, 4))) {
        K("[held] read +0x0E30 failed\n"); return;
    }
    cat &= 0xFF;

    switch (cat) {
        case 0:  catName = "FIREARM";   break;
        case 5:  catName = "THROWABLE"; break;
        default: catName = "UNKNOWN";   break;
    }

    KF("[held] category=%lu (%s)  defId=%lu\n", cat, catName, defId);

    if (cat == 5) {
        /* 投掷物 defId 表（32x 连续段，实测确认） */
        switch (defId) {
            case 329: K("[held]   -> frag grenade  defId=329  (v0=1100 known)\n"); break;
            case 330: K("[held]   -> throwable     defId=330  (unmapped slot)\n");  break;
            case 331: K("[held]   -> arc star      defId=331  (v0 unknown)\n");     break;
            case 332: K("[held]   -> thermite      defId=332  (v0 unknown)\n");     break;
            default:
                if (defId >= 320 && defId <= 345)
                    KF("[held]   -> throwable     defId=%lu (32x family)\n", defId);
                else
                    KF("[held]   -> throwable     defId=%lu (unmapped)\n", defId);
                break;
        }
    }
}

static VOID AutoGlowAll(PEPROCESS proc)
{
    UCHAR row = (UCHAR)(g_autoRow & 0xFF);
    ULONG one = 1;
    float fd = 1.0f;
    ULONG i, j, newN = 0;
    U64 newCache[64];

    if (!g_autoGlow || !proc) return;

    /* ??????????/??????????? 240ms ???? */
    if (modBaseForNpc) {
        U64 gva = modBaseForNpc + RVA_HIGHLIGHT_GLOBAL;
        /* 整行写：颜色 + 清掉距离/视线/队伍限制 */
        GlowSetupRow(proc, gva, g_autoRow, g_autoR, g_autoG, g_autoB, g_autoFlags, g_autoVis);
        /* —— 样式行运行时校验 ——
         * 引擎在换图/回合重置时可能回收复用这一行，被改写就重新设置 */
        {
            static ULONG chk = 0;
            if ((++chk % 8) == 0) {
                U64 e = 0;
                if (GlowRowAddr(proc, gva, g_autoRow, &e)) {
                    ULONG fl = 0, vis = 0xFFFFFFFF;
                    BOOLEAN bad = FALSE;
                    if (!NT_SUCCESS(MemRead(proc, e + 0x2C, &fl, 4))) bad = TRUE;
                    else if (fl != g_autoFlags) bad = TRUE;
                    if (!NT_SUCCESS(MemRead(proc, e + 0x30, &vis, 4))) bad = TRUE;
                    else if (vis != g_autoVis) bad = TRUE;
                    if (bad) {
                        GlowSetupRow(proc, gva, g_autoRow, g_autoR, g_autoG, g_autoB, g_autoFlags, g_autoVis);
                        KF("[mdump] glowrow reclaimed, re-applied (flags=0x%X vis=%lu)\n", fl, vis);
                    }
                }
            }
        }
    }

    for (i = 0; i < g_entAddrCount && newN < 64; i++) {
        U64 e = g_entAddr[i];
        BOOLEAN seen = FALSE;
        if (!e) continue;
        for (j = 0; j < g_glowCacheN; j++) {
            if (g_glowCache[j] == e) { seen = TRUE; break; }
        }
        /* 四步（按 UC 帖子）
         * 注意：focused 字段宽度未实测（可能是 uint8 也可能是 uint32）
         *   写 4 字节若实际是 uint8，会越界覆盖 fadeDuration
         *   ⇒ 只写 1 字节：uint8 场景正确，uint32 场景等价于 |=1（高位保持） */
        UCHAR fb1;
        MemWrite(proc, e + g_selOff, &row, 1);
        MemWrite(proc, e + g_ctxOff, &row, 1);
        fb1 = 0;
        if (NT_SUCCESS(MemRead(proc, e + g_focusOff, &fb1, 1))) {
            fb1 |= 1;
            MemWrite(proc, e + g_focusOff, &fb1, 1);
        } else {
            MemWrite(proc, e + g_focusOff, &fb1, 1);
        }
        MemWrite(proc, e + g_fadeOff, &fd, 4);
        /* 队伍过滤：默认不动；glowteam 设置后写入（0 0 = 不限队伍） */
        if (g_teamIndex != 0xFFFFFFFFu) MemWrite(proc, e + g_teamIdxOff,  &g_teamIndex, 4);
        if (g_teamBits  != 0xFFFFFFFFu) MemWrite(proc, e + g_teamBitsOff, &g_teamBits,  4);
        if (!seen) {
            ULONG pv = 0;
            if (NT_SUCCESS(MemRead(proc, e + 0x2B4, &pv, 4))) {
                pv ^= 1;
                MemWrite(proc, e + 0x2B4, &pv, 4);
            }
        }
        newCache[newN++] = e;
    }
    for (i = 0; i < newN; i++) g_glowCache[i] = newCache[i];
    g_glowCacheN = newN;
}


/* ================= 独立最小发布线程 =================
 * 只做：找本地玩家 -> 读相机角度 -> 枚举实体(带类型/名称) -> 写共享内存
 * 不在驱动里做队伍/种类过滤，全部交给 overlay，方便随时调整
 */
static VOID FeedPublish(PEPROCESS proc, U64 localInst,
                        const float cam[3], const float ang[3],
                        const U64* ent, const ULONG* kind,
                        const CHAR (*name)[24], ULONG nent)
{
    ULONG i, n = 0;
    if (!g_shm) return;
    InterlockedIncrement(&g_shm->Seq);
    RtlCopyMemory(g_shm->Cam, cam, 12);
    RtlCopyMemory(g_shm->Ang, ang, 12);
    g_shm->LocalInst = localInst;
    g_shm->Ok = localInst ? 1 : 0;
    g_shm->Pad1 = g_readOnly ? (0x80000000u | g_wrBlocked) : g_wrDone;
    g_shm->Tick++;
    g_shm->Punch[0] = g_punch[0]; g_shm->Punch[1] = g_punch[1]; g_shm->Punch[2] = g_punch[2];
    g_shm->View[0] = ang[0]; g_shm->View[1] = ang[1]; g_shm->View[2] = 0.0f;
    g_shm->RecoilOk = g_recoilOk;
    for (i = 0; i < nent && n < SHM_MAXENT; i++) {
        SHM_ENT* e = &g_shm->Ent[n];
        float p[3];
        INT32 hp = 0, team = 0;
        if (!ent[i]) continue;
        if (!ReadEntPos(proc, ent[i], p)) continue;
        MemRead(proc, ent[i] + 0x330ULL, &hp, 4);
        MemRead(proc, ent[i] + 0x340ULL, &team, 4);
        e->Inst = ent[i];
        e->X = p[0]; e->Y = p[1]; e->Z = p[2];
        e->Hp = hp; e->Team = team;
        e->Kind = kind[i];
        RtlCopyMemory(e->Name, name[i], 24);
        /* Pad[0]/[1] were unused; carry the shield here so the overlay gets
         * it on the same 100 Hz push as health (the user-mode bone feeder
         * only manages ~18 Hz, which made the armour bar look laggy). */
        {
            INT32 sh = 0, shmax = 0;
            MemRead(proc, ent[i] + 0x18CULL, &sh, 4);      /* m_shieldHealth */
            MemRead(proc, ent[i] + 0x190ULL, &shmax, 4);   /* m_shieldHealthMax */
            if (sh < 0) sh = 0;
            if (shmax < 0) shmax = 0;
            e->Pad[0] = (ULONG)sh;
            e->Pad[1] = (ULONG)shmax;
        }
        n++;
    }
    g_shm->Count = n;
    InterlockedIncrement(&g_shm->Seq);
}

/* 读 m_iSignifierName(0x478)，判断实体种类并取出名字 */
static VOID FeedClassify(PEPROCESS proc, U64 inst, ULONG* kindOut, CHAR* nameOut)
{
    U64 sp = 0;
    CHAR nm[32];
    *kindOut = 3;
    RtlZeroMemory(nameOut, 24);
    if (!NT_SUCCESS(MemRead(proc, inst + 0x478ULL, &sp, 8)) || !sp) return;
    if (sp < 0x10000 || (sp >> 47)) return;
    RtlZeroMemory(nm, sizeof(nm));
    if (!NT_SUCCESS(MemRead(proc, sp, nm, 31))) return;
    if (!nm[0]) return;
    nm[31] = 0;
    {
        ULONG i;
        for (i = 0; i < 23 && nm[i]; i++) nameOut[i] = nm[i];
        nameOut[i] = 0;
    }
    if (!strncmp(nm, "prop_", 5)) {
        *kindOut = 1;                     /* 物资 / 交互物 */
    } else if (!strncmp(nm, "npc_", 4) || !strncmp(nm, "player", 6)) {
        *kindOut = 0;
    } else {
        *kindOut = 2;
    }
}


/* ===== 运行时配置 ===== */
#define CFG_FILE L"\\??\\C:\\ProgramData\\mdump_feed.cfg"
static ULONG g_cfgTeamMin = 1;
static ULONG g_cfgTeamMax = 255;
static ULONG g_cfgHpMin   = 1;
static ULONG g_cfgHpMax   = 300;
static ULONG g_cfgInterval= 8;
static ULONG g_cfgBonePath= 0;
static ULONG g_cfgPunchOfs= 0x24E0;   /* measured: m_vecPunchWeapon_Angle */
static ULONG g_cfgVer      = 0;

static ULONG CfgNum(const CHAR* p, const CHAR* end, ULONG def)
{
    ULONG v = 0; BOOLEAN got = FALSE;
    while (p < end) {
        if (*p >= '0' && *p <= '9') { v = v * 10 + (ULONG)(*p - '0'); got = TRUE; p++; }
        else break;
    }
    return got ? v : def;
}

static VOID FeedLoadCfg(void)
{
    CHAR b[512];
    ULONG len = 0;
    CHAR* p; CHAR* end;
    ULONG nTeamMin = 1, nTeamMax = 255, nHpMin = 1, nHpMax = 300, nInt = 8, nBone = 0;
    ULONG nPunch = g_cfgPunchOfs;

    if (!NT_SUCCESS(ReadFileAllPath(CFG_FILE, b, sizeof(b) - 1, &len)) || len == 0) return;
    b[len] = 0;
    p = b; end = b + len;

    while (p < end) {
        CHAR* lineEnd = p;
        CHAR* eq;
        while (lineEnd < end && *lineEnd != '\n' && *lineEnd != '\r') lineEnd++;
        eq = p;
        while (eq < lineEnd && *eq != '=') eq++;
        if (eq < lineEnd) {
            ULONG v = CfgNum(eq + 1, lineEnd, 0xFFFFFFFFUL);
            ULONG klen = (ULONG)(eq - p);
            if (v != 0xFFFFFFFFUL) {
                if (klen == 7 && !strnicmp_(p, "teammin", 7)) nTeamMin = v;
                else if (klen == 7 && !strnicmp_(p, "teammax", 7)) nTeamMax = v;
                else if (klen == 5 && !strnicmp_(p, "hpmin", 5))   nHpMin = v;
                else if (klen == 5 && !strnicmp_(p, "hpmax", 5))   nHpMax = v;
                else if (klen == 8 && !strnicmp_(p, "interval", 8))nInt = v;
                else if (klen == 8 && !strnicmp_(p, "bonepath", 8))nBone = v;
                else if (klen == 8 && !strnicmp_(p, "punchofs", 8)) nPunch = v;
            }
        }
        p = lineEnd;
        while (p < end && (*p == '\n' || *p == '\r')) p++;
    }

    if (nTeamMin != g_cfgTeamMin || nTeamMax != g_cfgTeamMax ||
        nHpMin != g_cfgHpMin || nHpMax != g_cfgHpMax ||
        nInt != g_cfgInterval || nBone != g_cfgBonePath ||
        nPunch != g_cfgPunchOfs) {
        g_cfgTeamMin = nTeamMin; g_cfgTeamMax = nTeamMax;
        g_cfgHpMin = nHpMin; g_cfgHpMax = nHpMax;
        g_cfgInterval = nInt; g_cfgBonePath = nBone; g_cfgPunchOfs = nPunch;
        g_cfgVer++;
        KF("[cfg] team=%lu~%lu hp=%lu~%lu interval=%lu bonepath=%lu punchofs=0x%X (v%lu)\n",
           g_cfgTeamMin, g_cfgTeamMax, g_cfgHpMin, g_cfgHpMax,
           g_cfgInterval, g_cfgBonePath, g_cfgPunchOfs, g_cfgVer);
    }
}

static VOID FeedThread(PVOID ctx)
{
    static U64   s_ent[SHM_MAXENT];
    static ULONG s_kind[SHM_MAXENT];
    static CHAR  s_name[SHM_MAXENT][24];
    static float s_cam[3];
    static float s_ang[3];
    U64   localInst = 0;
    U64   localCand = 0;
    static float s_camCand[3];
    static float s_angCand[2];
    ULONG tick = 0, nent = 0;
    K("[mdump] feed thread start\n");

    for (;;) {
        PEPROCESS proc = g_espProc;
        U64 modBase = (U64)g_modBase;
        if (!proc || !TGT_ALIVE() || !modBase) {
            /* 游戏重启后 g_espProc 会指向已经退出的旧进程，
             * 这里必须主动重新接管，否则本线程会永远空转（ent 恒为 0）。
             * Waiter 线程只在启动时接管一次就 break 了，管不到重开游戏。 */
            if (TryReattach()) modBase = (U64)g_modBase;
            SleepMs(200);
            continue;
        }

        if ((tick % 250) == 0) {
            U64 arrVa = modBase + RVA_ENTITY_ARRAY;
            PUCHAR buf;
            ULONG slots = 0, chunksOk = 0;
            FeedLoadCfg();
            localInst = 0; nent = 0;
            localCand = 0;
            BOOLEAN camFresh = FALSE;
            slots = 0; chunksOk = 0;
            /* 用 MemRead 分块读实体数组，不用 MmCopyVirtualMemory：
             * 后者在 FeedThread 自己的线程上下文里会失败（同样的调用在
             * ServeRequests 里却正常），而 MemRead 在两边都验证可用。 */
            buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x1000, 'fdrB');
            if (buf) {
                U64 off;
                for (off = 0; off < 0x200000; off += 0x1000) {
                    ULONG k;
                    if (!NT_SUCCESS(MemRead(proc, arrVa + off, buf, 0x1000))) continue;
                    chunksOk++;
                    for (k = 0; k + 0x20 <= 0x1000; k += 0x20) {
                        U64 inst = *(U64*)(buf + k);
                        U64 vt = 0;
                        float c[3];
                        ULONG kind = 3;
                        CHAR  nm24[24];
                        if (!inst || inst < 0x10000 || (inst >> 47)) continue;
                        slots++;
                        if (!NT_SUCCESS(MemRead(proc, inst, &vt, 8)) || !vt) continue;

                        /* ===== 本地玩家识别：完全照搬 FindLocal 的判据 =====
                         * 之前只检查 +0x1F78 是否像个坐标，判据太松，
                         * 会把 z=1639 的空中实体误判成本地玩家，
                         * 导致相机错、所有实体距离和投影全错。
                         * FindLocal 真正的判据是 cam 与 org 的相对关系：
                         *   dz = cam.z - org.z 必须在 20~120 之间（相机在脚底上方）
                         *   (cam.x-org.x)^2 + (cam.y-org.y)^2 <= 400^2
                         * 并优先取 hp>0 && hp<=200 && team 1~60 的那个。
                         */
                        {
                            float c2[3], o2[3];
                            if (NT_SUCCESS(MemRead(proc, inst + 0x1F78ULL, c2, 12)) &&
                                NT_SUCCESS(MemRead(proc, inst + 0x376CULL, o2, 12)) &&
                                c2[0] == c2[0] && c2[1] == c2[1] && c2[2] == c2[2] &&
                                o2[0] == o2[0] && o2[1] == o2[1] && o2[2] == o2[2] &&
                                c2[0] > -100000.0f && c2[0] < 100000.0f &&
                                o2[0] > -100000.0f && o2[0] < 100000.0f &&
                                !(c2[0] == 0.0f && c2[1] == 0.0f) &&
                                !(o2[0] == 0.0f && o2[1] == 0.0f)) {
                                float dzz = c2[2] - o2[2];
                                float dxy2 = (c2[0]-o2[0])*(c2[0]-o2[0]) + (c2[1]-o2[1])*(c2[1]-o2[1]);
                                if (dzz >= 20.0f && dzz <= 120.0f && dxy2 <= 400.0f*400.0f) {
                                    INT32 hp3 = 0, tm3 = 0;
                                    MemRead(proc, inst + 0x330ULL, &hp3, 4);
                                    MemRead(proc, inst + 0x340ULL, &tm3, 4);
                                    BOOLEAN good = (hp3 > 0 && hp3 <= 200 && tm3 >= 1 && tm3 <= 60);
                                    if (!localInst && good) {
                                        localInst = inst;
                                        camFresh = TRUE;
                                        RtlCopyMemory(s_cam, c2, 12);
                                        MemRead(proc, inst + 0x1F84ULL, &s_ang[0], 4);
                                        MemRead(proc, inst + 0x1F88ULL, &s_ang[1], 4);
                                        s_ang[2] = 0;
                                        continue;
                                    }
                                    if (!localCand && !localInst) {
                                        localCand = inst;
                                        camFresh = TRUE;
                                        RtlCopyMemory(s_camCand, c2, 12);
                                        MemRead(proc, inst + 0x1F84ULL, &s_angCand[0], 4);
                                        MemRead(proc, inst + 0x1F88ULL, &s_angCand[1], 4);
                                    }
                                }
                            }
                        }
                        if (inst == localInst || nent >= SHM_MAXENT) continue;
                        if (!ReadEntPos(proc, inst, c)) continue;
                        FeedClassify(proc, inst, &kind, nm24);
                        /* 按类型设距离上限：实体数组里的槽位是杂乱顺序，
                         * 不做距离筛选的话前 128 个名额会被远处无关实体占满，
                         * 眼前的假人反而推不出去（实测 ent=128 但屏幕上一个框都没有） */
                        {
                            float ddx = c[0] - s_cam[0];
                            float ddy = c[1] - s_cam[1];
                            float ddz = c[2] - s_cam[2];
                            float d2  = ddx * ddx + ddy * ddy + ddz * ddz;
                            float lim = (kind == 0) ? (400.0f * 39.37f) : (150.0f * 39.37f);
                            /* 只有本帧真的找到本地玩家时才用 s_cam 做距离筛选。
                             * 否则 s_cam 是上一帧（甚至换图前）的旧位置，
                             * 会把所有实体都当成「太远」筛掉，导致 ent=0、Ok=0。 */
                            if (camFresh && s_cam[0] != 0.0f && d2 > lim * lim) continue;
                        }
                        s_ent[nent] = inst;
                        s_kind[nent] = kind;
                        RtlCopyMemory(s_name[nent], nm24, 24);
                        nent++;
                    }
                }
                ExFreePoolWithTag(buf, 'fdrB');
            }
            if (!localInst && localCand) {
                localInst = localCand;
                RtlCopyMemory(s_cam, s_camCand, 12);
                s_ang[0] = s_angCand[0]; s_ang[1] = s_angCand[1]; s_ang[2] = 0;
            }
            KF("[mdump] feed scan mb=0x%llX arr=0x%llX local=0x%llX ent=%lu chunks=%lu slots=%lu ro=%lu wrblk=%lu wrok=%lu\n", modBase, arrVa, localInst, nent, chunksOk, slots, g_readOnly, g_wrBlocked, g_wrDone);
        }

        if (localInst) {
            MemRead(proc, localInst + 0x1F78ULL, s_cam, 12);
            MemRead(proc, localInst + 0x1F84ULL, s_ang, 8);
            /* recoil: raw punch angles, read-only */
            {
                float pv[3];
                if (NT_SUCCESS(MemRead(proc, localInst + (U64)g_cfgPunchOfs, pv, 12)) &&
                    pv[0] == pv[0] && pv[1] == pv[1] &&
                    FabsF(pv[0]) < 90.0f && FabsF(pv[1]) < 90.0f) {
                    g_punch[0] = pv[0]; g_punch[1] = pv[1]; g_punch[2] = pv[2];
                    g_recoilOk = 1;
                } else {
                    g_recoilOk = 0;
                }
            }
        } else {
            g_recoilOk = 0;
        }
        FeedPublish(proc, localInst, s_cam, s_ang, s_ent, s_kind, s_name, nent);
        tick++;
        if ((tick & 63) == 0 && !StillOwner()) {
            K("[mdump] feed thread superseded, exit\n");
            return;
        }
        SleepMs(g_cfgInterval ? g_cfgInterval : 8);
    }
}


static VOID EspLoop(PEPROCESS proc, U64 modBase);
/* ================= 视角推送线程 =================
 * 独立线程每 8ms 读本地玩家的 pitch/yaw 并写 sc_ang.bin
 * PowerShell 只需读文件，无需请求往返
 */
static VOID AngPushThread(PVOID ctx)
{
    static HANDLE hAng = NULL;
    ULONG nonce = 0;
    UNREFERENCED_PARAMETER(ctx);

    for (;;) {
        U64 inst = g_angInst;
        PEPROCESS proc = g_espProc;
        if (inst && proc) {
            float pitch = 0.0f, yaw = 0.0f;
            if (NT_SUCCESS(MemRead(proc, inst + 0x1F84ULL, &pitch, 4)) &&
                NT_SUCCESS(MemRead(proc, inst + 0x1F88ULL, &yaw, 4))) {
                UCHAR rec[24];

                /* ===== 直接写视角（目标在驱动内完成平滑）===== */
                if (g_aimOn) {
                    float dp = g_aimPitch - pitch;
                    float dy = g_aimYaw - yaw;
                    float sp, sy;
                    while (dy >  180.0f) dy -= 360.0f;
                    while (dy < -180.0f) dy += 360.0f;
                    sp = dp * g_aimAlpha;
                    sy = dy * g_aimAlpha;
                    if (sp >  g_aimMaxStep) sp =  g_aimMaxStep;
                    if (sp < -g_aimMaxStep) sp = -g_aimMaxStep;
                    if (sy >  g_aimMaxStep) sy =  g_aimMaxStep;
                    if (sy < -g_aimMaxStep) sy = -g_aimMaxStep;
                    pitch += sp;
                    yaw   += sy;
                    if (pitch >  89.0f) pitch =  89.0f;
                    if (pitch < -89.0f) pitch = -89.0f;
                    while (yaw >  180.0f) yaw -= 360.0f;
                    while (yaw < -180.0f) yaw += 360.0f;
                    MemWrite(proc, inst + 0x1F84ULL, &pitch, 4);
                    MemWrite(proc, inst + 0x1F88ULL, &yaw, 4);
                }

                float cam[3] = {0,0,0};
                IO_STATUS_BLOCK io;
                LARGE_INTEGER off;
                nonce++;
                MemRead(proc, inst + 0x1F78ULL, cam, 12);
                RtlCopyMemory(rec +  0, &nonce, 4);
                RtlCopyMemory(rec +  4, &pitch, 4);
                RtlCopyMemory(rec +  8, &yaw, 4);
                RtlCopyMemory(rec + 12, cam, 12);
                if (!hAng) {
                    UNICODE_STRING up; OBJECT_ATTRIBUTES oa;
                    NTSTATUS st;
                    RtlInitUnicodeString(&up, L"\\??\\C:\\ProgramData\\sc_ang.bin");
                    InitializeObjectAttributes(&oa, &up, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
                    st = ZwCreateFile(&hAng, GENERIC_WRITE|SYNCHRONIZE, &oa, &io, NULL,
                                      FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ|FILE_SHARE_WRITE,
                                      FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
                    if (!NT_SUCCESS(st)) { hAng = NULL; }
                }
                if (hAng) {
                    off.QuadPart = 0;
                    if (!NT_SUCCESS(ZwWriteFile(hAng, NULL, NULL, NULL, &io, rec, 24, &off, NULL))) {
                        ZwClose(hAng); hAng = NULL;
                    }
                }
            }
        }
        SleepMs(8);
    }
}

static VOID EspThread(PVOID ctx)
{
    EspLoop(g_espProc, (U64)(ULONG_PTR)ctx);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID EspLoop(PEPROCESS proc0, U64 modBase0)
{
    PEPROCESS proc = proc0; U64 modBase = modBase0;
    FEED f;
    ULONG tick = 0;

    KF("[mdump] esp loop start, module=0x%llX\n", modBase);
    ShmInit();
    for (;;) {
        ULONG h = 0xFFFFFFFF;
        GlowTick(proc);
        if (!TGT_ALIVE()) {
            if (TryReattach()) { proc = g_espProc; modBase = g_modBase; continue; }
            SleepMs(1000); continue;
        }
        RtlZeroMemory(&f, sizeof(f));
        f.Magic = 0x44454546;     /* 'FEED' */
        f.Version = 2;

        /* 优先用 findlocal / setlocal 记下的索引，绕开句柄 RVA */
        if (g_localIdx != 0xFFFFFFFFu) {
            h = (g_localSer << 16) | (g_localIdx & 0xFFFF);
        } else {
            h = 0xFFFFFFFF;
            MemRead(proc, modBase + g_localHandleRva, &h, 4);
        }
        if (h != 0xFFFFFFFF) {
            ULONG idx = h & 0xFFFF;
            ULONG ser = h >> 16;
            U64 entry = modBase + RVA_ENTITY_ARRAY + (U64)idx * ENT_STRIDE;
            U64 inst = 0;
            ULONG eser = 0;
            if (NT_SUCCESS(MemRead(proc, entry, &inst, 8)) &&
                NT_SUCCESS(MemRead(proc, entry + 8, &eser, 4)) &&
                inst && eser == ser) {
                f.Inst = inst;
                MemRead(proc, inst + OFF_CAMERA, f.Cam, 12);
                MemRead(proc, inst + OFF_ANGLES, f.Ang, 12);
                MemRead(proc, inst + OFF_ORIGIN, f.Pos, 12);
                f.Ok = 1;
            }
        }
        /* 自动初始化：每 ~2 秒检查一次，用户可 glow off 关闭 */
        if ((tick % 120) == 0) GlowAutoTick(proc, modBase);
        if (!f.Ok) {
            static ULONG s_bad = 0;
            if (++s_bad > 60) {          /* 约 1 秒解析不到本地玩家 → 重置重找 */
                g_localIdx = 0xFFFFFFFFu; s_bad = 0;
            }
        } else { static ULONG s_bad2 = 0; s_bad2 = 0; }

        if (f.Ok) {
            static float s_ent[FEED_MAX_ENT][3];
            U64 lvt = 0;
            if (f.Inst) MemRead(proc, f.Inst, &lvt, 8);
            if ((tick % 120) == 0) {
                RebuildEntAddrs(proc, modBase + RVA_ENTITY_ARRAY, f.Cam, lvt);
            }
            g_entCount = RefreshEntPositions(proc, f.Cam, s_ent, f.Info, FEED_MAX_ENT, lvt);
            if ((tick % 15) == 0) AutoGlowAll(proc);
            /* 内存写入型 ESP：每 15 tick（约 240ms）跑一轮 */
            if (g_sysOn && (tick % 15) == 0) GlowSysTick(proc, modBase);
            /* 武器 glow：每 15 tick 一轮，不做队伍伪装 */
            if (g_weaponOn && (tick % 15) == 0) WeaponTick(proc, modBase);
            RtlCopyMemory(g_entList, s_ent, sizeof(s_ent));
        }
        f.Count = g_entCount;
        if (g_entCount) RtlCopyMemory(f.Ent, g_entList, sizeof(float) * 3 * FEED_MAX_ENT);
        if (g_feedOn) {   /* 只在显式开启时写 feed 文件（overlay 用）*/
            IO_STATUS_BLOCK io; LARGE_INTEGER off; NTSTATUS st;
            if (!g_feedHandle) {
                UNICODE_STRING up2; OBJECT_ATTRIBUTES oa2;
                RtlInitUnicodeString(&up2, FEED_FILE);
                InitializeObjectAttributes(&oa2, &up2, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
                st = ZwCreateFile(&g_feedHandle, GENERIC_WRITE|SYNCHRONIZE, &oa2, &io, NULL,
                                  FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ|FILE_SHARE_WRITE,
                                  FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
                if (!NT_SUCCESS(st)) { g_feedHandle = NULL; SleepMs(20); continue; }
            }
            off.QuadPart = 0;
            st = ZwWriteFile(g_feedHandle, NULL, NULL, NULL, &io, &f, sizeof(f), &off, NULL);
            if (!NT_SUCCESS(st)) { ZwClose(g_feedHandle); g_feedHandle = NULL; }
        }
        if ((tick++ % 120) == 0)
            KF("[mdump] esp tick ok=%lu inst=0x%llX cam=(%.1f,%.1f,%.1f) ang=(%.1f,%.1f)\n",
               f.Ok, f.Inst, f.Cam[0], f.Cam[1], f.Cam[2], f.Ang[0], f.Ang[1]);
        SleepMs(8);
    }
}

static VOID Waiter(PVOID ctx)
{
    LARGE_INTEGER dl, ct, ct2;
    ULONG waited = 0, pid = 0, last = 0, stable = 0;
    PEPROCESS proc = NULL; NTSTATUS st;
    UNREFERENCED_PARAMETER(ctx);
    ct.QuadPart = 0;
    K("[mdump] waiter alive\n");
    for (;;) {
        pid = FindPid(L"wgprojectm.exe", &ct2);
        if (pid && pid == last && ct2.QuadPart == ct.QuadPart) stable += 10;
        else { last = pid; ct = ct2; stable = 0; }
        if (pid && stable >= 20000) break;
        dl.QuadPart = -100000LL;   /* 10ms */
        KeDelayExecutionThread(KernelMode, FALSE, &dl);
        waited += 10;
        if (waited > 86400000) { K("[mdump] timeout\n"); PsTerminateSystemThread(STATUS_TIMEOUT); }
    }
    KF("[mdump] game pid=%lu\n", pid);
    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (!NT_SUCCESS(st)) { KF("[mdump] lookup=0x%X\n", st); PsTerminateSystemThread(st); }
    /* resident mode: serve snap requests until reboot */
    {
        U64 modBase = 0, modData[4]; ULONG modSz[4], modN = 0;
        {   KAPC_STATE apc; PPEB peb;
            KeStackAttachProcess(proc, &apc);
            peb = (PPEB)PsGetProcessPeb(proc);
            if (peb) {
                PVOID ldr = *(PVOID*)((PUCHAR)peb + 0x18);
                if (ldr) {
                    LIST_ENTRY* head = (LIST_ENTRY*)((PUCHAR)ldr + 0x10);
                    LIST_ENTRY* cur; UNICODE_STRING want;
                    RtlInitUnicodeString(&want, L"wgprojectm.exe");
                    for (cur = head->Flink; cur != head && cur; cur = cur->Flink) {
                        PUCHAR e = (PUCHAR)cur; UNICODE_STRING bn;
                        bn.Length = *(USHORT*)(e + 0x58); bn.MaximumLength = bn.Length;
                        bn.Buffer = *(PWCH*)(e + 0x60);
                        if (bn.Buffer && bn.Length && RtlEqualUnicodeString(&bn, &want, TRUE)) { modBase = *(U64*)(e + 0x30); break; }
                    }
                }
            }
            KeUnstackDetachProcess(&apc);
        }
        KF("[mdump] resident, module=0x%llX\n", modBase);
        modBaseForNpc = modBase;
        if (modBase && !g_vtManual) {
            g_vtExtra  = modBase + RVA_VT_NPC_DUMMIE;
            g_vtExtra2 = modBase + RVA_VT_PLAYER;
            KF("[mdump] vtExtra auto = 0x%llX / 0x%llX\n", g_vtExtra, g_vtExtra2);
        }
        g_espProc = proc;
        if (modBase) {
            U64 nt = 0; ULONG nsec, so, i;
            KAPC_STATE apc;
            KeStackAttachProcess(proc, &apc);
            nt = modBase + *(ULONG*)(ULONG_PTR)(modBase + 0x3C);
            nsec = *(USHORT*)(ULONG_PTR)(nt + 6);
            so = *(USHORT*)(ULONG_PTR)(nt + 20);
            for (i = 0; i < nsec && modN < 4; i++) {
                PUCHAR sh = (PUCHAR)(nt + 24 + so + i * 40);
                if ((sh[0]=='.'&&sh[1]=='d'&&sh[2]=='a') || (sh[0]=='.'&&sh[1]=='r'&&sh[2]=='d')) {
                    modData[modN] = modBase + *(ULONG*)(sh + 12);
                    modSz[modN] = *(ULONG*)(sh + 8);
                    modN++;
                }
            }
            KeUnstackDetachProcess(&apc);
        }
        /* 2026-12-14: 关闭 EspThread / AngPushThread。
         * 这两个线程是按另一款游戏的固定偏移写的，会持续解引用本游戏里
         * 读到的垃圾指针，是 0x50(PAGE_FAULT_IN_NON_PAGED_AREA) 的头号嫌疑。
         * 我们只用 rdm 请求通道，不需要它们。 */
        if (0) {   HANDLE eh = NULL;
            NTSTATUS est = PsCreateSystemThread(&eh, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                                EspThread, (PVOID)(ULONG_PTR)modBase);
            KF("[mdump] esp thread=0x%X\n", est);
            if (NT_SUCCESS(est) && eh) ZwClose(eh);
        }
        if (0) {   HANDLE ah = NULL;
            NTSTATUS ast = PsCreateSystemThread(&ah, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                                AngPushThread, NULL);
            KF("[mdump] ang push thread=0x%X\n", ast);
            if (NT_SUCCESS(ast) && ah) ZwClose(ah);
        }
        ServeRequests(proc, modData, modSz, modN);
    }
    ObDereferenceObject(proc);
    K("[mdump] done\n");
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT D, PUNICODE_STRING R)
{
    HANDLE h = NULL; NTSTATUS st;
    UNREFERENCED_PARAMETER(D); UNREFERENCED_PARAMETER(R);
    ExInitializeFastMutex(&g_ioMutex);
    K("\n[mdump] === entry ===\n");
    /* 提高系统定时器分辨率到 0.5ms
     * 默认粒度 15.6ms，会让 SleepMs(8) 实际睡 15.6ms
     * 提高后推送频率可从 63Hz 提升到 120Hz+ */
    {
        typedef NTSTATUS (*PFN_EXSETTIMER)(ULONG, BOOLEAN);
        UNICODE_STRING fn;
        RtlInitUnicodeString(&fn, L"ExSetTimerResolution");
        {
            PFN_EXSETTIMER pfn = (PFN_EXSETTIMER)MmGetSystemRoutineAddress(&fn);
            if (pfn) {
                NTSTATUS ts = pfn(5000, TRUE);
                KF("[mdump] ExSetTimerResolution(0.5ms) st=0x%X\n", ts);
            } else {
                K("[mdump] ExSetTimerResolution not found\n");
            }
        }
    }
    ShmInit();
    DeclareGen();
    {
        /* 2026-12-14: 关闭 FeedThread（同上：后台按另一款游戏的偏移解引用，危险且无用） */
        if (0) {   HANDLE hf = NULL;
            NTSTATUS stf = PsCreateSystemThread(&hf, THREAD_ALL_ACCESS, NULL, NULL, NULL, FeedThread, NULL);
            if (NT_SUCCESS(stf) && hf) ZwClose(hf);
            else KF("[mdump] feed thread failed 0x%X\n", (ULONG)stf);
        }
    }
    st = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, Waiter, NULL);
    if (NT_SUCCESS(st) && h) ZwClose(h);
    { LARGE_INTEGER d; d.QuadPart = -30000000LL; KeDelayExecutionThread(KernelMode, FALSE, &d); }
    return STATUS_SUCCESS;
}

/* ===== scani32 two-phase: snap then diff (kernel side) =====================
 * Phase 1 (snap): VAD walk, record every address whose int32 == value.
 * Phase 2 (diff): re-read recorded addresses, keep those now == newValue.
 * This avoids re-walking all memory and avoids user round trips.
 * Output: C:\ProgramData\sc_scani32.txt
 * ========================================================================== */
static U64*  g_hit = NULL;
static ULONG g_hitN = 0;

static VOID ScanI32Snap(PEPROCESS proc, ULONG value, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end; ULONG regions = 0, scanned = 0, cap = 600000;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;

    if (g_hit) { ExFreePoolWithTag(g_hit, 'hi32'); g_hit = NULL; }
    g_hitN = 0;
    g_hit = ExAllocatePool2(POOL_FLAG_PAGED, (SIZE_T)cap * sizeof(U64), 'hi32');
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'si32');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x8000, 'so32');
    if (!g_hit || !buf || !out) {
        if (buf) ExFreePoolWithTag(buf,'si32');
        if (out) ExFreePoolWithTag(out,'so32');
        return;
    }
    RtlZeroMemory(out, 0x8000); w = out;
    w = AppendFmt(w, out + 0x8000, "scani32 snap value=0x%X\n", value);

    addr = lo;
    while (addr < end && g_hitN < cap) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 4) {
            off = 0;
            while (off < sz && g_hitN < cap) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 4) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 4 <= chunk; i += 4) {
                        ULONG v; RtlCopyMemory(&v, buf + i, 4);
                        if (v == value) {
                            g_hit[g_hitN++] = base + off + i;
                            if (g_hitN >= cap) break;
                        }
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x8000, "hits=%lu regions=%lu scannedMB=%lu\n", g_hitN, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scani32.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scani32 snap hits=%lu regions=%lu scannedMB=%lu\n", g_hitN, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'si32');
    ExFreePoolWithTag(out, 'so32');
}

static VOID ScanI32Diff(PEPROCESS proc, ULONG newValue)
{
    CHAR* out; CHAR* w; ULONG i, kept = 0, checked = 0;
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'so32');
    if (!out) return;
    RtlZeroMemory(out, 0x100000); w = out;
    w = AppendFmt(w, out + 0x100000, "scani32 diff new=0x%X from=%lu\n", newValue, g_hitN);
    if (!g_hit) { WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scani32.txt", out, (ULONG)(w - out) + 1); ExFreePoolWithTag(out,'so32'); return; }
    for (i = 0; i < g_hitN; i++) {
        ULONG v = 0;
        checked++;
        if (NT_SUCCESS(MemRead(proc, g_hit[i], &v, 4)) && v == newValue) {
            g_hit[kept++] = g_hit[i];
            if ((w - out) < 0xF0000)
                w = AppendFmt(w, out + 0x100000, "hit=0x%llX\n", g_hit[i]);
        }
    }
    g_hitN = kept;
    w = AppendFmt(w, out + 0x100000, "kept=%lu checked=%lu\n", kept, checked);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scani32.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scani32 diff kept=%lu checked=%lu\n", kept, checked);
    ExFreePoolWithTag(out, 'so32');
}
/* ===== scanf3: kernel-side float-triplet scan ============================
 * Looks for three consecutive floats whose magnitudes look like world
 * coordinates: 1000 <= |x|,|y| <= 600000, |z| <= 60000, all finite.
 * Output: C:\ProgramData\sc_scanf3.txt  (hit=0x<addr> x=.. y=.. z=..)
 * ========================================================================== */
static VOID ScanF3(PEPROCESS proc, float flo, float fhi, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'sf32');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'so32');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'sf32');
        if (out) ExFreePoolWithTag(out, 'so32');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanf3 lo=%d hi=%d\n", (int)flo, (int)fhi);

    addr = lo;
    while (addr < end && hits < 4000) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 12) {
            off = 0;
            while (off < sz && hits < 4000) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 12) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 12 <= chunk; i += 4) {
                        float x, y, z, ax, ay;
                        RtlCopyMemory(&x, buf + i, 4);
                        RtlCopyMemory(&y, buf + i + 4, 4);
                        RtlCopyMemory(&z, buf + i + 8, 4);
                        if (x != x || y != y || z != z) continue;
                        ax = (x < 0) ? -x : x;
                        ay = (y < 0) ? -y : y;
                        if (ax < flo || ay < flo) continue;
                        if (ax > fhi || ay > fhi) continue;
                        if (z > 60000.0f || z < -60000.0f) continue;
                        if ((w - out) > 0x3B000) break;
                        w = AppendFmt(w, out + 0x40000, "hit=0x%llX x=%.1f y=%.1f z=%.1f\n",
                                      base + off + i, x, y, z);
                        hits++;
                        if (hits >= 4000) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanf3.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanf3 done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'sf32');
    ExFreePoolWithTag(out, 'so32');
}/* ===== scanf4: FTransform scan (RootComponent ComponentToWorld) ============
 * FTransform layout (0x30): Translation(0x00) | FQuat(0x0C) | Scale3D(0x1C)
 * Predicate: translation in world range, |quat| ~= 1, scale in (0.01,100)
 * Output: C:\ProgramData\sc_scanf4.txt
 * ========================================================================== */
static VOID ScanFT(PEPROCESS proc, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'sft4');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'sot4');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'sft4');
        if (out) ExFreePoolWithTag(out, 'sot4');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanf4 lo=0x%llX hi=0x%llX\n", lo, end);

    addr = lo;
    while (addr < end && hits < 4000) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 0x30) {
            off = 0;
            while (off < sz && hits < 4000) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 0x30) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 0x30 <= chunk; i += 4) {
                        float tx, ty, tz, qx, qy, qz, qw, sx, sy, sz3, qn, ax, ay;
                        RtlCopyMemory(&tx, buf + i + 0x00, 4);
                        RtlCopyMemory(&ty, buf + i + 0x04, 4);
                        RtlCopyMemory(&tz, buf + i + 0x08, 4);
                        RtlCopyMemory(&qx, buf + i + 0x0C, 4);
                        RtlCopyMemory(&qy, buf + i + 0x10, 4);
                        RtlCopyMemory(&qz, buf + i + 0x14, 4);
                        RtlCopyMemory(&qw, buf + i + 0x18, 4);
                        RtlCopyMemory(&sx, buf + i + 0x1C, 4);
                        RtlCopyMemory(&sy, buf + i + 0x20, 4);
                        RtlCopyMemory(&sz3, buf + i + 0x24, 4);
                        if (tx != tx || ty != ty || tz != tz) continue;
                        if (qx != qx || qy != qy || qz != qz || qw != qw) continue;
                        if (sx != sx || sy != sy || sz3 != sz3) continue;
                        ax = (tx < 0) ? -tx : tx;
                        ay = (ty < 0) ? -ty : ty;
                        if (ax < 80.0f || ay < 80.0f) continue;
                        if (ax > 900000.0f || ay > 900000.0f) continue;
                        if (tz > 90000.0f || tz < -90000.0f) continue;
                        qn = qx * qx + qy * qy + qz * qz + qw * qw;
                        if (qn < 0.9f || qn > 1.1f) continue;
                        if (sx < 0.01f || sx > 100.0f) continue;
                        if (sy < 0.01f || sy > 100.0f) continue;
                        if (sz3 < 0.01f || sz3 > 100.0f) continue;
                        if ((w - out) > 0x3B000) { hits = 4000; break; }
                        w = AppendFmt(w, out + 0x40000, "hit=0x%llX x=%.1f y=%.1f z=%.1f\n",
                                      base + off + i, tx, ty, tz);
                        hits++;
                        if (hits >= 4000) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanf4.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanf4 done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'sft4');
    ExFreePoolWithTag(out, 'sot4');
}/* ===== scanfm: find the 4x4 matrix that projects a known point to screen center
 * Predicate (resolution independent):
 *   sw = m12*x+m13*y+m14*z+m15 > 1e-3
 *   sx = (m0*x+m1*y+m2*z+m3)/sw  in (-0.2, 0.2)
 *   sy = (m4*x+m5*y+m6*z+m7)/sw  in (-1.5, -0.02)   (feet below camera)
 * Output: C:\ProgramData\sc_scanfm.txt
 * ========================================================================== */
static VOID ScanMtx(PEPROCESS proc, float wx, float wy, float wz, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'sm4x');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'so4x');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'sm4x');
        if (out) ExFreePoolWithTag(out, 'so4x');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanfm p=(%.1f,%.1f,%.1f) lo=0x%llX hi=0x%llX\n", wx, wy, wz, lo, end);

    addr = lo;
    while (addr < end && hits < 2000) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 64) {
            off = 0;
            while (off < sz && hits < 2000) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 64) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 64 <= chunk; i += 4) {
                        float m0,m1,m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12,m13,m14,m15;
                        float sw, sx, sy;
                        RtlCopyMemory(&m0,  buf + i + 0x00, 4); RtlCopyMemory(&m1,  buf + i + 0x04, 4);
                        RtlCopyMemory(&m2,  buf + i + 0x08, 4); RtlCopyMemory(&m3,  buf + i + 0x0C, 4);
                        RtlCopyMemory(&m4,  buf + i + 0x10, 4); RtlCopyMemory(&m5,  buf + i + 0x14, 4);
                        RtlCopyMemory(&m6,  buf + i + 0x18, 4); RtlCopyMemory(&m7,  buf + i + 0x1C, 4);
                        RtlCopyMemory(&m8,  buf + i + 0x20, 4); RtlCopyMemory(&m9,  buf + i + 0x24, 4);
                        RtlCopyMemory(&m10, buf + i + 0x28, 4); RtlCopyMemory(&m11, buf + i + 0x2C, 4);
                        RtlCopyMemory(&m12, buf + i + 0x30, 4); RtlCopyMemory(&m13, buf + i + 0x34, 4);
                        RtlCopyMemory(&m14, buf + i + 0x38, 4); RtlCopyMemory(&m15, buf + i + 0x3C, 4);
                        if (m0 != m0 || m5 != m5 || m15 != m15) continue;
                        /* 目标屏幕点模式：把世界点投到 (g_mtxSX, g_mtxSY) 附近 */
                        if (g_mtxSX >= 0.0f && g_mtxSY >= 0.0f) {
                            float swp, sxp, syp, scrx, scry, ex_, ey_;
                            float fw = (float)g_mtxW, fh = (float)g_mtxH;
                            if (m0 != m0 || m5 != m5 || m15 != m15) continue;
                            swp = m12 * wx + m13 * wy + m14 * wz + m15;
                            if (swp != swp || swp < 0.05f || swp > 1.0e7f) continue;
                            sxp = (m0 * wx + m1 * wy + m2 * wz + m3) / swp;
                            if (sxp != sxp) continue;
                            syp = (m4 * wx + m5 * wy + m6 * wz + m7) / swp;
                            if (syp != syp) continue;
                            scrx = sxp * fw * 0.5f + fw * 0.5f;
                            scry = -syp * fh * 0.5f + fh * 0.5f;
                            ex_ = scrx - g_mtxSX;
                            ey_ = scry - g_mtxSY;
                            if (ex_ < 0) ex_ = -ex_;
                            if (ey_ < 0) ey_ = -ey_;
                            if (ex_ > 40.0f || ey_ > 60.0f) continue;
                            if ((w - out) > 0x3B000) { hits = 2000; break; }
                            w = AppendFmt(w, out + 0x40000, "hit=0x%llX scr=(%.1f,%.1f)\n",
                                          base + off + i, scrx, scry);
                            hits++;
                            if (hits >= 2000) break;
                            continue;
                        }
                        /* structure-only mode: wx=wy=wz=0 -> skip projection test */
                        if (wx == 0.0f && wy == 0.0f && wz == 0.0f) {
                            float a3b = (m3 < 0) ? -m3 : m3;
                            float a7b = (m7 < 0) ? -m7 : m7;
                            float a11b = (m11 < 0) ? -m11 : m11;
                            float a15b = (m15 < 0) ? -m15 : m15;
                            if (m0 != m0 || m5 != m5) continue;
                            if (a3b > 0.001f || a7b > 0.001f) continue;
                            if (!(a11b < 0.001f || (a11b > 0.999f && a11b < 1.001f))) continue;
                            if (!(a15b < 0.001f || (a15b > 0.999f && a15b < 1.001f))) continue;
                            if ((m0 < 0.15f && m0 > -0.15f) || (m5 < 0.15f && m5 > -0.15f)) continue;
                            if ((w - out) > 0x3B000) { hits = 2000; break; }
                            w = AppendFmt(w, out + 0x40000, "hit=0x%llX\n", base + off + i);
                            hits++;
                            if (hits >= 2000) break;
                            continue;
                        }
                        sw = m12 * wx + m13 * wy + m14 * wz + m15;
                        if (sw != sw) continue;
                        if (sw < 0.001f || sw > 1.0e7f) continue;
                        /* 投影矩阵的结构约束：m3/m7 近 0，m11 近 0 或 ±1，m15 近 0 或 1 */
                        {
                            float a3 = (m3 < 0) ? -m3 : m3;
                            float a7 = (m7 < 0) ? -m7 : m7;
                            float a11 = (m11 < 0) ? -m11 : m11;
                            float a15 = (m15 < 0) ? -m15 : m15;
                            if (a3 > 0.001f || a7 > 0.001f) continue;
                            if (!(a11 < 0.001f || (a11 > 0.999f && a11 < 1.001f))) continue;
                            if (!(a15 < 0.001f || (a15 > 0.999f && a15 < 1.001f))) continue;
                            if (m0 != m0 || m5 != m5) continue;
                            if (m0 < 0.15f && m0 > -0.15f) continue;
                            if (m5 < 0.15f && m5 > -0.15f) continue;
                        }
                        sx = (m0 * wx + m1 * wy + m2 * wz + m3) / sw;
                        if (sx != sx) continue;
                        if (sx < -0.08f || sx > 0.08f) continue;
                        sy = (m4 * wx + m5 * wy + m6 * wz + m7) / sw;
                        if (sy != sy) continue;
                        if (sy > -0.03f || sy < -0.8f) continue;
                        if ((w - out) > 0x3B000) { hits = 2000; break; }
                        w = AppendFmt(w, out + 0x40000, "hit=0x%llX sx=%.3f sy=%.3f w=%.1f\n",
                                      base + off + i, sx, sy, sw);
                        hits++;
                        if (hits >= 2000) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanfm.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanfm done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'sm4x');
    ExFreePoolWithTag(out, 'so4x');
}/* ===== scancam: find CameraCache.POV (Location + Rotation + FOV) ==========
 * Signature: loc within 400 units of our feet position,
 *            pitch in (-89,89), yaw in (-180,180), |roll| < 5, fov in (25,130)
 * Rotation values change live when the camera turns -> static data rejected.
 * Output: C:\ProgramData\sc_scancam.txt
 * ========================================================================== */
static VOID ScanCam(PEPROCESS proc, float px, float py, float pz, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'scam');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'soca');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'scam');
        if (out) ExFreePoolWithTag(out, 'soca');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scancam p=(%.1f,%.1f,%.1f)\n", px, py, pz);

    addr = lo;
    while (addr < end && hits < 600) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 28) {
            off = 0;
            while (off < sz && hits < 600) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 28) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 28 <= chunk; i += 4) {
                        float lx, ly, lz, pit, yaw, rol, fov;
                        RtlCopyMemory(&lx,  buf + i + 0x00, 4);
                        RtlCopyMemory(&ly,  buf + i + 0x04, 4);
                        RtlCopyMemory(&lz,  buf + i + 0x08, 4);
                        RtlCopyMemory(&pit, buf + i + 0x0C, 4);
                        RtlCopyMemory(&yaw, buf + i + 0x10, 4);
                        RtlCopyMemory(&rol, buf + i + 0x14, 4);
                        RtlCopyMemory(&fov, buf + i + 0x18, 4);
                        if (lx != lx || ly != ly || lz != lz) continue;
                        if (pit != pit || yaw != yaw || rol != rol || fov != fov) continue;
                        if (lx - px > 900.0f || px - lx > 900.0f) continue;
                        if (ly - py > 900.0f || py - ly > 900.0f) continue;
                        if (lz - pz > 500.0f || pz - lz > 500.0f) continue;
                        if (pit < -89.5f || pit > 89.5f) continue;
                        if (yaw < -180.5f || yaw > 180.5f) continue;
                        if (rol < -8.0f || rol > 8.0f) continue;
                        (void)fov;
                        if ((w - out) > 0x3B000) { hits = 600; break; }
                        w = AppendFmt(w, out + 0x40000,
                                      "hit=0x%llX loc=(%.1f,%.1f,%.1f) rot=(%.1f,%.1f,%.1f) fov=%.1f\n",
                                      base + off + i, lx, ly, lz, pit, yaw, rol, fov);
                        hits++;
                        if (hits >= 600) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scancam.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scancam done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'scam');
    ExFreePoolWithTag(out, 'soca');
}/* ===== scanang: angle-like triples (pitch, yaw, roll in degrees) ==========
 * Predicate: a in (-89,89), b in (-180,180), |c| < 15,
 *            and at least one of |a|,|b|,|c| > 0.5 (skip all-zero filler)
 * Output: C:\ProgramData\sc_scanang.txt   hit=0x<addr> a=<f> b=<f> c=<f>
 * ========================================================================== */
static VOID ScanAng(PEPROCESS proc, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'sang');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'soan');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'sang');
        if (out) ExFreePoolWithTag(out, 'soan');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanang lo=0x%llX hi=0x%llX\n", lo, end);

    addr = lo;
    while (addr < end && hits < 6000) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 12) {
            off = 0;
            while (off < sz && hits < 6000) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 12) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 12 <= chunk; i += 4) {
                        float a, b, c;
                        RtlCopyMemory(&a, buf + i + 0, 4);
                        RtlCopyMemory(&b, buf + i + 4, 4);
                        RtlCopyMemory(&c, buf + i + 8, 4);
                        if (a != a || b != b || c != c) continue;
                        if (a < -89.0f || a > 89.0f) continue;
                        if (b < -180.0f || b > 180.0f) continue;
                        if (c < -15.0f || c > 15.0f) continue;
                        if ((b < 0 ? -b : b) < 3.0f) continue;   /* yaw must be non-trivial */
                        if ((w - out) > 0x3C000) { hits = 6000; break; }
                        w = AppendFmt(w, out + 0x40000, "hit=0x%llX a=%.2f b=%.2f c=%.2f\n",
                                      base + off + i, a, b, c);
                        hits++;
                        if (hits >= 6000) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanang.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanang done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'sang');
    ExFreePoolWithTag(out, 'soan');
}/* ===== scanpov: find POINTERS to POV-like structs ==========================
 * For every qword q in the range: read 28 bytes at q, test
 *   loc(3f) within 600 of our position, pitch in (-89,89), yaw in (-180,180),
 *   |roll| < 20, and not all-zero
 * Output: C:\ProgramData\sc_scanpov.txt  slot=0x<addr> tgt=0x<addr> loc=.. rot=..
 * ========================================================================== */
static VOID ScanPov(PEPROCESS proc, float px, float py, float pz, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'spov');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'sopp');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'spov');
        if (out) ExFreePoolWithTag(out, 'sopp');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanpov p=(%.1f,%.1f,%.1f)\n", px, py, pz);

    addr = lo;
    while (addr < end && hits < 800) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 8) {
            off = 0;
            while (off < sz && hits < 800) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 8) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 8 <= chunk; i += 8) {
                        U64 q = 0; UCHAR t[28]; SIZE_T tg = 0;
                        float lx, ly, lz, pit, yaw, rol;
                        RtlCopyMemory(&q, buf + i, 8);
                        if (q < 0x10000 || q >= 0x7FFFFFFF0000ULL) continue;
                        if (q & 3) continue;
                        if (!NT_SUCCESS(MemRead(proc, q, t, 28))) continue;
                        RtlCopyMemory(&lx,  t + 0,  4);
                        RtlCopyMemory(&ly,  t + 4,  4);
                        RtlCopyMemory(&lz,  t + 8,  4);
                        RtlCopyMemory(&pit, t + 12, 4);
                        RtlCopyMemory(&yaw, t + 16, 4);
                        RtlCopyMemory(&rol, t + 20, 4);
                        if (lx != lx || ly != ly || lz != lz) continue;
                        if (pit != pit || yaw != yaw || rol != rol) continue;
                        if (lx - px > 600.0f || px - lx > 600.0f) continue;
                        if (ly - py > 600.0f || py - ly > 600.0f) continue;
                        if (lz - pz > 600.0f || pz - lz > 600.0f) continue;
                        if (pit < -89.5f || pit > 89.5f) continue;
                        if (yaw < -180.5f || yaw > 180.5f) continue;
                        if (rol < -20.0f || rol > 20.0f) continue;
                        if ((pit < 0 ? -pit : pit) < 0.4f && (yaw < 0 ? -yaw : yaw) < 0.4f) continue;
                        if ((w - out) > 0x3B000) { hits = 800; break; }
                        w = AppendFmt(w, out + 0x40000,
                                      "slot=0x%llX tgt=0x%llX loc=(%.1f,%.1f,%.1f) rot=(%.2f,%.2f,%.2f)\n",
                                      base + off + i, q, lx, ly, lz, pit, yaw, rol);
                        hits++;
                        if (hits >= 800) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanpov.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanpov done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'spov');
    ExFreePoolWithTag(out, 'sopp');
}/* ===== scanptrin: find pointers whose value lies in [tlo,thi) ==============
 * Output: C:\ProgramData\sc_scanptrin.txt   slot=0x<addr> val=0x<addr>
 * ========================================================================== */
static VOID ScanPtrIn(PEPROCESS proc, U64 tlo, U64 thi, U64 lo, U64 hi)
{
    PUCHAR buf; CHAR* out; CHAR* w; U64 addr, end;
    ULONG hits = 0, regions = 0, scanned = 0;
    KAPC_STATE apc;

    if (lo < 0x10000) lo = 0x10000;
    end = (hi > lo) ? hi : 0x00007FFFFFFF0000ULL;
    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x100000, 'spin');
    out = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x40000, 'soin');
    if (!buf || !out) {
        if (buf) ExFreePoolWithTag(buf, 'spin');
        if (out) ExFreePoolWithTag(out, 'soin');
        return;
    }
    RtlZeroMemory(out, 0x40000); w = out;
    w = AppendFmt(w, out + 0x40000, "scanptrin target=0x%llX-0x%llX\n", tlo, thi);

    addr = lo;
    while (addr < end && hits < 600) {
        MBINF m; SIZE_T rr = 0; U64 base, sz, off;
        RtlZeroMemory(&m, sizeof(m));
        KeStackAttachProcess(proc, &apc);
        if (!NT_SUCCESS(ZwQueryVirtualMemory(NtCurrentProcess(), (PVOID)(ULONG_PTR)addr, 0, &m, sizeof(m), &rr)) || !m.Size) {
            KeUnstackDetachProcess(&apc); addr += 0x10000; continue;
        }
        base = (U64)m.Base; sz = (U64)m.Size;
        KeUnstackDetachProcess(&apc);
        regions++;
        if (m.State == 0x1000 && sz >= 8) {
            off = 0;
            while (off < sz && hits < 600) {
                SIZE_T got = 0; ULONG chunk = 0x100000, i;
                if (off + chunk > sz) chunk = (ULONG)(sz - off);
                if (chunk < 8) break;
                if (NT_SUCCESS(SafeMmCopyVirtualMemory(proc, (PVOID)(ULONG_PTR)(base + off), PsGetCurrentProcess(),
                                                   buf, chunk, KernelMode, &got)) && got == chunk) {
                    scanned += chunk;
                    for (i = 0; i + 8 <= chunk; i += 8) {
                        U64 q = 0;
                        RtlCopyMemory(&q, buf + i, 8);
                        if (q < tlo || q >= thi) continue;
                        if ((w - out) > 0x3B000) { hits = 600; break; }
                        w = AppendFmt(w, out + 0x40000, "slot=0x%llX val=0x%llX\n", base + off + i, q);
                        hits++;
                        if (hits >= 600) break;
                    }
                }
                off += chunk;
            }
        }
        addr = base + sz;
        if (addr <= base) addr += 0x1000;
    }
    w = AppendFmt(w, out + 0x40000, "hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    WriteFileAt(L"\\??\\C:\\ProgramData\\sc_scanptrin.txt", out, (ULONG)(w - out) + 1);
    KF("[mdump] scanptrin done hits=%lu regions=%lu scannedMB=%lu\n", hits, regions, scanned >> 20);
    ExFreePoolWithTag(buf, 'spin');
    ExFreePoolWithTag(out, 'soin');
}
