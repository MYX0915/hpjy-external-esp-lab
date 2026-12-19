# 49 · 驱动 `findq` 命令与安全回退（gen 90–92）

> 2026-12-19。为"按 qword 值搜内存"新增的内核命令 `findq`；
> 一次失败的优化（gen 91）导致 0x1E 蓝屏后的回退记录。

---

## 1. 为什么新增 findq

需求：在不知道对象地址的情况下，找 `UObject+0x10`（ClassPrivate）等于某个类地址的所有对象，
或者 `+0x18`（FName index）等于某个 ue_idx 的所有类。

已有工具的问题：

| 工具 | 限制 |
|---|---|
| `find_val64.py` | 用户态经文件 IPC 读，默认只扫到 16GB 上限；扫不到高地址的对象 |
| `findstr` | 字节模式，**不按 8 字节对齐**，会命中一堆未对齐误报（而且命中数 256 上限）；找 0x1CA77C00 这类带大量 0 的值时 7 个命中全是垃圾 |
| `uobj_scan_regions.py` | 全区域扫描+对象过滤，6~27 分钟 |

`findq` 是「内核里按 8 字节对齐扫 qword 值」：准确、快（20~170 秒，取决于内存状态），
不依赖用户态来回。

---

## 2. 实现（`drv\mdump_wg.c`）

### 2.1 命令分发

```
findq 0x<u64>
```

解析十六进制（`HexNibInj`，最多 16 位）→ `FindQ(proc, qv)`；日志打
`[mdump] findq start 0x%llX`。

### 2.2 FindQ 流程

```c
addr = 0x10000;
while (addr < 0x7FFFFFFF0000ULL && hits < 512) {
    KeStackAttachProcess(proc, &apc);
    ZwQueryVirtualMemory(NtCurrentProcess(), addr, 0, &mbi, sizeof, &rr);
    KeUnstackDetachProcess(&apc);
    base = mbi.Base; sz = mbi.Size;

    if (mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_GUARD) &&
        ((mbi.Protect & 0xFF) 是 02/04/08/20/40/80 之一)) {
        off = (8 - (base & 7)) & 7;           // 对齐到 8 字节
        for 每块 (CHUNK = 4MB):
            SafeMmCopyVirtualMemory(proc, base+off, current, buf, n, KernelMode, &got)
            for (i = 0; i+8 <= n; i += 8)
                if (*(U64*)(buf+i) == value) 记 hit (base+off+i)
    }
    addr = base + sz;
}
```

- 输出：`C:\ProgramData\sc_findq.txt`
  ```
  findq value=0x1CA77C00
  hit 0x...
  ...
  hits=84
  ```
- 日志结尾：`[mdump] findq done value=0x... hits=N`（用户态 `d.cmd(..., wait='findq done')` 等这个）
- hits 上限 512（`hits < 512` 截止扫描）
- `SafeMmCopyVirtualMemory`：读之前先检查目标 VA 在 `[0x10000, 0x7FFFFFFFFFFF0000)`，
  越界返回 `STATUS_ACCESS_VIOLATION`。所有 41 处直接调用都换成这个封装。

### 2.3 用法示例（实测）

```
findq 0x1CA77C00  →  84 命中 → 14 个有效 Level（最大 313/216/38/33 actor）
findq 0x1517F     →  47 命中 → 0x1C08E000（STExtraPlayerCharacter，ni=86399）在其中
findq 0x125A95E00 →  5 命中  → 0 个有效（旧 Pawn 类，对象已回收）
```

---

## 3. gen 91 的失败优化与 0x1E 蓝屏

### 3.1 优化内容

原先每 4MB 调一次 `SafeMmCopyVirtualMemory`（跨地址空间拷贝）。
gen 91 试过：**attach 一次，循环里用 `RtlCopyMemory` 直接读（SEH `__try/__except` 包住）**，
想省掉每次地址空间切换。

### 3.2 结果

**11:56 蓝屏重启**。dump：`C:\Windows\Minidump\121926-11359-01.dmp`

```
BUGCHECK_CODE:  1e     (KMODE_EXCEPTION_NOT_HANDLED)
Arg1: ffffffffc0000005 (access violation)
Arg2: ffffb209c59d0d8e
READ_ADDRESS: 0x53fc1000
STACK_TEXT:
nt!KeBugCheckEx
nt!RtlInitializeExtendedContext+0x7eb       (符号错位，实际在 MmCopyVirtualMemory 相关代码)
nt!setjmpex+0x9dc5
nt!setjmpex+0x4ed2
...
```

`READ_ADDRESS 0x53fc1000` 是读到的无效用户页 → 访问异常没有被 `__except` 接住 →
0x1E。**driver 里对用户页做裸 `RtlCopyMemory` 不可靠**（即使包了 SEH）。

### 3.3 回退

把 FindQ 改回 `SafeMmCopyVirtualMemory` 逐块读（每块 attach/查询/拷贝），
重新编译加载 **gen 92**。恢复后 `findq` 正常（实测 31.6s / 166s 等）。

> 教训：内核里读用户内存一律走 `MmCopyVirtualMemory` 的封装 + VA 范围检查；
> 不要为了"快"自己直接 deref 用户页。

### 3.4 历史蓝屏（0x50）

19:24 的 0x50 蓝屏也是同源：`RtlCopyMemory ← MmCopyVirtualMemory ← 0xffff9507'40548bd2`，
P1=0xFFFFFFFF00000008 — 用陈旧 class 缓存拿到垃圾指针（stale `uobj_classes.json`）导致的
越界读。修复：`SafeMmCopyVirtualMemory` + `MemRead` 检查 + Python `Driver.read()` 检查
（`a < 0x10000` 或 `>= 0x7FFFFFFFFFFF0000` 返回 None），以及 `actor_chain.py` 指针 guard。

---

## 4. 驱动构建/加载速查

```powershell
# 构建（会生成 gen 号到 drv\.gen 并写 mdump_hot.c / mdump_hot.sys）
python drv\hotswap.py --build

# 加载（管理员）
Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','E:\Users\MYX\Desktop\hpjy\logs\load_helper.ps1')
# 等价于 run\50-load-driver.ps1 -Tool kdu -Force

# 状态检查
Get-Content C:\ProgramData\mdump_gen.txt
Get-Content C:\ProgramData\kmaplog.txt -Tail 5
```

- 日志 `C:\ProgramData\kmaplog.txt`：`[mdump] gen=92 declared`、`[mdump] req loop alive`、
  `[mdump] findq start/done ...`
- 单客户端互斥：`Global\hpjy_drv_client`，第二个客户端会抛
  `DriverError: 已有另一个驱动客户端在跑（互斥量被占用）`，先结束其它 python 进程。
- 重启机器后驱动消失，需要重新加载（手动映射不持久）。

---

## 5. 其它相关命令（同一驱动，之前实现）

| 命令 | 说明 |
|---|---|
| `mapdll <path>` | 手动映射 DLL（见 44 号文档，线程被 ACE 拦截） |
| `kdump <name>` | 读已加载内核模块到 `ace_game_live.bin`（符号分析用） |
| `rdtest <va> [n]` | 读测试（attach/直读/MmCopy 对比 + rdtsc） |
| `findstr <ascii|0xhex>` | 字节模式扫描（有错位误报） |
| `findq 0x<u64>` | **8 字节对齐 qword 值扫描**（本文） |
| `valloc` / `peb` / `inject` … | 旧功能，保留 |

---

## 6. 当前驱动版本

- `drv\.gen` = **92**
- 关键函数：`SafeMmCopyVirtualMemory`（VA 范围检查的 MmCopy 封装）、`FindQ`、
  `FindStr`、`KdumpModule`、`RdTest`
- Python 侧：`lib\drv.py` 的 `read()` 同样做 VA 范围检查；
  `read_batch` 单次最多 128 段、响应 <= 3.6MB。
