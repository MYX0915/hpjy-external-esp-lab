# 08 · 用 KDU 替换 kdmapper 作驱动载入器

## 1. 为什么换

| | kdmapper（原方案） | KDU v1.5.0（新方案） |
|---|---|---|
| 上游状态 | 2020 年的项目，基本停更 | 2026-09 仍在更新（v1.5.0，provider 已到 67） |
| 漏洞驱动来源 | 内置一个固定的 Intel 驱动 | **68 个 provider**，逐个带 MSFT 黑名单状态、SHA1/页哈希、最低/最高 build |
| 选择策略 | 无 | `-prv N` 指定；`-list` 会打印 `MSFT Driver block list is disabled` 这类环境结论 |
| 装载方式 | 手工映射 | `-map`（手工映射 + shellcode 劫持受害者驱动）／`-dse`（只关 DSE） |
| 诊断 | 无 | `-diag`、`-listcsv`、`-pho/-pht` 等 |
| 隐蔽性 | 不清理 `MmUnloadedDrivers`/`PiDDBCacheTable` | **同样不清理**（上游 README 明确写"不会做"，理由是会与 PatchGuard 冲突） |

**注意：KDU 的 GitHub Release 只提供源码，不提供预编译二进制**（v1.4.9 / v1.5.0 的 assets 只有
`Source code (zip|tar.gz)`）。所以本工程自带一条"下载源码 → 本机编译 → 部署"的流水线。

## 2. 已在本机实测完成的部分

```
tools\kdu_setup.ps1
  [1/4] 下载 codeload.github.com/hfiref0x/KDU/zip/refs/tags/v1.5.0
        sha256 6953F67B... (GitHub 会重打包源码 zip，哈希不符只告警不阻断)
  [2/4] tar -xf 解压
  [3/4] MSBuild 编译（原工程是 v145/VS2026，本机强制 /p:PlatformToolset=v143）
          Source\Hamakaze\KDU.vcxproj    -> kdu.exe
          Source\Tanikaze\Tanikaze.vcxproj -> drv64.dll   ← provider 数据库，必须同目录
  [4/4] 部署到 hpjy\bin\kdu\ 并 Unblock-File（标记为"来自网络"的文件会被拒载）
```

编译时踩到的一个坑（已写进脚本）：

```
error MSB8020: 无法找到 v145 的生成工具      → 加 /p:PlatformToolset=v143
error C1083: 无法打开 minirtl/minirtl.h     → 直接编译 vcxproj 时 $(SolutionDir) 为空，
                                              必须显式 /p:SolutionDir=<...>\Source\
```

本机验证结果：

```
kdu.exe    422,912 bytes    v1.5.0 (build 2609)
drv64.dll 2,086,400 bytes

kdu -list   → 正常列出 provider 0..67（含 signer/advisory/hash）
kdu -diag   → 正常跑完：CPU GenuineIntel / Windows 10.0 build 26300 /
              SecureBoot disabled / VBS Not configured /
              Hypervisor enforced Code Integrity Not configured /
              "MSFT Driver block list is disabled" /
              物理内存布局 5 段 / 过滤器列表
```

## 3. 我们的驱动能否用 `-map` 载入（逐条核对）

KDU README 对 `-map` 有四条硬性限制，对照 `mdump_hot.c` 源码逐条验证：

| KDU 限制 | 我们的驱动 | 结论 |
|---|---|---|
| 必须"driverless"：`DriverEntry` 的 `DriverObject`/`RegistryPath` 参数不可靠 | `DriverEntry(PDRIVER_OBJECT D, PUNICODE_STRING R)` 里 **`UNREFERENCED_PARAMETER(D); UNREFERENCED_PARAMETER(R);`**，全程不用 | ✅ 兼容 |
| 不能设 `DriverUnload` | 源文件里没有任何 `DriverObject->DriverUnload = ...` | ✅ 兼容 |
| 无 SEH | 纯 C + `/GS-`，无 `__try/__except` | ✅ 兼容 |
| 只解析 `ntoskrnl` 导入 | PE 导入只有 `ntoskrnl.exe`（`MmCopyVirtualMemory`/`PsLookupProcessByProcessId`/`KeStackAttachProcess`…） | ✅ 兼容 |
| 映射后不在 `PsLoadedModuleList`，注册内核回调会被 PatchGuard 打死 | **没有任何回调注册**（无 `ObRegisterCallbacks` / `PsSetCreate*NotifyRoutine` / `CmRegisterCallback` / `FltRegisterFilter`） | ✅ 兼容 |
| 不能卸载 | 我们的热替换本来就是"让位 + 惰性"，不依赖卸载 | ✅ 兼容 |

结论：**mdump_hot.sys 属于典型的 driverless 驱动，`-map` 直接用**。

## 4. 载入器已切到 KDU（kdmapper 保留为回退）

`run\50-load-driver.ps1` 现在：

```
-Tool auto|kdu|kdmapper   默认 auto：bin\kdu\kdu.exe 存在就用 KDU，否则回退 kdmapper
-Provider N               可选，KDU 的 provider id（不填则用 KDU 默认 = provider 0 Intel NAL）
-DriverName xxx.sys       默认 mdump_hot.sys（没有则 mdump_wg.sys）
-KeepLog                  不挪走旧 kmaplog
-DryRun                   只打印将执行的命令行
```

干跑实测：

```
=== load mdump_hot.sys via kdu ===
admin: OK
  driver  mdump_hot.sys      153,088 bytes
  loader  kdu.exe            422,912 bytes
  db      drv64.dll        2,086,400 bytes
stale log: 54.5 MB -> kmaplog.prev.txt
[dry] would run:
  (cwd E:\Users\MYX\Desktop\hpjy\bin\kdu)
  "...\bin\kdu\kdu.exe" -map "...\inject-kit\bin\mdump_hot.sys"

指定 provider 19（PROCEXP152）时：
  "...\bin\kdu\kdu.exe" -prv 19 -map "...\mdump_hot.sys"
```

`-map` 成功判据和以前一致：新 `kmaplog.txt` 里出现 **1 条** `=== entry ===`。
0 条 = 没载入；≥2 条 = 内核里已有实例，必须重启。

## 5. Provider 怎么选

`kdu -list` 里每个 provider 都有元数据。选型规则：

```
① 看 MSFT 黑名单列：优先"空白"（未被微软拉黑）的
      黑名单类型：Cert（整证书封杀）> Hash/Page hash（精确封杀）> Name（文件名判据）
② 看 min/max build：本机 10.0 build 26300，要选 MaxNtBuild = ANY 的
      （provider 7/10/12/18/19/21/37/38 有上限，例如 19 是 19044 上限）
③ 看 ShellcodeMask：-map 需要非 0（provider 41 IREC / 43 rzpnk 的 mask 是 0，不能用于 -map）
④ 保守起点：0（Intel NAL）、19（PROCEXP152）、30（AMD Ryzen Master）、53（HwRwDrv）
```

本机环境已经满足前置：`SecureBoot disabled`、`VBS Not configured`、
`MSFT Driver block list is disabled` —— 所以默认 provider 就能走通。

## 6. 使用顺序（重启后的第一次）

```powershell
run\61-kdu-list.cmd                 # 先看 provider 表与环境结论
run\62-kdu-diag.cmd                 # 需要的话做一次系统诊断
run\50-load-driver.cmd              # KDU -map mdump_hot.sys
python tools\drv_state.py --gen-check
run\53-wait-handover.cmd            # 之后每次热替换走这条
```

需要指定 provider 时：

```powershell
run\63-kdu-map.cmd 19               # = 50-load-driver.ps1 -Tool kdu -Provider 19
```

## 7. 取舍与残留面（说清楚）

| 项 | 说明 |
|---|---|
| 受害者驱动服务 | `-map` 会临时注册并启动一个签名驱动（默认 Process Explorer 的 PROCEXP152），用完卸载。**这会留下服务创建/删除的记录**（系统日志），是 kdmapper 方案里没有的痕迹 |
| `MmUnloadedDrivers` / `PiDDBCacheTable` | 上游明确不清理；两个工具都留痕 |
| 内核残留 | 热替换后的旧镜像页（约 150KB）依旧无法归还，只能重启 |
| 崩溃风险 | KDU 直接与 `ci!g_CiOptions`、EPROCESS 打交道，README 自己写"might crash your computer with a BSOD"。首次在新系统上跑，先 `-diag`，再 `-map`，别一上来就 `-dse` |
| ACE 视角 | BYOVD 载入器本身是内核可见的（受害者驱动 → 我们的映射页），比 kdmapper 多一个"签名驱动被加载过"的事件。真正降低暴露面的做法仍是 `docs\03` 那套：只读、低频、批量、不注入 |

## 8. 回退

```
run\50-load-driver.cmd -Tool kdmapper    # 立刻退回原方案
```

两条载入器互不依赖，驱动产物是同一个 `mdump_hot.sys`。
