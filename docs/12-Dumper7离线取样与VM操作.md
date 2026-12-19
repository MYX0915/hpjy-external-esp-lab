# 12 · 离线 Dumper-7 取样 + VM 操作手册（适配"GObjects 不在 .data"的情况）

目标：在**一次性离线 VM** 里把 SDK（UWorld / ULevel / STExtraPlayerCharacter 等类内偏移）dump 出来，
之后所有日常工作仍然是 `外部只读 + overlay`（本工程现有架构），VM 只用来取样。

> 本文对应一个实测结论：这版引擎（UE4.18 腾讯魔改）里，
> `.data` 里存的**不是** `GUObjectArray` 结构体本身，也不是它的 `Objects` 数组字段；
> `mov reg,[rip+disp]`（8B，203,308 命中）和 `lea reg,[rip+disp]`（8D，491,970 命中）
> 两轮扫描、以及 32,976 个 LEA 目标 / 22,266 个 MOV 槽的字段测试**全部为 0**。
> 所以 Dumper-7 默认的"扫 .data 找 GObjects"逻辑在这版上必然失败，必须改。

---

## 0. 环境准备（一次，约 30 分钟）

```
① VM：Hyper-V 或 VMware，Windows 10 21H2 x64，8GB RAM，80GB 磁盘，**断网**
   （取样阶段不需要联网；游戏用安装包离线安装）
② VM 快照：装完游戏 + 登录一次进到大厅后打一个快照（后续每次 dump 都从快照起，
   避免反复触发反作弊的环境采集）
③ VM 内工具：
   - Visual Studio 2022 BuildTools（含 C++ 桌面开发）或完整 VS2022
   - Windows SDK 10（Dumper-7 需要）
   - Git
   - Cheat Engine 7.x（VM 内手工定位 GObjects 用；仅离线）
```

---

## 1. 编译 Dumper-7（Legacy 分支）

```powershell
git clone https://github.com/Encryqed/Dumper-7.git
cd Dumper-7
git checkout Legacy          # 4.18 这种老魔改版用 Legacy 分支更稳
# 打开 Dumper-7.sln，配置 Release / x64，编译
```

产物：`Dumper-7.dll`（注入用）+ `Dumper-7.exe`（部分版本自带注入器）。

> 若编译报 `MSB8020 v14x 工具集缺失`：把工程属性里的 PlatformToolset 改成 `v143`。
> 若报缺 `SDK 10.0.xxxxx`：在工程属性里把 WindowsTargetPlatformVersion 改成本机已装的版本。

---

## 2. 关键修改：让 Dumper-7 支持"GObjects 在堆上单例"

Dumper-7 的初始化在 `ObjectArray.cpp`（不同版本可能叫 `ObjectArray/Initialization.cpp`）。
默认流程是：

```
扫描 .data / 找特征 → 认为找到的就是 FUObjectArray 结构体地址 → 直接按布局读字段
```

本版需要改成"**先取指针，再解引用**"：

### 2.1 找到要改的函数

```
UE4::InitGObjects()            // 或 ObjectArray::Init()
    → 内部走 Settings::GObjects / FindGObjects() / ScanForGObjects()
```

### 2.2 补丁样式（示意，按实际版本对号）

```cpp
// 原来（假设）：直接拿扫描到的地址当 FUObjectArray*
uintptr_t GObjectsAddr = /* scan result */;
auto* Objects = reinterpret_cast<FUObjectArray*>(GObjectsAddr);

// 改成：扫描到的是"指向 FUObjectArray 的指针"
uintptr_t SlotAddr = /* scan result */;                       // .data 里的槽
uintptr_t GObjectsHeap = *reinterpret_cast<uintptr_t*>(SlotAddr);   // 堆上的结构体
if (!IsValidKernelRead(GObjectsHeap, sizeof(FUObjectArray)))
        return false;                                          // 校验失败就换下一个候选
auto* Objects = reinterpret_cast<FUObjectArray*>(GObjectsHeap);
```

同时把"字段校验"改成**容错版**（本版字段顺序可能被改）：

```cpp
bool LooksLikeObjectArray(uintptr_t addr) {
    auto* p = reinterpret_cast<uint8_t*>(addr);
    // 在 0x00 ~ 0x40 范围内找"三个连续 int32 满足 max>=num, num>=10000, chunks in [1,4096]"
    for (int off = 0; off + 16 <= 0x40; off += 4) {
        int32_t a = *(int32_t*)(p + off);
        int32_t b = *(int32_t*)(p + off + 4);
        int32_t c = *(int32_t*)(p + off + 8);
        if (b >= 10000 && a >= b && c >= 1 && c <= 4096) return true;
    }
    return false;
}
```

### 2.3 如果 Dumper-7 支持"手动指定地址"

部分版本有 `Settings::GObjects`（或在 ini 里写 `GObjects=0x...`）。那就更简单：
**先用 §3 的办法在 VM 里把地址找出来，填进去，跳过所有扫描逻辑。**

---

## 3. VM 内定位 GObjects 地址（三条可操作路径）

### 路径 A：用 Cheat Engine 找"对象数组"

```
① CE 附加游戏进程
② 搜索：类型 8 字节，值 = 你已知的某个 UObject 地址（可从 actor 名字反查，难）
   → 更实用：搜索 4 字节 "num elements" 量级值（10 万~50 万），
     逐个候选验证它前后 8 字节处是 chunk 数组指针
③ 找到后确认：*(chunk0) 是 UObject*，其首 8 字节在 .rdata
```

### 路径 B：用本工程的探针思路（VM 内跑用户态 RPM）

VM 内**没有反作弊**（离线），所以可以直接：

```python
# 伪代码：在 VM 里用 psutil + ReadProcessMemory
候选 = 扫描游戏 .data 里所有堆指针 V
for V in 候选:
    if LooksLikeObjectArray(V):          # 字段容错判定（见 2.2）
        chunk0 = *(V + ObjectsOff)
        obj0   = *(chunk0)
        if is_vtable(*(obj0)): 命中
```

这比在真实环境做快得多：**VM 内没有 ACE，RPM 不受限**，可以放心用
`ReadProcessMemory` 全量扫（本工程 `lib\drv.py` 的语义可以平移到 `ctypes` + `OpenProcess`）。

### 路径 C：直接用 Dumper-7 的"遍历自检"

Dumper-7 打印的 `Found GObjects at 0x...` 若是错的，会紧接着报
"Objects array is not valid / 0 objects"，把它的候选地址逐个手工验证即可。

---

## 4. Dump 与校验

```
① 进训练场（不要进多人对局）
② 注入 Dumper-7，等它输出：
     GNames / GObjects / 包名 / 类列表 / SDK 头文件
③ 产物目录：Dumper-7/Generated/（含 CppSDK/SDK/*.hpp + SDK_Info.txt）
④ 校验（重点）：
   - 打开 SDK_Info.txt：GObjects / GNames 地址与实际是否一致（重启后再看是否变化）
   - 用 UETools-GUI 加载 SDK，交互式遍历 UWorld → PersistentLevel → Actors，
     确认能列出 STExtraPlayerCharacter 实例（数量应与岛上人数/假人数吻合）
   - 检查 STExtraPlayerCharacter 是否有 Health / TeamID / RootComponent 字段，
     把偏移抄进本工程 offsets.json 的 actor 段
```

### 需要抄回来的字段（最小集）

```json
{
  "uworld": { "PersistentLevel": "?0x30", "Levels": "?0x150" },
  "ulevel": { "Actors": "?0xA0" },
  "actor":  { "Origin": "?", "Health": "?", "HealthMax": "?", "Team": "?", "Dead": "?" },
  "camera": { "Matrix": "?", "Manager": "?" },
  "skeleton": { "Mesh": "?", "Transforms": "?", "TransformsMode": "inline|tarray" }
}
```

---

## 5. 回到外部架构（本工程）

拿到偏移后：

```powershell
# 1. 外部找 World 槽：现在有了 Name 表，可以"按名字查"，不用猜
python tools\discover.py uworld --budget 400     # 若仍失败，用名字辅助版（待写）
# 2. 坐标 / 矩阵 / 骨骼（工具已就绪，离线验证过）
python tools\discover.py origin
python tools\discover.py matrix --w 1536 --h 864
python tools\skeleton.py find
```

> 有了 `STExtraPlayerCharacter` 的 `RootComponent` 偏移后，`origin` 这一步会从
> "全窗口差分投票"退化成"读固定偏移"，成功率接近 100%。

---

## 6. 边界（必须遵守）

| 项 | 说明 |
|---|---|
| 注入只发生一次 | 在离线 VM、断网、快照环境下取样；取样完关闭 VM |
| 日常零注入 | 回到真实机器后仍然只用 `mdump_hot.sys + 外部读 + overlay` |
| 不把 dump 产物外传 | SDK 头含大量腾讯类名，属于逆向中间产物 |
| 版本更新 | 游戏大版本更新后类内偏移会变，需要重新取样（这是外部方案的固有成本） |

---

## 7. 如果不想开 VM：还剩一条外部路线

`mov reg,[rip+disp]` 拿到的 22,266 个槽里，**每个槽的值 V 可能是"指向 GUObjectArray 的指针"**
（而不是我们之前假设的"指向某个 UObject"）。这条没测完：

```
对每个槽值 V（堆指针）：
    用容错判定 LooksLikeObjectArray(V)（在 0x00~0x40 内找三个连续 int32 满足 max>=num>=10000, chunks 1~4096）
    → 命中就读 *(V + ObjectsOff) 得 chunk0，再验证 chunk0[0] 是 UObject
```

成本：22,266 个候选 × 1 次读（0x40 字节）≈ 174 批 ≈ 4 分钟。
命中就直接拿到 GObjects，**不需要 VM**。这一条建议先试，代价最小。


---

## 8. 资料索引（2026-12-12 收集，均为同源引擎/同家族，偏移不可直接用）

| 资源 | 用途 | 与本工程的关系 |
|---|---|---|
| github.com/Encryqed/Dumper-7（**Legacy 分支**） | UE4.18 SDK 导出器 | §1~§2 的取样核心；需按 §2 打指针再解引用补丁 |
| github.com/Cranch-fur/UETools-GUI | 加载 dump 产物做交互式遍历 | §4 的校验手段（确认能列出 STExtraPlayerCharacter） |
| UC: MECCHA CHAMELEON（external read-only skeletal overlay） | Dumper7 SDK + 外部 RPM + GDI 分层窗口 | 通用逻辑我们已自实现（lib\ue4.py + esp\overlay.cpp），见 docs\13 |
| atiksoftware/pubg_mobile_memory_hacking_examples | 老 Gameloop 的 C++ 示例（RPM/FVector/骨骼） | 仅参考结构解析思路；GObjects 位置与偏移均不同 |
| ccb-team.github.io/ue5-re/02-gobjects.html | GObjects 两种形态（.data 直连 / 堆单例） | 与本机实测吻合（.data 里找不到结构体） |
| my.oschina.net/.../19397575（安卓和平精英 Dumper） | 移动端 GObjects/GNames 定位思路 | 思路可用，偏移不可用（arm64 vs x64） |
| UC Dumper-7 主帖 / FearLess CE 论坛 | UE4.18 魔改版踩坑（GObjects 不在 .data） | 与本次结论一致 |
| memoryhackers.org（Gameloop/PUBGM 板块） | Actor 遍历 / ComponentToWorld / 骨骼缓存讨论 | 结构解析逻辑可参考 |

> 结论重申：**不存在本版预导出 SDK**；.data 里既没有 GUObjectArray 结构体，
> 也没有指向它的指针（MOV 203,308 命中 / LEA 491,970 命中 两轮扫描 + 容错布局测试全部为 0）。
> 正因如此，§3 路径 B（VM 内无 ACE，用 OpenProcess+ReadProcessMemory 全量扫）是最省事的一步。

---

## 9. VM 专用单文件扫描器（已编译验证）

源码：`bin\vm_gobj_scanner.cpp`　　产物：`bin\vm_gobj_scanner.exe`（162 KB，已在本机编译通过）

`
vm_gobj_scanner.exe                 # 自动找 wgprojectm.exe、自动读 PE 节表、扫所有可写数据段
vm_gobj_scanner.exe -p xxx.exe      # 指定进程名
vm_gobj_scanner.exe -v 0x1597A5C68  # 只校验某个地址（先当结构体试，再当指向结构体的指针试）
`

比常见示例改进了四点（也是踩过的坑）：

| 改进 | 原因 |
|---|---|
| 不硬编码 `.data` 范围 | 直接从目标进程 PE 节表读（`Section.Characteristics & WRITE`） |
| 布局容错：`+0x10/+0x18/+0x1C/+0x24` 与 `+0x00/+0x08/+0x0C/+0x14` 都试 | UE4.18 标准布局可能被腾讯改过 |
| 必须通过 chunk 链验证（`Objects[0] → chunk0 → chunk0[0]` 且 vtable 落在 `MEM_IMAGE`） | 只看 int32像不像会大量误报（本工程的 14 个假候选就是这么来的） |
| 编译必须带 `/utf-8` | 源码含中文/★，MSVC 默认代码页会把注释吃掉导致莫名语法错误 |

编译时修掉的两个真错误（备忘）：

`
error C2664: ReadProcessMemory 参数 5 需要 SIZE_T*，不是 DWORD*      → SIZE_T rd = 0;
error C2665: push_back 无法转换（Range 里 char name[9] 不能拷贝）    → 改成 std::string name
`

> 注意：这个 exe 用的是**用户态 ReadProcessMemory**，在真机（ACE 在跑）会被拦；
> 它只适用于断网 VM。真机上继续用 `mdump_hot.sys + lib\drv.py`。
