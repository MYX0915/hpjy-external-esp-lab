# 29 · 离线 dump + 类名解析：把“电子战”变成静态分析

> 承接 docs\28。本轮因为机器多次蓝屏，改成**先把内存落盘，再离线分析**。
> 结论：这条路成立，而且把“每次都要重进游戏”的问题解决了。

---

## 1. 为什么改 dump

| bugcheck | 出现条件 | 归因 |
|---|---|---|
| `0x50 (0xffff…ffff)` ×3 | 驱动在跑，且是**128 段小请求**（`req: len=1683/1953`） | 驱动多段读路径 |
| `0x1A MEMORY_MANAGEMENT` ×3 | 驱动不在跑（kmaplog 未更新） | 系统/游戏侧，与驱动无关 |

同时发现两个客户端 bug（已修）：

1. **`sc_rd.bin` 旧响应**：驱动握着句柄时 `os.remove` 静默失败 → 读到上一条请求的旧响应
   （表现为 0x140000000 读出 PE 头、0x140000200 读出 MZ）。修法：只接受 mtime 变化的响应。
2. **`MoveFileEx` 竞态**：驱动正在读/删 sc_req.txt 时替换失败。修法：`send()` 重试 200 次。

新的读法**只用 14×256KB 大段**（多次验证不崩），三帧全部成功。

---

## 2. dump 工具链

```
tools\memdump.py      探针建块表 → 14×256KB 读 → 写 bin + 索引(增量) + 元数据(rdata/模块)
lib\dumpmem.py        DumpMem：离线 reader，接口同 Driver（read/read_batch）
tools\dump_scan.py    离线 UObject 枚举（判据与在线一致）
tools\dump_names.py   第一版名字表还原（误报多，弃用）
tools\dump_names2.py  连续链版（仍不完美）
tools\dump_resolve.py 定向解析：对象 → 类指针 → nameIdx → 名字表记录
tools\dump_resolve_all.py  一次性解析全部 5720 个类的名字
tools\dumpdiff.py     两帧 float 差分
tools\dump_move_search.py  “两帧都是地图坐标且位移”的三元组
tools\dump_turn_search.py  “转向帧”角度域差分
```

### 本轮三帧

| 帧 | 时间 | 操作 | 大小 |
|---|---|---|---|
| A | 00:52:14 | 基准 | 2.38 GB (9060 块) |
| B | 00:57:10 | W 1.6s | 2.37 GB (9051 块) |
| C | 01:04:40 | 鼠标 +400px | 2.38 GB (9068 块) |

A 帧离线扫描：**479,574 真 UObject / 5,720 类**（在线扫描是 622,723，dump 漏了约 11% 的块）。

> 注意：dump 会漏块（可读块约 12,400 个，只落了 9,060 个）。`0x17AEE0010` 就漏了。
> 以后 dump 要复核：**探针可读块数 vs 实落块数**，差 >5% 就该重 dump。

---

## 3. 类名解析（关键突破）

名字表记录 `[qword][int32 tableIdx][ASCII name]`，`tableIdx = 2 × UE FName 索引`。
**本局的索引整体偏移了**（STExtraPlayerCharacter 从上一局 86391 → 本局 86395），
所以必须**从本局 dump 里现取**，不能沿用旧 json。

`dump_resolve_all.py` 解法：拿 5,720 个类的 nameIdx 建目标集合 → 扫 dump 里能匹配的记录
→ 得 **4,010 / 5,720 个类名**。

### 本轮找到的关键类

| 类名 | 类地址 | 实例 |
|---|---|---|
| `BP_TrainPlayerPawn_C` | 0x56631F00 | 19 |
| `BPPlayerController_TrainingMode_C` | 0x5663AF00 | 2 |
| `BP_NewFPPController_C` | 0x166737300 | 3 |
| `PlayerCameraPossessManager_BP_C` | 0x6013810944(?) | 3 |
| `GameBattleHUD` / `BattleHUD` | … | 1~2 |

### 训练场 PlayerController

```
PC = 0x1178A0000   （BPPlayerController_TrainingMode_C）

PC+0x658 -> 0x57B1A280  类 = LocalPlayer      ← 注意！SDK 里 LocalPlayer 在 +0x628
PC+0x688 -> 0x17AEE0010                     ← 候选 CameraManager
PC+0x738 -> PlayerInput
```

**偏移与 SDK 差 +0x30（FPlayerController 整体后移）**。
另外之前已发现 FCharacter 也漂移（Mesh 在 0x660 而非 SDK 的 0x650）——
**SDK 只能当参考，偏移必须按本版本实测**。

### 相机管理器候选（活体读到）

`0x17AEE0010`（这个地址在三份 dump 里都缺块，是事后用驱动现读的）：

```
+0x00  vtable 0x152DB51B0  flags 0x48  class 0x166738200 (BlueprintGeneratedClass)
+0x640 FCameraCacheEntry:
    ts   = 3438.775 → 3451.56   （每帧在涨，说明是活的相机缓存）
    loc  = (356807.4, 462158.0, 2280.9)      +0x650
    rot  = (-1.44, -3.06, -3.3e-09)          +0x668
    fov  = 103.0                             +0x680
```

字段布局与 FMinimalViewInfo 完全对上（loc/rot/fov 位置正确）。

### 未完成：验证没做成

转鼠标 400px 后 rot **没变**，起初以为是这相机是假的；
但随后截图显示 **「本次训练已结束！」**——训练结束了，输入早已无效（截图前后只有 0.3% 像素差），
对象地址也被回收（`0x10CFE0000` 的 vtable 变成垃圾值）。
**所以“相机是否真跟随鼠标”这一条还没验成，留到下局。**

---

## 4. 下一局要做的事（按顺序）

```
1) session_watch（注意：PrintWindow 黑图会误报"冻结"，用 screen_cap 确认）
2) 进训练场后先做一次输入自检：按 W 看画面/坐标是否动（训练已结束时不生效）
3) 重新 dump（这次复核落块率）→ dump_scan → dump_resolve_all 得本局类表
4) 找 BPPlayerController_TrainingMode_C 实例 → +0x688 取 CameraManager
   （若偏移再漂，就在 PC 对象里按类名找 PlayerCameraManager/相机相关类）
5) 读 manager+0x640 的 POV → 转鼠标验证 rot 跟随（这次训练在局内做）
6) 用 POV 的 loc/rot/fov 做 W2S，对接已有 overlay
```

### 本轮证伪 / 教训（追加）

```
✗ 三帧“A→B 动、B→C 不动”的 52 个候选里没直接定位出相机——
  它们多是骨骼/组件变换，不是 POV 结构
✗ 名字表按“连续链”还原不成立（记录间有额外填充，链断）；要按“目标索引集合”定向匹配
✗ ftdiff(scanf4) 与 turn3 这类在线差分在训练场里噪声太大（指针churn/常量抖动）
✓ 离线 dump + 类名解析 + 按类指针精确走链，是目前最稳的一条路
```
