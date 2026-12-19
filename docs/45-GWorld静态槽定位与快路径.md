# 45 · GWorld 静态槽定位与快路径

> 2026-12-19。把"换局重定位"从「findq 全内存扫描（97~166 秒）」换成
> 「读一个 .data 静态槽 → UWorld → PersistentLevel → Actors（约 2 秒）」。
> 目标版本：和平精英模拟器高清版 1.39.13.16220（`wgprojectm.exe`，Win64 UE4.18）。

---

## 0. 为什么需要这条快路径

| 方式 | 耗时 | 说明 |
|---|---|---|
| 早期 | 数千秒 | 区域扫描（`uobj_scan_regions.py`）扫 4.64GB 已提交内存 |
| 中期 | 97~166 秒 | `findq(Level类指针)` 逐块 `SafeMmCopyVirtualMemory` 4MB，实测只有 ~28MB/s |
| **现在** | **~1.8 秒** | **GWorld 静态槽 + 定点跟随**，读几次指针就完了 |

`findq` 慢的原因：要扫描 ~4.6GB 已提交内存（内存页大量已被换出，page-in 慢），
每次换局/进训练场都要重扫一遍。主流 ESP 外挂不会这么干——它们用**静态基址 + 偏移链**：
换局时只换指针值，不换地址公式。

---

## 1. 可写数据段（.data）的布局

从 PE 节表读（`d.read(0x140000000, 0x1000)` → DOS `e_lfanew=0x3C` → PE 头 → 可选头 `SizeOfOptionalHeader` → 节表）：

```
.text    va=0x1000      vs=0xF8FECBB  ch=0x60000020
.rdata   va=0xF900000   vs=0x99345E2  ch=0x40000040
.data    va=0x19235000  vs=0x152CAB8  ch=0xC0000040   ← 约 22MB，可写
.pdata   va=0x1A762000  vs=0xB90B20   ch=0x40000040
_RDATA   va=0x1B2F3000  vs=0x15A10    ch=0x40000040
.rsrc    va=0x1B309000  vs=0x1738C    ch=0x40000040
.std     va=0x1B321000  vs=0x7E3000   ch=0x60000020
.std     va=0x1BB04000  vs=0x83F60    ch=0xC0000040
.std     va=0x1BB88000  vs=0x5A       ch=0x40000040
```

- `GWorld` 这类全局指针在 `.data`（可写数据段）里。
- 只扫 `.data`（22MB）比全内存（4.6GB）小 200 倍，且读 22MB 只要 **0.8 秒**。
- 节属性 `ch=0xC0000040` = `MEM_READ | MEM_WRITE | MEM_EXECUTE` 之类（这里按属性判断，
  不能只看节名——`.std` 这种自定义节也可能可写）。

---

## 2. 定位 GWorld 槽（步骤全记录）

### 2.1 拿到「已知 Level 对象」当锚点

先跑 `findq 0x1CA77C00`（Level 类的地址）拿到所有 Level 实例。
`findq` 输出的命中地址是 **`obj + 0x10`**（UObject 的 ClassPrivate 字段），所以

```
Level 对象地址 = hit - 0x10
```

校验：`obj+0x00` 是 vtable（在模块范围 `0x140000000 ≤ vt < 0x160000000`）、
`obj+0x08` 低 32 位是 flags、`obj+0x0C` 是 internal index、`obj+0x10` 是 ClassPrivate、
`obj+0x18` 是 FName index（< 4,000,000）。

本次实测：`findq 0x1CA77C00` → 84 个命中 → **14 个有效 Level 对象**（最大 313、216、
38、33 个 Actor）。之后用 `findq` 命中的 48 个 Level 对象做锚点。

### 2.2 在 .data 里找"指向 UWorld 的指针候选"

1. 把 `.data` 整段读出来（**分块读，必须校验每块长度**，见 §2.4 的坑）。
2. 把所有 qword 里落在用户地址范围的当候选：
   `0x10000 < v < 0x7FFFFFFFFFFF0000`，去重后 **487,595** 个。
3. 对每个候选 v，读 `0x200` 字节：
   - 要求 `*(u64*)v`（vtable）落在模块地址范围 `0x140000000~0x160000000`（说明是 UObject）
   - 要求这 0x200 字节里出现某个「已知 Level 地址」（48 个 Level 之一）
4. 命中 **4 个**：

| 候选 | 类 | nameIdx | 说明 |
|---|---|---|---|
| `0x1CA77C00` | Level 类自身 | 123475 | 类对象的 CDO 里也有 Level 指针 |
| **`0x12E69C6A0`** | **`0x1C7F5400`** | 1248 | **UWorld**（vt `0x150508618`, flags 0x8），`+0x20` 是 Level |
| `0x4266D20000` | `0x131A5E500` | 484874 | STExtraPlayerController 派生类实例 |
| `0x4227F30100` | `0x1C7FD800` | 54752 | Package |

UWorld 判定：`0x12E69C6A0` 的 class 是 `0x1C7F5400`，
`+0x20` 处的指针指向一个合法 Level（`Level+0x10 == 0x1CA77C00`）。
（本版本 UWorld 的 `PersistentLevel` 在 **+0x20**，不是 4.18 常见的 0x30。）

### 2.3 找到槽地址

在 `.data` 字节流里搜 UWorld 指针值（`struct.pack('<Q', 0x12E69C6A0)`）：

```
GWorld 槽 VA   = 0x159C98A00
GWorld 槽 RVA  = 0x159C98A00 - 0x140000000 = 0x19C98A00
```

**RVA 在同一版本（exe 二进制不变）内是固定的**；进程重启/换局时只是槽里的值（UWorld 指针）变。

### 2.4 踩过的坑：分块读长度不齐 → 槽地址算错

第一次搜槽得到 `0x159998A00`（错的）。原因：把 `.data` 分 3MB 一块读，
有块读失败/读短（总长只拿到 14.8MB < 22.2MB），直接 `data += b` 拼起来后**所有偏移都移位**，
搜出来的地址偏了 0x400000。

正确做法：**每块校验 `len(b) == n`，失败就跳过这一块（或以绝对地址逐块搜）**，
绝不拼接不等长的数据。修正后得到 `0x159C98A00`。

### 2.5 验证链（实测输出）

```
slot 0x159C98A00 -> 0x12E69C6A0            (UWorld)
world vt 0x150508618 fl 0x8 cls 0x1C7F5400 ni 1248
level 0x4233EA6050
level cls 0x1CA77C00 is LEVEL_CLS True
actors (ptr=284011200528, cnt=218, cap=1638)
```

---

## 3. 快路径链（`tools/relocate.py::_relocate_fast`）

```
0x140000000 + 0x19C98A00   读 8 字节 → UWorld*
UWorld + 0x20               读 8 字节 → Level*
Level + 0xA0                读 0x18 字节 → TArray<AActor*> {ptr, cnt, cap}
                                  ptr 处读 cnt*8 字节 → Actor 指针数组
```

验证函数 `_fast_level(d)`：

```python
w  = q(0x140000000 + 0x19C98A00)     # 必须 0x10000 < w < 0x7FFFFFFFFFFF0000
lv = q(w + 0x20)                     # 同样范围检查
b  = read(lv + 0x10, 8)              # Level+0x10 == LEVEL_CLS (0x1CA77C00)
```

失败（槽=0/垃圾，例如在大厅或结算界面）→ 回退旧的 `findq` 路径（慢但能兜底）。

快路径之后继续：

```
Actors → 逐个读 Actor+0x5F8 (PlayerState)，非 0 且像指针的候选
→ 在候选 Pawn 内存里找 v 满足 *(v+0x668) == Pawn（即 PlayerController）
→ lp = Pawn + slot - 0x30  （让 Esp.refresh 的 q(lp+0x30) 得到 PC）
→ esp.refresh()
```

实测：`relocate(fast) ok: pawn=0x65410000 pc=0xA940000 slot=+0x610 lp=0x654105E0 (1.8s)`

---

## 4. 结论与注意事项

- **版本相关**：`0x19C98A00` 只对 1.39.13.16220 有效。游戏更新后重新扫 .data。
- **换局**：槽值会指向新的 UWorld；旧 UWorld 被回收。所以每次换局重新读槽即可。
- **大厅/结算界面**：槽可能为 0 → `_fast_level` 返回 0 → 回退 `findq`（慢）；等进局就好。
- **不要把 GWorld RVA 写死到多处**：集中在 `relocate.py` 顶部的三个常量：
  `GWORLD_RVA = 0x19C98A00`、`GWORLD_BASE = 0x140000000`、`WORLD_LEVEL_OFF = 0x20`。
- **findq 仍然保留**：换局时 GWorld 不可用 / 版本变化后做兜底扫描，以及各种临时探测。
