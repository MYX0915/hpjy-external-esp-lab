# 11 · 路线 A（GUObjectArray）实测结果

## 做了什么

`tools\hunt_guobject.py`：
把 `.data` 全量缓存里所有"像 `FUObjectItem** Objects`"的位置筛出来——
判据是它后面 +0x08/+0x0C/+0x14 处的三个 int32 分别是
`MaxElements / NumElements / NumChunks`，且在合理区间。这一步**不打驱动**（本地算）。

## 结果

```
[guobj] .data 段 2
[guobj] 本地筛出的候选 Objects 槽 14 个
        slot=0x159282A50 Objects=0xFFFFFFFF        num=167441 max=660776 chunks=2
        slot=0x1597A37F0 Objects=0x341200000       num=15583  max=61500  chunks=1
        slot=0x1597A5C60 Objects=0x300000003       num=30100  max=280120 chunks=3
        slot=0x1597C1358 Objects=0x61250000786C    num=24869  max=30828  chunks=100
[guobj] chunk0 是堆的候选 0
[guobj] chunk0[0] 是 UObject 且 vtable 合法的候选 0
```

**14 个候选全部是假的**：`Objects` 的值（0xFFFFFFFF、0x300000003…）明显是
"相邻两个 int32 被当成一个 qword"的产物，不是真的 chunk 数组指针。

## 结论

**这一版引擎的 `GUObjectArray` 不在 exe 的 `.data` 里**（至少不是标准 4.18 的
`{…, FUObjectItem** Objects, MaxElements, NumElements, MaxChunks, NumChunks}` 布局）。

两种可能：

1. 腾讯把它改成了**堆上的单例**（`GUObjectArray` 变成指针/封装），
   那么 `.data` 里只会有一个指向它的指针，而结构体本身在堆；
2. 布局顺序变了（`Objects` 不在 +0x10，或 `NumElements` 在别的偏移）。

## 如果继续走外部路线，下一步的具体做法

**扫堆找 chunk 数组的特征**（不需要知道结构体在哪）：

```
一个 chunk = 65536 字节 = 4096 个 FUObjectItem(0x10) 
真正被用起来的 chunk 头部是"连续的堆指针，每个指针指向的对象首 8 字节是模块 rdata 里的 vtable"

判据：在堆里找一段 >= 4KB 的区域 A，其中每个 qword 都是堆指针，且
      *(A[i]) ∈ 模块 rdata —— 命中率极低（随机数据不可能满足）
成本：需要按"候选页"批量读（本工程已有该能力）
风险：堆很大（实测堆段 0x0E_xxxxxx 起，跨数百 MB），需要先按"含大量堆指针"的页筛
```

## 更快的替代（建议认真考虑）

**一次性在离线沙箱里跑 Dumper-7**（注入式，只在自建 VM/离线环境跑一次）：

```
① 在干净的 Windows VM 里启动游戏（不连外网、不进多人对局）
② Dumper-7 导出 SDK：UWorld / ULevel / STExtraPlayerCharacter 的**类内偏移**一次到位
③ 把偏移搬到本工程的外部读取器里（那时 UWorld 槽仍可用 findptr 反查，或直接扫 .data 找
   "Name 索引解出来是 World"的对象）
④ 之后所有调试都在外部完成，游戏端不再需要注入
```

为什么值得：今天 8 小时的结论是"外部纯靠结构猜，在大改版引擎上成本极高"。
一次性的离线 dump 能把"猜偏移"直接消灭，而最终交付仍然是**外部只读 + overlay**，
和 `docs\03` 的纪律不冲突（注入只发生在一次性离线取样，不进入日常流程）。

## 今日产出清单（可复用）

```
tools\drv_state.py        驱动驻留判定 / --gen-check 热替换一致性
tools\instances.py        本次开机载入了几个驱动实例
tools\preflight.py        启动前 12 项检查
tools\memcheck.py         读内存 6 项（失败≠读零）
tools\hunt_v2.py          sigscan 24 opcode + 硬约束 + findptrs 反查
tools\hunt_players.py     .data TArray → 同 vtable 聚合
tools\hunt_names.py       GNames（FNamePool）探索
tools\hunt_guobject.py    GUObjectArray 探索（本文）
tools\hunt_class.py       按 Class 分组 + 坐标投票
tools\diag_outer.py       Actor 头诊断（证明假三元组来自 .text）
tools\verify_logs.py      日志自动校验
tools\hotswap.py          驱动热替换（gen 自增 + 线程让位 + halt）
tools\kdu_setup.ps1       KDU 源码编译部署
```

## 建议的推进顺序（下一步）

1. **离线 Dumper-7 取样**（1~2 小时，一次性）→ 拿到类内偏移；
2. 回来做"外部找 World 槽"：有名字表/类偏移后，这一步会从"猜"变成"查"；
3. 然后 origin（差分法）/ matrix（投影自校验）/ 骨骼，工具都已就绪且离线验证过。
