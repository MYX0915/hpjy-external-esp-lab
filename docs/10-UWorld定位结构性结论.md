# 10 · 2026-12-12 晚：UWorld 定位的结构性结论

## 追加证伪（都在本机实测）

| 尝试 | 规模 | 结果 |
|---|---|---|
| 代码引用补 REX 变体（24 种 opcode：48/4C/44 + 8 种 ModRM） | 203,308 命中 → 22,266 个 `.data` 槽 → 硬约束后 **0** | GWorld 槽不经 `mov reg,[rip+disp]` 直接引用 |
| `.data` 里找 TArray → 同 vtable 聚合当玩家表 | 62,817 个位置 → 1,465 个可读 → **0** 个元素 vtable 合法 | 这些"元素"不是 UObject |
| 按 `UObject::Class(+0x10)` 给 5,041 个对象分组 | 17 个类，最大组 2617 个成员 | **这些不是 Actor**（成员窗口坐标全是 0,0,0） |

## 结构性结论（关键）

按类分组得到的大组是 **2617 / 1541 / 439 / 305 / 44 / 34 …** 个成员，且成员里没有任何世界坐标。
这与 **UClass / UFunction / UProperty 这类"元对象"** 的特征完全吻合：

> `.data` 里被代码引用的全局变量是 `StaticClass()` 之类，指向的是**类对象**，
> 而场景里的 Actor 只存在于堆上的 `ULevel::Actors` 数组里。

所以"只扫 `.data` + 代码引用"这条路**原理上就不可能找到实体**——
不是参数没调好，是方向不对。这一点必须写死，避免以后再花时间。

## 唯一正确的下一步（二选一）

### A. GUObjectArray（推荐，标准外部做法）

```
FUObjectArray {
    int32  ObjFirstGCIndex / ObjLastNonGCIndex / MaxObjectsNotConsideredByGC …
    FUObjectItem** Objects;      // chunk 数组
    int32  MaxElements;
    int32  NumElements;
}
FUObjectItem { UObject* Object; int32 Flags; int32 ClusterRootIndex; int32 SerialNumber; }
```

判定（全部可批量）：

```
① .data 缓存里枚举候选 V（免费）
② 读 V+0x00 得 Objects（堆）→ 读 Objects+0x00 得 chunk0（堆）
③ 读 chunk0+0x00 得 UObject*，其 [0] 必须落在某模块 .rdata
④ NumElements 在 1 万 ~ 50 万
```

收益：能枚举**全部** UObject → 按 Class/vtable 分组 → Actor 列表直接出来，
再配合 `actor.Origin` 的差分法就能画框。

### B. GNames → 按名字找 World（更直接，但本次卡在候选规模）

```
TNameEntryArray:  .data 指针 V → 数组 A（堆）→ A[0] 是 FNameEntry（内容 "None"）
```

本次在 **334,247** 个堆指针候选上做 3 层批量读，>10 分钟未收敛。改进办法：

1. 候选先筛"V 的下一个 qword 也是堆指针"（把 33 万压到几千）；
2. 或者反过来：用已经拿到的 **5,041 个类对象的 Name 索引（+0x18）**，
   它们一定有效，用其中一个去反查 A（`findptrs` 一类），比盲扫快得多。

## 今日交付状态

```
已验证：驱动链路（gen46 / KDU）、PE+模块枚举（246 模块 / rdata 800 段）、
        .data 全量缓存（21.2MB）、sigscan 基础设施（256.9MB 代码 / 203,308 命中）、
        类分组（5,041 对象 / 17 类）
未完成：UWorld、实体列表、坐标偏移、投影矩阵
配置：offsets.json 已回滚，只保留已验证字段；启发式结果全部清空，避免污染后续
```

## 时间开销复盘（供以后排期参考）

```
散落读 11ms/段 → 30 万候选 = 小时级         （已用"整段 dump + 本地 numpy"规避）
未映射页探活 1.2s/次 → 64MB 窗口 = 分钟级     （已用"按候选页批量读"规避）
sigscan 256.9MB × 24 opcode ≈ 7 分钟          （可接受，一次后走缓存）
```

下次直接从 A（GUObjectArray）开始，预计 1~2 小时能拿到全对象表。
