# 32 · 离线 SDK 提取（内存 dump → 类/字段/偏移表）

> 2026-12-15。目标：一次把「这份构建」的类/字段/偏移挖出来，之后每局只读少量指针，
> 不再进游戏现场找偏移。

## 1. 用的元数据结构（都在这份 dump 上实测过）

| 结构 | 偏移 | 说明 |
|---|---|---|
| UObject::ClassPrivate | +0x10 | |
| UObject::NamePrivate | +0x18 | int32 nameIdx，名字来自 FName 表 |
| UObject::Outer | +0x20 | |
| **UField::Next** | **+0x28** | Children 链，能读出 UberGraphFrame / OnRep_* 等 |
| **UStruct::SuperStruct** | **+0x30** | 父类链 |
| **UStruct::Children** | **+0x38** | 属性/函数链头 |
| **UProperty::Offset_Internal** | **+0x44** | 关键！之前不清楚，已由 4 个实测值反推锁定 |
| UClass::ClassDefaultObject | +0xF8 | 值 = `Default__BP_TrainPlayerPawn_C` |

`+0x44` 的锁定依据（live 读类链 + dump 交叉）：

- `PlayerCameraManager` 属性对象（nameIdx 109187）→ dword44 = 0x688
- `Mesh`（nameIdx 142967）→ 0x660
- `Controller`（nameIdx 1421）→ 0x610
- 都跟运行期实测一致。

## 2. FName 表

- 记录格式：`[qword][int32 tableIdx][ASCII name]\0`，8 字节对齐；**`tableIdx = 2 × UE nameIdx`**
- 全 dump 扫描（rg 正则 + 结构校验）得到 **555,182** 条映射
  → `logs\fnames_dump135926.json`（键是 UE nameIdx）
- 抽查：`PlayerCameraManager`=109187、`Mesh`=142967、`Controller`=1421、
  `STExtraPlayerCharacter`=86395、`BP_TrainPlayerPawn_C`=656040 ✔

## 3. 提取结果

```
python tools\sdk_from_dump.py ^
  --dump logs\dumps\mem_7808_20261215_135926 ^
  --npz  logs\uobj_dumpB.npz ^
  --names logs\fnames_dump135926.json ^
  --out  sdk\offsets_live.json
```

→ **44,163 个类**（21,338 个类名解出），21.6 MB JSON：`sdk\offsets_live.json`

```json
"0x1c278a00": {
  "name": "STExtraPlayerCharacter",
  "super": "0x1c278800",
  "members": [ {"addr":..., "name":"...", "nameIdx":..., "cls":"...", "offset":...}, ... ]
}
```

### 关键类抽查（与 live 实测对照）

| 类 | 字段 | SDK 偏移 | live 实测 |
|---|---|---|---|
| PlayerController (0x1c268a00) | Player | **0x658** | LocalPlayer @ PC+0x658 ✔ |
| PlayerController | PlayerCameraManager | **0x688** | MGR @ PC+0x688 ✔ |
| PlayerController | PlayerCameraManagerClass | 0x690 | — |
| Character (0x1c237400) | Mesh | **0x660** | SkeletalMesh @ Pawn+0x660 ✔ |
| Character | CharacterMovement | 0x668 | — |
| Character | CapsuleComponent | 0x670 | — |
| Pawn (0x1c237200，类名未解出) | Controller | **0x610** | PC @ Pawn+0x610 ✔ |
| Controller (0x1c246400) | — | — | 父类为 Actor |
| PlayerController | RotationInput | 0x830 | 待实测 |

链：`PlayerController → Controller → Actor → Object`（0x1c268a00 → 0x1c246400 → 0x1aabdc00 → 0x17e60400） ✔

## 4. 注意 / 已知缺口

- **每局类对象地址会变**（BP 类每局重建）；字段偏移跨局不变 → 放心当静态表用
- 这次 dump 覆盖率 **10,473 / 12,347 = 85%**（probe 4KB 探针说可读、但 256KB 大块读失败的块，
  重试 3 轮仍是失败 — 内存已变/整块不连续）。`memdump.py` 已加覆盖率统计与补抓轮次。
- 有 23k 类名解不出来（名字表低索引区有噪声/冲突），但**偏移仍有效**（按类地址查）
- 提取的是「类自身 Children 链」的字段；继承字段在 SuperStruct 链上，要看父类
- 名字表噪声：`dump_names.py` 的旧结果不可用，用 `logs\fnames_dump135926.json` 这份

## 5. 下一步

- 用 SDK 里的 `PlayerCameraManagerClass`、`CharacterMovement`、`CapsuleComponent` 等，
  找「实体列表」（World/Level → Actors）时可以直接按类型和偏移读，不再猜。
- 用 `sdk\offsets_live.json` 做一张「常用字段速查表」放进 offsets.json。
