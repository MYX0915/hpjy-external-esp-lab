# hpjy — 和平精英（WeGame `wgprojectm`）外部 Overlay ESP 工程

对标工程：`E:\Users\MYX\Desktop\test-game`（Apex 外部只读 + kdmapper 驱动 + 分层窗口）。
本工程把那套架构**整层搬到新目标**，只换三样东西：绑定的进程名、全局对象的定位方式、渲染的数据源。

**核心结论（实测，见 `docs/00`）**：这个"模拟器"是**原生 Win64 UE4 客户端**
（`wgprojectm.exe` 424.9 MB + `wgprojectmBase.dll` 37.9 MB，版本 1.39.13.16220），
没有 Android 层、没有 `.so`、没有 guest 页表。所以外部读的就是普通 Win64 用户态 VA，
不需要 guest VA→PA 翻译，也不需要 EPT/nested paging。

---

## 架构

```
┌─────────────────────────── 用户态（Python，改逻辑只重启脚本）───────────────────────────┐
│  lib\drv.py      驱动 IPC 客户端（rdm 批量读 / wrm / ang），协议与 inject-kit 完全一致    │
│  lib\pe.py       PE 节表（文件 / 运行时），按**节属性**判可写段与 .rdata，不信节名         │
│  lib\ue4.py      FNamePool / UObject / TArray / W2S / FTransform 数学                     │
│  tools\discover.py   结构谓词定位：UWorld → Levels → Actors → Origin → Matrix（写 offsets.json）│
│  tools\esp_probe.py  60Hz 读实体 → 写 sc_feed.bin                                        │
└───────────────────────┬──────────────────────────────────────────┬───────────────────────┘
                        │ rdm / wrm（文件 IPC）                     │ 写 sc_feed.bin（84B 头+N×48B）
                        ▼                                          ▼
┌──────────────────────────────────┐              ┌──────────────────────────────────────┐
│ mdump_wg.sys（kdmapper 映射）      │              │ esp\overlay.exe                      │
│  纯只读：g_readOnly=1             │              │  分层窗口 LAYERED|TRANSPARENT|TOPMOST │
│  MmCopyVirtualMemory              │              │  软件渲染 → UpdateLayeredWindow 60fps │
└──────────────┬───────────────────┘              └──────────────────────────────────────┘
               ▼
      wgprojectm.exe（引擎 / UWorld / 反射体系）
      wgprojectmBase.dll（游戏类，TVM 保护 → 只读运行时数据，不碰代码）
```

设计原则沿用 `inject-kit`：**驱动只做原语，逻辑全在用户态**。
换版本只重跑 `discover.py`，不用重启系统。

---

## 快速开始（5 步）

```powershell
cd E:\Users\MYX\Desktop\hpjy

# ① 驱动改绑 + 编译（改 5 处进程名，产物 bin\mdump_wg.sys，已验证可编译）
python drv\retarget.py --install --build

# ② 重启系统 → kdmapper 载入 mdump_wg.sys → 启动游戏 → 进对局
#    （顺序不能反，原因见 docs\01 第 3 节）

# ③ 验收读内存链路（6 项判据，含"失败≠读零"）
python tools\memcheck.py

# ④ 静态确认引擎版本 + 类名（不启动游戏也能跑）
python tools\static_sdk.py            # 实测：++UE4+Release-4.18，恢复 518 个类名

# ⑤ 定位全局对象（每条都有结构自证，跑完写 offsets.json）
python tools\discover.py modules
python tools\discover.py uworld --budget 400
python tools\discover.py slot 0x<上一步输出 slot>
python tools\discover.py origin
python tools\discover.py matrix --w 1920 --h 1080
python tools\discover.py classes      # 类名直方图 → 只画玩家类

# ⑥ 跑起来
python tools\esp_probe.py --hz 60 --range 400    # 一个窗口
esp\overlay.exe                                  # 另一个窗口（F1 开关 / F3 退出）
esp\overlay.exe --debug                          # 带网格 + 准星 + 世界轴，校准矩阵用
```

`run\*.cmd` 是上面这些命令的批处理封装（先 `cd` 到工程根目录即可）。

---

## 状态

| 环节 | 状态 | 说明 |
|---|---|---|
| 目标形态确认 | ✅ 实测 | 原生 Win64 UE4，无 Android，节名混淆已记录 |
| **引擎版本判定** | ✅ 实测 | `++UE4+Release-4.18` → 类内偏移按 4.18 查表（`docs\04`） |
| **类名清单恢复** | ✅ 实测 | 518 个（`STExtraPlayerCharacter` 等），反射未 strip，可做类过滤 |
| 驱动改绑 `wgprojectm.exe` | ✅ 已编译 | `bin\mdump_wg.sys` 152 KB，2026-12-11 00:51 |
| 驱动 IPC（Python 客户端） | ✅ 已实现 | 协议与 `drv.ps1` 一致（`RD01` 头） |
| 读内存验收 `memcheck.py` | ✅ 已实现 | 6 项判据，含"失败段 ≠ 读到零" |
| PE 节表 / 模块枚举（PEB 走链） | ✅ 已实现 | 按节属性判定，不信 `.std` 这种混淆节名 |
| UWorld 结构谓词扫描 | ⏳ 待在游戏内跑 | 4.18 候选优先（0x30 / 0xA0 / 0x150），未命中退全窗口扫描 |
| `gworld_rva` 静态化 | ⏳ 依赖上一步 | `findptrs` 反查槽位 |
| Actor 坐标 / 矩阵偏移 | ⏳ 待在游戏内跑 | 差分法 + "投影自身到屏幕中心"自校验 |
| overlay 渲染 | ✅ 已编译 + 自检 | `--shot` 合成帧；`--debug` 网格/准星/世界轴；v1+v2 feed 自适应 |
| **差分探测（血量/队伍/生死）** | ✅ 已实现 | `tools\diff_fields.py`：统计法 + 事件法 + 持续监视 |
| **骨骼链** | ✅ 已实现 | `tools\skeleton.py`：组件结构校验 → 变换数组 → 索引映射 → 高度自检 |
| 血量 / 队伍 / 骨骼实际数值 | ⏳ 待在游戏内跑 | 每条都有判据，跑完自动写 `offsets.json` |

### 自检图（不需要游戏）

```powershell
esp\overlay.exe --shot esp\demo.bmp --debug
```

![overlay 自检合成帧](esp/demo_overlay_preview.png)

三框：左/右敌人（红框、血条按比例），中间队友（蓝框 94% 血），下方 5x7 字体距离。

![debug 网格与世界轴](esp/demo_debug_preview.png)

`--debug` 叠 100px 网格 + 准星；有真实矩阵时再从世界原点画出 +X(红)/+Y(绿)/+Z(蓝)
三根 2000uu 轴——矩阵错（镜像 Z、Y/X 互换、转置）时这三根线会立刻看出来。

### feed v2 + 骨骼离线自检

```powershell
python tools\mkfeed_demo.py
esp\overlay.exe --feed C:\ProgramData\sc_feed_demo.bin --render --debug --shot esp\demo_feed.bmp
```

![v2 feed 骨骼渲染](esp/demo_feed_preview.png)

三个合成目标 + 每人 8 根骨骼连成火柴人（head/chest/pelvis/lhand/rhand/lfoot/rfoot/root）。
这条路径与正式渲染共用同一个 `drawEsp` / `Canvas`，所以图对了就说明
**解析、投影、混合、骨骼连线全部正确**，剩下只可能是偏移或矩阵没定准。

> 未完成项不是"没写代码"，而是**必须在真实对局里跑一次才能得到的数据**，
> 每个都用固定判据自动判读，不需要手工猜。

---

## 文件职责

| 文件 | 作用 |
|---|---|
| `drv\retarget.py` | 把 `mdump.c` 的 5 处 `L"r5apex_dx12.exe"` 改成 `L"wgprojectm.exe"`，可选安装 + 编译 |
| `drv\mdump_wg.c` | 改绑后的驱动源码（与原文件 diff 只有进程名） |
| `lib\drv.py` | `Driver` 类：`read_batch` / `read` / `u64` / `angle` / `cmd` / `module_base` |
| `lib\pe.py` | `PEInfo.from_file` / `from_memory` / `data_ranges` / `rdata_ranges` / `enumerate_modules` |
| `lib\ue4.py` | `FNamePool` / `UObject` / `read_tarray` / `w2s` / `pick_matrix` / `read_transform` / `transform_mul` |
| `tools\discover.py` | `info / modules / uworld / slot / origin / matrix / classes / names` 八个子命令 |
| `tools\esp_probe.py` | 实体循环 → `sc_feed.bin`（v2 含骨骼；只写这个文件，不碰游戏） |
| `tools\diff_fields.py` | 差分探测：`health --scan/--event/--watch`、`team`、`dead` |
| `tools\skeleton.py` | 骨骼链：`find / names / bones / verify`（结构校验，不看类名也敢定） |
| `tools\mkfeed_demo.py` | 合成 v2 feed（含 8 根骨骼），离线验证 overlay 渲染 |
| `tools\preflight.py` | 启动前 12 项检查（权限/进程/驱动/窗口/分辨率/feed 残留） |
| `tools\verify_logs.py` | 日志自动校验：uworld 指针链 / origin 票数 / matrix 投影，给参数建议 |
| `logs_samples\` | 通过样本（自检解析器本身用；不是真实数据） |
| `tools\recon_static.py` | 静态侦察：PE 节表 + UE4 特征字符串（只读磁盘文件，不连游戏） |
| `tools\static_sdk.py` | 静态 SDK 侦察：引擎版本、反射包、518 个类名 → `sdk\ue4_layout.py` |
| `tools\memcheck.py` | 读内存验收：6 项判据（驱动在线/绑定/PE头/节表/常量区/失败判定） |
| `sdk\ue4_layout.py` | 自动生成的 UE4.18 候选偏移表（含每条的校验方式） |
| `esp\overlay.cpp` | 分层窗口 + 软件渲染（5x7 字体、方框、血条、距离） |
| `esp\build.cmd` | `cl /O2 /MT /utf-8` 一键编译（VS2022 BuildTools） |
| `offsets.json` | 唯一产物：`gworld_rva` + 各结构偏移 + 矩阵偏移 |
| `docs\00..03` | 目标实测 / 驱动改绑 / 定位流程 / 检测面与纪律 |

---

## 已知限制

- `gworld_rva` 在游戏版本更新后可能失效（表现为 `uworld=None`），重跑 `discover.py uworld` 即可；
- `wgprojectmBase.dll` 主体在 TVM 虚拟化段（30.6 MB），静态反编译不可行，本工程不依赖它；
- 驱动载入后无法卸载（kdmapper 特性）：改驱动必须重启系统，所以功能全放用户态；
- overlay 用 `FindWindowW(L"UnrealWindow")` 贴窗口，某些全屏独占模式需要改无边框窗口化；
- 距离换算按"手游派生 UE4 工程 1 m = 100 uu"写（`esp_probe.py` / `overlay.cpp` 各一处常量），
  Apex 是 39.37，别混用。

---

## 说明

纯内存结构与图形学技术研究，仅在本地自建环境与离线验证中使用；不含任何写内存、注入或修改游戏资源的行为。

---

## 2026-12-19 更新（GWorld 快路径 / DXGI overlay / 外部自瞄）

- docs\45-GWorld静态槽定位与快路径.md — 在 .data 里定位 GWorld 槽（0x19C98A00）的方法与验证链，relocate 从 ~166s → 1.8s
- docs\46-自动重定位与类地址缓存.md — relocate/ensure_anchors 全流程、class_cache.json、批量读优化
- docs\47-DXGI-DirectComposition渲染.md — D3D11 flip-model + DirectComposition 透明 overlay（overlay_dx.py）逐项参数与踩坑
- docs\48-字段修正-倒地-载具-小读取.md — bDying 0x2505 / LiveState 0x1588、载具 mesh 实时位置、33B 小读取
- docs\49-驱动findq与安全回退.md — findq 命令、gen91 的 0x1E 蓝屏与回退
- docs\50-外部自瞄.md — 外部 mouse_event 自瞄的目标选择/触发/移动与调试记录

用法：

`powershell
python -u tools\overlay_dx.py --auto --fps 20 --debug           # DXGI overlay
python -u tools\overlay_dx.py --auto --fps 30 --aim --aim-key 0x02 --debug   # +自瞄
`
