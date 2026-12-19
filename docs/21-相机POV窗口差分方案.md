# 21 · 相机 POV：社区结论 + 今天的证伪清单 + 窗口差分方案

## 一、社区结论（解释今天所有失败）

> UE4 模拟器上，`PlayerCameraManager` 里的相数据有**两份**：

| | 渲染线程临时 POV | UObject 内持久缓存 |
|---|---|---|
| 生命周期 | 每帧临时分配，短命 | 跟随对象，稳定 |
| 转镜头是否更新 | 是 | 是 |
| 是否属于 UObject | **否** | 是 |
| 能否作为锚点 | 不能（地址随时变） | 能 |

今天从"角度差分"抓到的那几条记录，就是第一类：**能筛出来、但地址是临时的**。
这也解释了为什么 `0x110708B2C`（yaw）和后来那批 rot 记录抓到即失效。

## 二、今天被证伪的路径（不要再走）

| 尝试 | 规模 / 耗时 | 结果 |
|---|---|---|
| 特征扫描（loc≈我方 + rot 角度域 + FOV） | 2 段、30~80 秒 | 1,200 候选，rot 多为 0/1 填充 |
| 角度三元组扫描（`scanang`） | 6,000 上限、35 秒 | 30MB 就满，全是静态数值表 |
| 转向差分（位置不变、角度变） | 1,200 → 3 条 | 抓到的都是**临时缓冲**，地址随即失效 |
| 稳定优先（两次读取间隔 20 秒，保留不变） | 716/1200 稳定 | 稳定集里**没有**任何随 pitch 变化的字段 |
| UObject 体检（堆里 40,000 个"像对象"的地址，逐个读 0x400 找 POV） | 123 秒 | 0 命中 |
| 反向指针扫描（`scanpov`：找指向 POV 的指针槽） | 108 秒、12+4 命中 | 共享目标 `0x8C6800` 抬头时 rot **不变** → 不是相机 |
| 静态 16-float 矩阵（`0x11C947110`） | — | 转视角后逐位不变 → 假矩阵（docs\18） |

## 三、正确方法：窗口差分（社区标准做法）

```
① catch   角度差分抓到"会变的临时 POV"地址 A（能抓到，只是短命）
② window  立刻快照 A ± 0x200（0x400 窗口）
③ 转镜头
④ diff    同窗口再读一次，逐 8 字节对比：
            变的部分 = loc/rot/FOV 等渲染数据
            不变的部分 = UObject 头（vtable / Class / NameIndex / Outer）
⑤ verify  用静态区里的 vtable 反推对象基址，校验像不像 UObject
⑥ 反复转头测试：CameraCache 内 POV 必须同步更新；不更新就是占位默认值，丢弃
```

**原理**：临时 POV 是"CameraManager 对象内某成员指向的缓冲区"。
缓冲区地址每帧变，但持有它的 CameraManager UObject 本身稳定。

## 四、已实现的工具

`tools\cam_window_diff.py`：

```powershell
python tools\cam_window_diff.py catch --pos x,y,z --gap 20   # 抓临时 POV（需在 gap 期间转动视角）
python tools\cam_window_diff.py window                      # 快照 ±0x400
# 转镜头
python tools\cam_window_diff.py diff                        # 分静态头/动态区，列出静态区里的指针
python tools\cam_window_diff.py verify --addr 0x...         # 校验候选对象头
```

`diff` 会把静态区里"落在模块内（像 vtable）"和"落在堆（像 Class/Outer）"的指针列出来 ——
这就是反推 CameraManager 基址的入口。

## 五、两个兜底方案（若窗口差分仍卡）

### 兜底 1：从角色 → PlayerController → PlayerCameraManager

社区提示：模拟器版本里 `LocalPlayer` 指针不稳，但**本地角色的 PlayerController 指针相对稳定**。

```
我方 RootComponent 所在对象 → 找 Owner/Controller 指针 → PlayerController → +CameraManager
```
（我们已能做"谁指向某对象"的反查，`scanpov`/`scani32` 都能复用）

### 兜底 2：HUD 里的 ViewProj 备份

老版本 Gameloop 的 `AHUD` 实例里缓存一份 ViewProj（给 UI 绘制用），
更新频率略低于渲染管线，但**是持久 UObject 成员**，足够 overlay ESP 使用。

## 六、社区踩坑要点（写死）

```
❌ 不要保存临时 POV 地址 —— 重启/切场景直接作废
✅ 区分：UObject 实例稳定；它引用的渲染数据临时
✅ 校验标准：反复转头，POV 必须同步更新；不改就是占位默认值
✅ 窗口 0x400 足够覆盖"对象头 + CameraCache 成员"，又不会引入太多噪声
```

## 七、当前状态

```
驱动      gen 64（scani32 / scanf3 / scanf4 / scanfm / scancam / scanang / scanpov）
游戏      训练场
已完成    我方坐标（ftdiff）、FTransform 布局、弹药种子链路、7 条内核扫描命令
未完成    相机 POV / CameraManager 稳定锚点
下一步    cam_window_diff.py catch → window → diff → verify（4 步，约 3 分钟）
```
