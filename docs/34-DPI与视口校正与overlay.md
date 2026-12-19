# 34 · DPI 坐标 + 视口模型修正 + overlay 打通（2026-12-15）

> **取代 docs\31 的视口结论**（docs\31 是在 DPI-unaware + 截图被裁的前提下"碰巧"拟出来的）。

## 1. 根因：进程 DPI-unaware

显示器 125% 缩放。Python 进程默认 DPI-unaware：

| | DPI-unaware（旧） | DPI-aware（现在） |
|---|---|---|
| 屏幕 | 1536×864 | **1920×1080** |
| 客户区 | 819×614 | **1024×768** |
| 客户区原点 | (712,33) | **(890,41)** |

`screen_cap.grab(0,0,1536,864)` 在 unaware 下只抓到物理屏幕左上角 1536×864 —— **右边 384、下边 216 被裁掉**。
所以之前：

- "16:9 视口 1092×614，偏移 136,108" 是在裁切坐标里凑出来的
- overlay 画出的框其实落在被裁掉的区域里（所以我们截图里看不到）
- 角色框/头顶位置也就错了

修法：启动时 `user32.SetProcessDpiAwarenessContext(-4)`（PerMonitorV2）。已在 `screen_cap.py`、`overlay_esp.py` 加上。

## 2. W2S 的正确模型（实测校准）

用 2026-12-15 14:47 的物理坐标数据：

- cam (357195.78, 462136.0, 2273.06) rot=(0.5453, -16.6713, 0) fov=103
- pawn (357398.375, 462049.25, 2185.14)
- 画面里粉色角色 bbox：客户区 x 381..525，y 386..767（底部被窗口截断）

结论：

1. **UE 基向量**：`forward = (cos p cos y, cos p sin y, sin p)`，pitch 抬头为正
   （旧实现写了 `-sin p`，等于 pitch 取反）
2. **FOV 是横向 FOV**（103°）；纵向 = `2*atan(tan(hfov/2) * H/W)` = 70.5°
3. **视口** 16:9，按客户区高度铺满：`H = 768`，`W = 768*16/9 = 1365.33`，
   水平居中裁切：`ox = (1024 - 1365.33)/2 = -170.67`，`oy = 0`
4. **Pawn+0x180 的 z 是胶囊体中心**：头顶 ≈ +90，脚底 ≈ -90（不是 0 / +180）
5. 角色宽 ≈ 身高 × 0.32（bbox 144 px / 高度 450 px）

验证：`head (+90)` 投影到客户区 (450, 384)，实测顶部 (453, 386) ✔
（旧模型 head 打了 +180，且 pitch 反号，所以偏）

## 3. overlay（tools\overlay_esp.py）

- tkinter `overrideredirect` + `-topmost` + `-transparentcolor "#010203"`
- 透明色键之外再设 `WS_EX_LAYERED|WS_EX_TRANSPARENT|WS_EX_TOOLWINDOW|WS_EX_NOACTIVATE` 做鼠标穿透
- **坑**：`SetWindowLongW` 后必须再调 `SetLayeredWindowAttributes(hwnd, 0x030201, 0, LWA_COLORKEY)`，
  否则整窗不可见（颜色键被冲掉）
- 每帧跟随游戏客户区 `GetClientRect/ClientToScreen` 重定位
- 画框：头/脚投影 → 以中线 ± 0.16×身高 为宽
- 数据：LocalPlayer+0x30 → PC → +0x688 MGR / +0x668 Pawn；`Level+0xA0`（注意：本次会话读到 174~184 个，早期 177 个）
  里按 class == Pawn class 过滤

实测截图（`logs\overlay_test11.png`）：绿框正好框住自己的角色（bbbox x 377..523 vs 实测 381..525；顶部 383 vs 386）。

## 4. 当前状态

- 截这张图时画面显示「本次训练已结束！」→ 只有 5 个残留 Pawn，无法验证敌人框
- 下次进训练场：直接用 overlay（`python tools\overlay_esp.py --lp <LocalPlayer>`）看红框是否贴合敌人
- 仍未做：敌我/假人判定字段（TeamID 只对有 PlayerState 的有效）
