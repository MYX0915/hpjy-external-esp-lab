# 42 · 原生 GDI overlay（UpdateLayeredWindow）+ Tk 池化

> 2026-12-15。承接 docs\40 / 41。

## 1. Tk 侧已做的池化 + 双线程

- 预创建 24 slot 图元；`box` 12 线 → 4 个 L 折线 + 4 刻度（tag `bx<i>` 一次 itemconfigure）
- 不再 `delete all`：改用 `vis` 集合跟踪可见 slot，只对变更的 slot `itemconfigure("s<i>", state=...)`
- 后台 reader 线程 + `queue(maxsize=1)`；主线程 `after(1)` / `after_idle` 拉最新帧
- 实测（vis=6~10）：ren 13–34ms，idl 13–61ms，tick 47–75ms → 只有 ~14–20Hz
  → **Tk 的 canvas 重绘本身是硬瓶颈**，已经压不下去了

## 2. 新方案：`tools/overlay_gdi.py`（原生 GDI，绕开 Tk）

- 窗口：`CreateWindowExW` + `WS_EX_LAYERED|TRANSPARENT|TOOLWINDOW|NOACTIVATE|TOPMOST`
- 表面：`CreateDIBSection` 32bpp top-down 1024×768 + `CreateCompatibleDC`
- 每帧：`FillRect(keycolor)` 清屏 → GDI 画（缓存 pen/brush/font，批量 polyline）→
  `UpdateLayeredWindow(..., crKey, ULW_COLORKEY)` 一次性提交
- 复用 `overlay_esp.Esp`（读取/解析）和后台 reader 线程 + `queue(maxsize=1)`
- 绘制内容与 Tk 版一致：圆环+十字、屏幕外箭头/米数、屏幕内括号框/射线/距离/HP/ARM/白骨骼、倒地橙色
- 无 Tk 消息循环；主线程 `while True` 轮询队列并渲染，`time.sleep(0.001)`

### 实测（vis=6，n=8）

| 项 | 值 |
|---|---|
| render（clr + draw） | 13–23 ms（clr 2–4ms，draw 13–23ms） |
| present（UpdateLayeredWindow） | 2–5 ms |
| rd（后台） | 7–20 ms（偶发 60–84ms） |
| fps（消费帧数） | 24–33 |
| vis≤1 时 fps | 59–115 |

- 首帧 `esp.frame()` 可能 5–6 秒（refresh 全量读），之后正常
- 截图 `logs/gdi_overlay3.png` 已目视确认：框、血甲、白骨骼、射线、圆环箭头都在

## 3. 运行方式

```
python tools\overlay_gdi.py --lp 0x57B1A280 --debug
```
Tk 版 `overlay_esp.py` 保留作对照；两者不能同时跑（驱动单客户端互斥）。
