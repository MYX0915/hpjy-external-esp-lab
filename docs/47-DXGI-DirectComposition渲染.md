# 47 · DXGI + DirectComposition 透明 overlay（`tools/overlay_dx.py`）

> 2026-12-19。方案 2：外部 DXGI flip-model 交换链 + DirectComposition 透明窗口 + Pillow 绘制。
> 保留原 GDI 版 `overlay_gdi.py` 作为对照。

---

## 0. 为什么换掉 GDI

GDI 版是 `CreateDIBSection` + `UpdateLayeredWindow(ULKW_COLORKEY)` 的全屏分层窗口。
实测在 30fps 下：

- overlay 进程 CPU **40.2%**（`--fps 30`）
- 每帧 `rd≈9~14ms`（数据读取）、`ren≈6~24ms`（整屏 clear + 绘制）、`present≈3~4ms`
- 游戏内显示 90~110fps，但**手感卡顿**——关闭 overlay 恢复正常

原因：
1. 进程 CPU 抢占游戏线程时间片
2. GDI 分层窗口每帧把整张全屏 DIB 交给 DWM 颜色键合成；
   游戏可能从 DirectFlip 被挤到 DWM 合成路径（帧数高但帧 paced 差）
3. GDI 版 30fps 的 UI 刷新和游戏 90+ fps 不同步

> `--fps 20` + 无目标跳帧后 CPU 降到 19.3%，基本不卡；
> DXGI 版目标是进一步把合成成本降下来。

---

## 1. 总体结构

```
reader 线程                     主线程（渲染/呈现）
esp.frame() ──▶ queue ──▶ 取快照 → _any_drawable 判断
   (driver 读)                     └ 有货：PIL 画 RGBA 图 → convert("RGBa") → UpdateSubresource → swapchain.Present
   relocate (换局)                     └ 无货且上次已空：跳过整帧
```

窗口 & 设备初始化（一次性）：

```
RegisterClassExW("DxEspOverlay") → CreateWindowExW(exstyle, ..., WS_POPUP|WS_VISIBLE)
D3D11CreateDevice → ID3D11Device / ID3D11DeviceContext
  QI(IDXGIDevice) → GetAdapter → GetParent(IDXGIFactory2)
    CreateSwapChainForComposition(desc1)  → IDXGISwapChain1
DCompositionCreateDevice(dxgiDevice, IID_IDCompositionDevice)
  → CreateTargetForHwnd(hwnd, topmost=1)
  → CreateVisual → visual.SetContent(swapchain)
  → target.SetRoot(visual) → device.Commit()
```

---

## 2. 窗口样式与穿透（有坑）

```python
ex = 0x00200000 | 0x80000 | 0x8 | 0x20 | 0x80 | 0x08000000
#     NOREDIRECTIONBITMAP | LAYERED | TOPMOST | TRANSPARENT | TOOLWINDOW | NOACTIVATE
style = 0x90000000            # WS_POPUP | WS_VISIBLE
```

### 2.1 HTTRANSPARENT 不够（跨进程无效）

一开始我们只处理 `WM_NCHITTEST` 返回 `-1`(HTTRANSPARENT) + `WS_EX_TRANSPARENT`。
实测症状：**点击游戏后没有进入"游戏模式"、鼠标不隐藏**——点击被 overlay 拦了。

原因：`HTTRANSPARENT` 只对**同一线程**的窗口有效；游戏在另一个进程，事件不会落到游戏。

### 2.2 正确做法：`WS_EX_LAYERED | WS_EX_TRANSPARENT`

加了 `WS_EX_LAYERED`（0x80000）后：
- 这属于 Windows 分层窗口的经典穿透组合（LAYERED + TRANSPARENT），跨进程 OK
- 实测（`tools/test_click2.py`）**只加样式、不调 `SetLayeredWindowAttributes`** 时，
  DComp 内容仍正常显示（红块像素还在）
- 调 `SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA)`（alpha 0）→ 内容消失（像素变背景色）
- 调 colorkey 模式（`SetLayeredWindowAttributes(hwnd, 0x000001, 0, LWA_COLORKEY)`）→ 内容又显示

**结论：窗口必须带 `WS_EX_LAYERED`，但绝不能调 `SetLayeredWindowAttributes` alpha=0。**
`WM_NCHITTEST -> HTTRANSPARENT` 可以保留（无害），但真正生效的是 LAYERED|TRANSPARENT。

### 2.3 消息泵

`WM_NCHITTEST` 要生效需要线程在取消息，主循环每轮 `PeekMessageW/DispatchMessageW`：

```python
while user32.PeekMessageW(byref(msg), None, 0, 0, 1):
    user32.TranslateMessage(byref(msg))
    user32.DispatchMessageW(byref(msg))
```

WNDPROC：`WM_NCHITTEST(0x84)` → `-1`，`WM_ERASEBKGND(0x14)` → `1`，其余 `DefWindowProcW`。

---

## 3. 交换链与 DComp（ctypes COM 细节）

所有 COM 调用靠手算 vtable 索引（`_com(ptr, idx, restype, *argtypes)`）：

| 接口 | 方法 | 索引 |
|---|---|---|
| IUnknown | QueryInterface | 0 |
| IDXGIObject | GetParent | 6 |
| IDXGIDevice | GetAdapter | 7 |
| IDXGIFactory2 | CreateSwapChainForComposition | 24 |
| IDXGIAdapter | (继承 IDXGIObject) GetParent | 6 |
| IDXGISwapChain | Present | 8 |
| IDXGISwapChain | GetBuffer | 9 |
| ID3D11DeviceContext | UpdateSubresource | 48 |
| IDCompositionDevice | Commit | 3 |
| IDCompositionDevice | CreateTargetForHwnd | 6 |
| IDCompositionDevice | CreateVisual | 7 |
| IDCompositionTarget | SetRoot | 3 |
| IDCompositionVisual | SetContent | 15 |
| IUnknown | Release | 2 |

> IDXGIFactory2 的方法顺序（Wine `dxgi1_2.idl` 与 Windows SDK 一致）：
> IsWindowedStereoEnabled(14), CreateSwapChainForHwnd(15), CreateSwapChainForCoreWindow(16),
> GetSharedResourceAdapterLuid(17), RegisterStereoStatusWindow(18), RegisterStereoStatusEvent(19),
> UnregisterStereoStatus(20), RegisterOcclusionStatusWindow(21), RegisterOcclusionStatusEvent(22),
> UnregisterOcclusionStatus(23), **CreateSwapChainForComposition(24)**。
>
> ID3D11DeviceContext 的 vtable 从 `ID3D11DeviceChild` 之后算起：
> 7 VSSetConstantBuffers … 43 RSSetState, 44 RSSetViewports, 45 RSSetScissorRects,
> 46 CopySubresourceRegion, 47 CopyResource, **48 UpdateSubresource**, …

### 3.1 关键 GUID

```python
IID_ID3D11Texture2D        = 6f15aaf2-d208-4e89-9ab4-489535d34f9c
IID_IDXGIDevice            = 54ec77fa-1377-44e6-8c32-88fd5f44c84c
IID_IDXGIFactory2          = 50c83a1c-e072-4c48-87b0-3630fa36a6d0
IID_IDCompositionDevice    = c37ea93a-e7aa-450d-b16f-9746cb0407f3
```

### 3.2 交换链描述 `DXGI_SWAP_CHAIN_DESC1`

```c
Width=W; Height=H;
Format      = 28   // DXGI_FORMAT_R8G8B8A8_UNORM  (PIL 的 RGBa 按 RGBA 顺序)
Stereo      = 0
SampleDesc  = {1, 0}
BufferUsage = 0x20 // DXGI_USAGE_RENDER_TARGET_OUTPUT
BufferCount = 2
Scaling     = 0    // DXGI_SCALING_STRETCH
SwapEffect  = 4    // DXGI_SWAP_EFFECT_FLIP_DISCARD
AlphaMode   = 1    // DXGI_ALPHA_MODE_PREMULTIPLIED
Flags       = 0
```

`D3D11CreateDevice(None, D3D_DRIVER_TYPE_HARDWARE=1, None, 0, None, 0, 7, …)`
（SDKVersion 必须是 7）。

### 3.3 每帧呈现

```
swapchain->GetBuffer(0, IID_ID3D11Texture2D, &tex)      # vtable 9
ctx->UpdateSubresource(tex, 0, NULL, data, w*4, 0)      # vtable 48；data = PIL RGBa 字节
tex->Release()                                          # vtable 2
swapchain->Present(0, 0)                                # vtable 8；sync interval 用 0 不阻塞
```

- 每次 Present 前重新 `GetBuffer(0)`（flip model：Present 后应释放旧缓冲引用）。
- 尺寸变化（游戏窗口 resize）→ `dx.ensure(w,h)` 重建 swapchain 并 `SetContent` + `Commit`。
- 窗口位置尺寸每帧由 `game_client_origin()`（`FindWindowW(GAME_TITLE)` →
  `ClientToScreen` + `GetClientRect`）给出；变化时 `SetWindowPos(hwnd, None, x,y,w,h, 0x14)`
  （`SWP_NOZORDER|SWP_NOACTIVATE`）。

---

## 4. 绘制：Pillow → 预乘 RGBA 缓冲区

`Renderer` 类（`overlay_dx.py`）实现与 GDI 版 `Gdi` 同名方法：
`clear / pset / ln / circle / fillrect / framerect / text / polyline / polygon`。

- 图像：`PIL.Image.new("RGBA", (cw, ch), (0,0,0,0))`（全透明底）
- 字体：`ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", size)`
  （Pillow 11.2.1）
- 文字锚点：`"mm"`（居中，对应原 GDI 的 anchor='c'）/ `"lm"`（左中，对应 'w'）
- 颜色：原 GDI 颜色是 COLORREF 整数 `r | g<<8 | b<<16`，转成 `(r,g,b,255)`
- 呈现前 `img.convert("RGBa").tobytes()` —— **Pillow 的 `RGBa` 就是 premultiplied RGBA**，
  正好匹配 swapchain 的 PREMULTIPLIED alpha

渲染内容（与 GDI 版一致）：
- 屏幕中央圆环（r=180，灰） + 准星到敌人头部的射线
- 屏幕内：括号框（4 角 3 段折线，线宽 2）+ 四边中点刻度 + 顶部距离 "`%dm`"+ HP 条 +
  HP 数字 "HP-xx"（橙/黄/红按比例）+ 白色骨骼 polyline
- 屏幕外：环形方位箭头（polygon 三角）+ 距离 "`%d米`"
- 过滤：自己、队友（team 相同）、`dying` 用橙色、`dist_m > 300` 跳过

> 载具中坐标的坑见 48 号文档：`p`（位置）优先用 mesh 组件的实时世界平移。

---

## 5. 主循环

```python
while True:
    处理 PeekMessage
    g = game_client_origin()
    if g 变化: dx.ensure(g[2], g[3]); RND.ensure(g[2], g[3]); SetWindowPos(...)
    snap = q.get_nowait()（只取最新一帧）
    if snap is not None and fr and geom:
        if args.aim: _aim_step(fr, geom)
        if not _any_drawable(fr) and state["blank"]:
            continue                         # 什么都不画时跳过整帧
        render(fr, geom)                     # PIL 画
        dx.present(RND.img)                  # UpdateSubresource + Present
        state["blank"] = not has
    time.sleep(0.001)
```

- `--fps` 默认 **20**（reader 线程按 `1/fps` 节流，之前是满速循环）
- `--debug` 每秒打印 `fps=... ren=... pre=... rd=... n=... vis=...`
- 进程优先级：`SetPriorityClass(GetCurrentProcess(), 0x4000)`（BELOW_NORMAL）
- `--auto` 启动时阻塞 `relocate(esp)` 直到成功；reader 里 `fr is None` 时 3 秒冷却重新 relocate

---

## 6. 踩坑汇总

| 问题 | 现象 | 修复 |
|---|---|---|
| 开局加载瞬间投影出 NaN | `gd.polyline` 崩 `ValueError: cannot convert float NaN to integer`，进程退出 | `project()` 非有限值返回 None；`polyline` 过滤非有限点；主循环 `render` 包 try/except，单帧错误不再退出整个进程 |
| `WS_EX_TRANSPARENT` 单独用不穿透 | 点击游戏后不进"游戏模式"，鼠标不隐藏 | 加 `WS_EX_LAYERED`（不设 alpha） |
| `SetLayeredWindowAttributes(alpha=0)` | DComp 内容消失 | 不要调；只保留 LAYERED 样式 |
| 交换链 Create 失败/返回非 0 | 缺 IID/索引错误 | 按 §3 表查 vtable 索引；每个 HRESULT 都要检查，打印 0x%08X |
| 游戏窗口尺寸变化 | swapchain 尺寸不匹配 | `dx.ensure(w,h)` 重建 + `SetContent` + `Commit` |

---

## 7. 性能对比（实测）

| 项目 | GDI 版 `--fps 30` | GDI 版 `--fps 20` + 空帧跳过 | DX 版 |
|---|---|---|---|
| overlay 进程 CPU | 40.2% | 19.3% | 待测 |
| 单帧呈现 | UpdateLayeredWindow 全屏 DIB → DWM | 同左 | flip-model swapchain + DComp（GPU 合成） |
| 穿透 | 原生（LAYERED+TRANSPARENT） | 同左 | LAYERED+TRANSPARENT（需加样式） |

（DX 版 CPU 占用下次实测后补进本表。）

---

## 8. 启动

```powershell
python -u tools\overlay_dx.py --auto --fps 20 --debug
# 带自瞄调试：
python -u tools\overlay_dx.py --auto --fps 30 --aim --aim-key 0 --debug
```

依赖：Python + Pillow（`PIL`）、驱动 gen ≥ 92（`findq` + 安全读）、
`logs\class_cache.json`（类地址缓存，见 46）。
