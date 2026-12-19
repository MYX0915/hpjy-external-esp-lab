# 43 · 内部 DXGI Present Hook + ImGui 尝试（被加载拦截）

> 2026-12-15。路线：内部注入 DLL，hook IDXGISwapChain::Present，用 ImGui D3D11 后端画。

## 构建

- 源码：`test-game\inject-kit\esp-dll\esp_hpjy.cpp`
  - 复用 `esp.cpp` 的 Present hook 方式：建 dummy swapchain → 取 vtable → 改 vt[8] → `hkPresent`
  - 首次 Present 时 `ImGui_ImplWin32_Init(hwnd)` + `ImGui_ImplDX11_Init(dev, ctx)`，字体 msyh.ttc（中文）
  - 每帧 `GetBackgroundDrawList()` 画：圆环/箭头/距离、括号框、射线、HP/ARM 条、白骨骼、倒地橙
  - 数据：in-process 直接解引用（LP 0x57B1A280 → PC → pawn/mgr → Level+0xA0 数组 → pawn 字段/骨骼），SEH 保护
  - 偏移与 `tools/overlay_esp.py` 完全一致；`__try/__except` 包住 collect
- 构建：`test-game\inject-kit\build-esp-hpjy.cmd` → `bin\esp_hpjy.dll`（611KB，ImGui 1.92.9）
- 依赖：d3d11/dxgi/USER32/KERNEL32/SHELL32/IMM32/D3DCOMPILER_47

## 注入尝试

用 `inject-dll.ps1` / 驱动 `injlla`（RtlCreateUserThread(StartAddress=LoadLibraryA, StartParameter=路径)）：

| 测试 | 结果 |
|---|---|
| 注入系统 `mpr.dll` | ✅ `exit=0x84E60000`（HMODULE），模块表出现 → 注入原语没问题 |
| 注入 `esp_hpjy.dll` | ❌ `exit=0x0` / `0xFFFFFFFF`，模块表没有，文件没被锁 |
| 注入最小 `probe.dll`（只 DllMain 写文件） | ❌ 同样失败（本地用 ctypes 加载正常） |

CE 侧问题：`ACE-PBC-Game64.dll` 已加载，游戏进程会拦截未知 DLL 的 LoadLibrary。

## 结论 / 下一步

LoadLibrary 路线被 ACE 挡住，要做内部 Present Hook 需要换成不经过 `LdrLoadDll` 的加载方式，例如：
- 驱动侧实现手动映射（手写 PE loader：分配、section 拷贝、重定位、解析导入、调 DllMain）
- 或者利用游戏已有的合法模块/线程做回调（更复杂）

当前外部 GDI overlay 保留可用（`tools/overlay_gdi.py`）。
