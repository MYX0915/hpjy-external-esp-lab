@echo off
chcp 65001 >nul
cd /d "%~dp0.."
echo [1/2] regenerate + build driver with gen+1
python drv\hotswap.py --build
if errorlevel 1 goto end
echo.
echo [2/2] after loading, verify ownership:
echo   python tools\drv_state.py --gen-check
:end
pause
