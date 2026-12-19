@echo off
chcp 65001 >nul
cd /d "%~dp0.."
echo waiting for handover (3 markers + gen match + readonly ack)...
python tools\wait_handover.py --timeout 25
if errorlevel 1 (
  echo.
  echo [hint] ????? gen^<=36^????????????????
  pause
  exit /b 1
)
echo.
echo handover OK - launching probe + overlay
start "probe" python tools\esp_probe.py --hz 30 --range 400
timeout /t 2 >nul
start "overlay" esp\overlay.exe
pause
