@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\drv_state.py --gen-check
pause
