@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python drv\retarget.py --install --build
pause
