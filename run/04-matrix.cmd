@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\discover.py matrix --w 1920 --h 1080
pause
