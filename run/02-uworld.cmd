@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\discover.py uworld --budget 400
pause
