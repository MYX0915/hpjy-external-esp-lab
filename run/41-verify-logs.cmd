@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist logs mkdir logs
python tools\verify_logs.py --dir logs --w %1 --h %2
pause
