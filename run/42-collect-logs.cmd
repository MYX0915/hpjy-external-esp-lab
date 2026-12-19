@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist logs mkdir logs
python tools\discover.py uworld --budget 400 > logs\uworld.txt 2>&1
python tools\discover.py origin > logs\origin.txt 2>&1
python tools\discover.py matrix --w %1 --h %2 > logs\matrix.txt 2>&1
echo logs written to logs\
pause
