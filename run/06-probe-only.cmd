@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\esp_probe.py --hz 10 --range 400
pause
