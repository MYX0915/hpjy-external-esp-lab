@echo off
chcp 65001 >nul
cd /d "%~dp0.."
start "probe" python tools\esp_probe.py --hz 30 --range 400 --bones
timeout /t 2 >nul
start "overlay" esp\overlay.exe
