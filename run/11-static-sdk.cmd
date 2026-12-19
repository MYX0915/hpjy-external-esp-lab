@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\static_sdk.py
pause
