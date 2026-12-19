@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\diff_fields.py team
pause
