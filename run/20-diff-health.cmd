@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\diff_fields.py health --scan --actors 30
pause
