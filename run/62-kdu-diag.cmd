@echo off
chcp 65001 >nul
cd /d "%~dp0.."
bin\kdu\kdu.exe -diag
pause
