@echo off
chcp 65001 >nul
cd /d "%~dp0.."
esp\overlay.exe --shot esp\demo.bmp
echo demo.bmp written
pause
