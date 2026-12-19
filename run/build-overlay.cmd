@echo off
chcp 65001 >nul
cd /d "%~dp0.."
call esp\build.cmd
pause
