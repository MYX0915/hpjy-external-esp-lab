@echo off
chcp 65001 >nul
cd /d "%~dp0.."
rem KDU mapping with optional provider: 63-kdu-map.cmd [providerId]
if "%~1"=="" (
  powershell -NoProfile -ExecutionPolicy Bypass -File run\50-load-driver.ps1 -Tool kdu
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File run\50-load-driver.ps1 -Tool kdu -Provider %~1
)
pause
