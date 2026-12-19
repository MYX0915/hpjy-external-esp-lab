@echo off
chcp 65001 >nul
cd /d "%~dp0.."
python tools\mkfeed_demo.py
esp\overlay.exe --feed %ProgramData%\sc_feed_demo.bin --render --debug --shot esp\demo_feed.bmp
echo wrote esp\demo_feed.bmp
pause
