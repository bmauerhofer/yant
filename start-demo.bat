@echo off
REM YANT - start the demo with a simulated network
cd /d "%~dp0"
python -m switchtopo demo
pause
