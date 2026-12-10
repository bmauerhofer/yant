@echo off
REM YANT - start the web UI. Switch and credentials are entered in the browser.
cd /d "%~dp0"
python -m switchtopo serve
pause
