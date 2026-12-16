@echo off
setlocal
REM YANT - start on Windows.
REM   start.bat              start the web UI (switch and credentials are entered in the browser)
REM   start.bat demo         demo with a simulated network
REM   start.bat <command>    any other command, e.g. start.bat discover --quick
REM On first start a Python virtual environment (.venv) is created in the project folder and netmiko/pyyaml are
REM installed into it. The system Python is left unchanged.
cd /d "%~dp0"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=serve"

REM ---- look for Python 3.9 or newer (py launcher, then python / python3 on the PATH)
set "PY="
for %%c in ("py -3" "python" "python3") do (
    if not defined PY (
        %%~c -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1 && set "PY=%%~c"
    )
)
if not defined PY goto nopython

REM ---- create the virtual environment
set "VPY=.venv\Scripts\python.exe"
if exist "%VPY%" goto deps
echo Creating Python virtual environment (.venv) ...
if not exist .venv mkdir .venv
REM Dropbox / OneDrive: do not sync the thousands of files of the environment (NTFS stream, no effect elsewhere)
(echo 1)>".venv:com.dropbox.ignored" 2>nul
%PY% -m venv .venv
if exist "%VPY%" goto deps
rmdir /s /q .venv 2>nul
echo.
echo The virtual environment could not be created with %PY%.
echo Reinstall Python from https://www.python.org/downloads/ and start start.bat again.
goto fail

REM ---- dependencies: the demo needs only pyyaml, real scans need netmiko
:deps
set "NEED=import yaml, netmiko"
if /i "%MODE%"=="demo" set "NEED=import yaml"
"%VPY%" -c "%NEED%" >nul 2>&1 && goto run
echo Installing dependencies (netmiko, pyyaml) - once, about 1 minute ...
"%VPY%" -m pip install --disable-pip-version-check -q -r requirements.txt && goto run
echo.
echo Installation failed. Check the internet connection or the proxy, e.g. in a command prompt:
echo   set HTTPS_PROXY=http://proxy.company.local:8080
echo   start.bat
goto fail

:run
if "%~1"=="" ("%VPY%" -m switchtopo serve) else ("%VPY%" -m switchtopo %*)
if errorlevel 1 goto fail
exit /b 0

:nopython
echo Python 3.9 or newer was not found.
echo   Download: https://www.python.org/downloads/  (tick "Add python.exe to PATH" during setup)
echo   or in a command prompt:  winget install Python.Python.3.12
echo Then start start.bat again.

:fail
echo.
pause
exit /b 1
