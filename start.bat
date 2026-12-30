@echo off
setlocal
title The Open OSINT Board
:: Runs TOOB from source. Most people should use TOOB.exe instead.
cd /d "%~dp0"
if not exist backend\server.py (echo [!] backend\server.py not found. & pause & exit /b 1)

set "PY="
py -3 -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 && set "PY=python"
if not defined PY (
    echo [!] Python 3.9 or newer not found. Install it from https://www.python.org/downloads/
    echo     and tick "Add Python to PATH", or run TOOB.exe, which needs no Python.
    pause & exit /b 1
)
echo [*] Checking dependencies...
%PY% -m pip install -q --disable-pip-version-check -r backend\requirements.txt
if errorlevel 1 (echo [!] Dependency install failed. & pause & exit /b 1)
%PY% backend\server.py --open-browser %*
pause
