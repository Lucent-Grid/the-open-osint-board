@echo off
setlocal
:: Builds TOOB.exe from the source in this folder. Needs Python 3.9+ on Windows.
cd /d "%~dp0"
set "PY=python"
py -3 --version >nul 2>&1 && set "PY=py -3"
%PY% -m venv build\venv || (echo [!] Python not found. & pause & exit /b 1)
build\venv\Scripts\python -m pip install -q --disable-pip-version-check -r backend\requirements.txt -r packaging\requirements.txt || (echo [!] Install failed. & pause & exit /b 1)
build\venv\Scripts\python -m PyInstaller --noconfirm --distpath . --workpath build\work packaging\toob.spec || (echo [!] Build failed. Is TOOB.exe still running? & pause & exit /b 1)
echo.
echo [OK] TOOB.exe is ready in this folder.
pause
