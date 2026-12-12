@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo Setting up the Windows environment ...
    call "%~dp0setup.cmd"
    if errorlevel 1 exit /b 1
)
"%PY%" -c "import importlib.util as u, sys; sys.exit(any(u.find_spec(m) is None for m in ('pyimg4', 'usb', 'pymobiledevice3', 'serial')))" >nul 2>&1
if errorlevel 1 (
    echo Installing missing Python packages ...
    call "%~dp0setup.cmd"
    if errorlevel 1 exit /b 1
)

if not "%~1"=="" (
    "%PY%" dualboot.py %*
    exit /b %errorlevel%
)

"%PY%" dualboot.py boot
exit /b %errorlevel%
