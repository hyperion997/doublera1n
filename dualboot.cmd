@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo First run: setting up the Windows environment ...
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

:menu
cls
echo.
echo   doublera1n
echo   ===================
echo.
echo    1  Boot 2nd Data               (phone in pwned DFU)
echo    2  SSH into 2nd Data
echo    3  Re-apply fixes              (2nd Data running)
echo    4  Status
echo    5  Doctor                      (check this PC)
echo    6  Select iOS version
echo    7  Pre-check the selected build
echo    8  iOS versions
echo    9  2nd iOS ...                 (developing: boot/provision/remove/status)
echo    I  Install / update 2nd Data  (installs or keeps DataB)
echo    R  Remove 2nd Data             (phone in pwned DFU)
echo    B  Rebuild 2nd Data artifacts
echo    T  Retry the chain             (no re-pwn unless needed)
echo    A  Audit the chain on disk     (no phone: tags, digests, iBSS.raw)
echo    P  Fetch boot components       (same-build chain arm, selected iOS)
echo    0  Quit
echo.
echo    Install/remove/rebuild use native APFS and sign the patched daemons
echo    here. OSB_DAEMONS=<dir>\build\daemons reuses a daemon set instead.
echo.
choice /c 1234567890IRBTAP /n /m "   Choose: "
if errorlevel 16 goto parts
if errorlevel 15 goto audit
if errorlevel 14 goto retry
if errorlevel 13 goto rebuild
if errorlevel 12 goto remove
if errorlevel 11 goto install
if errorlevel 10 goto quit
if errorlevel 9 goto os2
if errorlevel 8 goto versions
if errorlevel 7 goto precheck
if errorlevel 6 goto select
if errorlevel 5 goto doctor
if errorlevel 4 goto status
if errorlevel 3 goto provision
if errorlevel 2 goto ssh
if errorlevel 1 goto boot
goto menu

:boot
call :run boot
goto menu

:ssh
cls
"%PY%" dualboot.py ssh
echo.
echo   Press any key to return to the menu ...
pause >nul
goto menu

:install
call :run install
goto menu

:remove
call :run remove
goto menu

:rebuild
call :run rebuild
goto menu

:retry
call :run retry
goto menu

:audit
call :run audit --all
goto menu

:parts
call :run parts
goto menu

:provision
call :run provision
goto menu

:status
call :run status
goto menu

:doctor
call :run doctor
goto menu

:versions
cls
"%PY%" dualboot.py versions
echo.
echo   Press any key to return to the menu ...
pause >nul
goto menu

:select
cls
echo   Local profiles and Apple builds:
echo.
"%PY%" dualboot.py versions
echo.
set "SEL="
set /p "SEL=  Build number, or path to an .ipsw (Enter = detect from the iPhone): "
set "SEL=%SEL:"=%"
if "%SEL%"=="" (
    call :run select --auto
    goto menu
)
if /i "%SEL:~-5%"==".ipsw" (
    call :run select --ipsw "%SEL%"
) else (
    call :run select --build "%SEL%"
)
goto menu

:precheck
call :run precheck
goto menu

:os2
cls
echo.
echo   2nd iOS - developing feature, not device-tested yet
echo   ==================================================
echo.
echo    1  Install a 2nd iOS          (2nd Data running; ~22 GB)
echo    2  Boot the 2nd iOS            (pwned DFU)
echo    3  Re-apply fixes              (2nd iOS running)
echo    4  Remove the 2nd iOS          (2nd Data must be running)
echo    5  Status
echo    6  Back
echo.
echo    Install builds and signs the patched daemons from the stock rootfs.
echo.
choice /c 123456 /n /m "   Choose: "
if errorlevel 6 goto menu
if errorlevel 5 goto os2status
if errorlevel 4 goto os2remove
if errorlevel 3 goto os2provision
if errorlevel 2 goto os2boot
if errorlevel 1 goto os2install
goto menu

:os2install
call :run os2 install
goto menu

:os2boot
call :run os2 boot
goto menu

:os2provision
call :run os2 provision
goto menu

:os2status
cls
"%PY%" dualboot.py os2 status
echo.
echo   Press any key to return to the menu ...
pause >nul
goto menu

:os2remove
cls
set "OK="
set /p "OK=  Remove the 2nd iOS? OS2System + OS2Data are deleted; stock iOS and 2nd Data are kept. [y/N]: "
if /i not "%OK%"=="y" goto menu
call :run os2 remove
goto menu

:run
"%PY%" dualboot.py %*
echo.
echo   Press any key to return to the menu ...
pause >nul
goto :eof

:quit
endlocal
exit /b 0
