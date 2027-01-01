@echo off
setlocal
title HTML Audit Panel

set "SCRIPT_DIR=%~dp0"
set "PY_CMD="

where py >nul 2>&1
if %errorlevel%==0 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=py -3"
)

if not defined PY_CMD (
    where python >nul 2>&1
    if %errorlevel%==0 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
        if %errorlevel%==0 set "PY_CMD=python"
    )
)

if not defined PY_CMD (
    echo.
    echo [HTML Audit Panel] Python 3.10 or newer is required, but it was not found.
    echo.
    echo How to install Python on Windows:
    echo   Option 1 ^(PowerShell / CMD^):  winget install Python.Python.3.12
    echo   Option 2 ^(Installer^):         https://www.python.org/downloads/
    echo            Make sure to check "Add python.exe to PATH" during setup.
    echo.
    echo After installing, close and double-click start-windows.bat again.
    echo.
    pause
    exit /b 1
)

echo Starting HTML Audit Panel (127.0.0.1 only)...
echo Press Ctrl+C or close this window to stop the local dashboard.
echo.
%PY_CMD% "%SCRIPT_DIR%src\panel.py" %*
set "EXIT_CODE=%errorlevel%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo HTML Audit Panel exited with error code %EXIT_CODE%.
    pause
)

exit /b %EXIT_CODE%
