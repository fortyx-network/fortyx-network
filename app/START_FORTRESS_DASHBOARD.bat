@echo off
setlocal
cd /d "%~dp0"
title FORTRESS L1 Control Center
where python >nul 2>nul
if errorlevel 1 (
 echo [ERROR] Python 3.11 or newer is required.
 echo Download Python and then run: python -m pip install -e .
 pause
 exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
 echo [SETUP] Installing FORTRESS dependencies...
 python -m pip install -e .
 if errorlevel 1 goto failed
)
python -m fortress.launcher
if errorlevel 1 goto failed
exit /b 0
:failed
echo.
echo Startup failed. Check the message above and .fortress-dashboard-v19\dashboard_logs.
pause
exit /b 1
