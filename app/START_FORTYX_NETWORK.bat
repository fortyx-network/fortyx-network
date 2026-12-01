@echo off
setlocal
cd /d "%~dp0"
title FORTYX NETWORK - FYX 500M research devnet
where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python 3.11+ is required.
  pause
  exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo [SETUP] Installing requirements...
  python -m pip install -e .
  if errorlevel 1 goto failed
)
python -m fortress.launcher --home ".fortyx-fyx-devnet" --fyx-profile %*
if errorlevel 1 goto failed
exit /b 0
:failed
echo [ERROR] FORTYX startup failed. Check .fortyx-fyx-devnet\dashboard_logs.
pause
exit /b 1
