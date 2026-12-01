@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.11+ is required.
  pause
  exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Installing Python dependencies...
  python -m pip install -e .
  if errorlevel 1 goto failed
)
python scripts\test_agent_network_v190.py
if errorlevel 1 goto failed
echo.
echo [PASS] AI agent multi-node smoke completed.
pause
exit /b 0
:failed
echo.
echo [FAILED] Check error output above. No real assets should be used.
pause
exit /b 1
