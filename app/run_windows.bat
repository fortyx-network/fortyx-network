@echo off
setlocal
cd /d "%~dp0"
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Please run: python -m pip install -e .
  pause
  exit /b 1
)
if not exist ".fortress-demo\chain.json" (
 python -m fortress --home .fortress-demo init
 if errorlevel 1 goto failed
)
python -m fortress --home .fortress-demo verify
python -m fortress --home .fortress-demo explorer --port 8765
exit /b 0
:failed
echo Python 3.11+ is required; or data directory is invalid.
pause
exit /b 1
