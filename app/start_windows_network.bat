@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python not found. Install Python 3.11+ and check PATH.
  pause
  exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Install dependencies first: python -m pip install -e .
  pause
  exit /b 1
)
if not exist ".fortress-network\network.json" (
  python -m fortress.network --home .fortress-network init --algorithm ed25519-demo --nodes 4
  if errorlevel 1 goto fail
)
for %%N in (0 1 2 3) do (
  start "FORTRESS Validator %%N" cmd /k "python -m fortress.network --home .fortress-network serve --node %%N"
)
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8765"
python -m fortress.network --home .fortress-network explorer --port 8765
exit /b 0
:fail
echo Failed to initialize FORTRESS devnet.
pause
exit /b 1
