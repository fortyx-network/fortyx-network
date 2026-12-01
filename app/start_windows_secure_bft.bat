@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.11 or newer is required.
  pause
  exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Run: python -m pip install -e .
  pause
  exit /b 1
)
if not exist ".fortress-bft-v08\network.json" (
  python -m fortress.network --home .fortress-bft-v08 init --algorithm ed25519-demo --nodes 4 --consensus bft-lab --secure-transport
  if errorlevel 1 goto fail
)
for %%N in (0 1 2 3) do (
  start "FORTRESS Secure Validator %%N" cmd /k "python -m fortress.network --home .fortress-bft-v08 serve --node %%N"
)
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8765"
python -m fortress.network --home .fortress-bft-v08 explorer --port 8765
exit /b 0
:fail
echo Failed to initialize the local BFT/mTLS network.
pause
exit /b 1
