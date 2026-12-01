@echo off
setlocal
cd /d "%~dp0"
python -m fortress.network --home .fortress-dashboard-v12 wallet demo_receiver >nul 2>nul
for /f "delims=" %%A in ('python -c "from fortress.storage import load;from pathlib import Path;print(load(Path('.fortress-dashboard-v12')/'wallets'/'demo_receiver.json')['address'])"') do set "TO_ADDR=%%A"
if not defined TO_ADDR goto failed
python -m fortress.network --home .fortress-dashboard-v12 send --from-wallet faucet --to %TO_ADDR% --amount 5
if errorlevel 1 goto failed
echo Explorer: http://127.0.0.1:8765
pause
exit /b 0
:failed
echo Failed to send test transaction. Start Control Center first.
pause
exit /b 1
