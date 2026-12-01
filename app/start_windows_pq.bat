@echo off
setlocal
cd /d "%~dp0"
where openssl >nul 2>nul
if errorlevel 1 (
 echo OpenSSL 3.5+ is required in PATH to enable ML-DSA-65.
 pause
 exit /b 1
)
if exist ".fortress-network\network.json" (
 echo Existing network found. Do not replace keys automatically.
 echo Use a new FORTRESS_HOME for PQ or back up and remove ONLY your disposable test network.
 pause
 exit /b 1
)
python -m fortress.network --home .fortress-network init --algorithm ML-DSA-65 --nodes 4
if errorlevel 1 (
 pause
 exit /b 1
)
call start_windows_network.bat
