@echo off
setlocal
cd /d "%~dp0"
set FORTRESS_EXEC_BACKEND=auto
set FORTRESS_EXEC_WORKERS=4
echo FORTRESS v0.3 quantum-resistant parallel mode
call start_windows_pq.bat
