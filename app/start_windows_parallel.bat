@echo off
setlocal
cd /d "%~dp0"
set FORTRESS_EXEC_BACKEND=auto
set FORTRESS_EXEC_WORKERS=4
echo FORTRESS v0.3 auto parallel execution, 4 workers
call start_windows_network.bat
