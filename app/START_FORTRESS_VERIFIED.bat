@echo off
rem Local debug-only mode. Full serial replay makes execution slower.
set "FORTRESS_EXEC_BACKEND=smart-verified"
call "%~dp0START_FORTRESS_DASHBOARD.bat"
