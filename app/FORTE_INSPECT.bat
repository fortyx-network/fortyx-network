@echo off
cd /d "%~dp0"
python -m fortress.forte_tools bytecode examples\forte_borrow_v130.forte
pause
