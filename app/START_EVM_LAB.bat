@echo off
cd /d "%~dp0"
python -m fortress.evm_rpc_lab --accounts examples/evm_lab_accounts.json
pause
