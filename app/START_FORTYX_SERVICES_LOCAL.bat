@echo off
setlocal
cd /d "%~dp0"
echo FORTYX v1.3 RESEARCH-ONLY local web transfer and faucet.
echo WARNING: Never publicly expose this service or send real assets.
python -m fortress.launcher --home .fortyx-fyx-v13-devnet --fyx-profile --enable-devnet-services --enable-faucet %*
if errorlevel 1 pause
