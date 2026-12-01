@echo off
set "PYTHONPATH=%~dp0..\src;%PYTHONPATH%"
py -3 -m forte_lang %*
