@echo off
rem Set D: typical-traffic check (see run_setD.ps1, notes/part4_setD_plan.md).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_setD.ps1"
