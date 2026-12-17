@echo off
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_cap_16dec.ps1"
