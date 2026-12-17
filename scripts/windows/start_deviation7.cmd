@echo off
rem Double-click to start: waits for set B, then runs the Deviation 7 experiments (see run_after_setB.ps1).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_after_setB.ps1"
