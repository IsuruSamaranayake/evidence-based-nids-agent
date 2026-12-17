@echo off
rem Reordered night session: Qwen stages on the GPU first, model downloads in parallel (see run_dev7_reordered.ps1).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_dev7_reordered.ps1"
