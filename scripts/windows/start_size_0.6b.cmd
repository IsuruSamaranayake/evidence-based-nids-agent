@echo off
rem Size test Qwen3-0.6B (see run_size_0.6b.ps1, notes/part4_size_test_plan.md).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_size_0.6b.ps1"
