@echo off
rem Overnight chain: v2 re-scoring + judges on QA-4B, Qwen3-0.6B size test, Qwen3-4B set D, rerun demo.
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_overnight_chain.ps1"
