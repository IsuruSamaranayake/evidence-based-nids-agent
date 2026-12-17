@echo off
rem Validator v2 re-scoring + LLM judges on QA-4B (see run_v2_rescore_and_judgeB.ps1).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_v2_rescore_and_judgeB.ps1"
