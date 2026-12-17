@echo off
rem Resume the Ministral stages and retry Mistral 7B (see run_resume_mistral.ps1).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_resume_mistral.ps1"
