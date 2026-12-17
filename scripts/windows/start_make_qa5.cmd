@echo off
rem Builds the QA-5 blind audit sheet (set C, v11 vs v12) on this computer. Read-only on results; writes results\qa\claim_audit_C_*.
cd /d "%~dp0..\.."
call C:\venvs\nids\Scripts\activate.bat
python src\qa\make_claim_audit_C.py
echo.
echo Done. You can close this window.
pause
