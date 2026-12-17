@echo off
rem Local LLM judge for QA-4 (see run_llm_judge.ps1, notes/qa_llm_judge_plan.md).
cd /d "%~dp0..\.."
powershell -NoExit -ExecutionPolicy Bypass -File "%~dp0run_llm_judge.ps1"
