# Fixes after the project audit of 16 Dec 2026 (notes/project_audit_16dec.md). Read-only on existing results.
#  1. case-level audit sheet (QA-6, blind)   2. trace audit (context limit, follow-up calls)
#  3. detector split sensitivity grouped by source IP (10 seeds, about 10-15 minutes)
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "results\fixes_16dec_log.txt"
"start $(Get-Date -Format s)" | Tee-Object -FilePath $log
python src\qa\make_case_audit.py 2>&1 | Tee-Object -FilePath $log -Append
"case_audit exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
python src\qa\trace_audit.py 2>&1 | Tee-Object -FilePath $log -Append
"trace_audit exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
python -u src\split_sensitivity.py --seeds 0 1 2 3 4 5 6 7 8 9 --n-jobs 4 2>&1 | Tee-Object -FilePath $log -Append
"split_sensitivity exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
"end $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
