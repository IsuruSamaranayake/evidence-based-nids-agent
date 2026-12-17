# Read-only integrity checks after the v13 runs (third project audit, 16 Dec 2026).
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "results\qa\check_anchored_log.txt"
"start $(Get-Date -Format s)" | Tee-Object -FilePath $log
python src\qa\check_anchored.py 2>&1 | Tee-Object -FilePath $log -Append
"check_anchored exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
python src\qa\trace_audit.py 2>&1 | Select-Object -First 30 | Tee-Object -FilePath $log -Append
"trace_audit exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
python src\qa\run_qa.py 2>&1 | Select-Object -Last 25 | Tee-Object -FilePath $log -Append
"run_qa exit $LASTEXITCODE" | Tee-Object -FilePath $log -Append
"end $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
