# Reproducibility demo (src/qa/rerun_demo.py): re-validation and re-run of 3 stored investigations.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\qa\rerun_demo_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
Say "===== $(Get-Date -Format s)  rerun demo start ====="
Invoke-Expression "python src\qa\rerun_demo.py 2>&1" | ForEach-Object { Say ("$_") }
Say "===== $(Get-Date -Format s)  rerun demo finished ====="
