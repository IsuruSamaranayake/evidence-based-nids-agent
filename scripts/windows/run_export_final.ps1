# Export a clean public copy of the project and check it for GitHub, tidy layout (17 Dec 2026, night).
# Runs in the foreground; the window stays open at the end.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "..\export_final_log.txt"   # outside the project, so it is not exported
"=== export started $(Get-Date -Format o)" | Out-File -FilePath $log -Encoding utf8
$dest = "..\evidence-based-nids-agent"
if (Test-Path $dest) { "Destination exists: $dest (export_repo.py decides whether to stop)" | Out-File -FilePath $log -Append -Encoding utf8 }
python src\export_repo.py --dest $dest --tidy 2>&1 | Out-File -FilePath $log -Append -Encoding utf8
"export exit code: $LASTEXITCODE" | Out-File -FilePath $log -Append -Encoding utf8
python src\qa\repo_size_check.py $dest $env:USERNAME $env:COMPUTERNAME 2>&1 | Out-File -FilePath $log -Append -Encoding utf8
"size/privacy check exit code: $LASTEXITCODE" | Out-File -FilePath $log -Append -Encoding utf8
"=== finished $(Get-Date -Format o)" | Out-File -FilePath $log -Append -Encoding utf8
Get-Content $log
Read-Host "Done. Press Enter to close"
