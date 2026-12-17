# MINISTRAL TAIL (prepared 14 Dec 18:50; 20:55 fix: activate the project venv, as the other run scripts do): Ministral no-detector runs 1 and 3 stopped after 3 Ollama HTTP 500 errors
# on earlier cases, so cases 21-25 were never attempted. This runs only those cases (configs\eval_cases_tail5.json is
# the same 5 case records as configs\eval_cases.json). Finished cases are skipped; frozen code, no changes.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\evaluation\deviation7_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function RunPy($argline) { Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") } }
foreach ($r in 1, 2, 3) {
    Say "===== $(Get-Date -Format s)  START: TAIL Ministral 3 3B NO DETECTOR run $r (cases 21-25) ====="
    RunPy "src\evaluate_agent.py --config configs\agent_ministral3_3b_nodet.json --cases configs\eval_cases_tail5.json --run $r"
    Say "===== $(Get-Date -Format s)  END:   TAIL Ministral 3 3B NO DETECTOR run $r ====="
}
Say "===== $(Get-Date -Format s)  MINISTRAL TAIL FINISHED ====="
