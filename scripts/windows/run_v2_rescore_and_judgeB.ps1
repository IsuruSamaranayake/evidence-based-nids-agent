# (1) Re-score every stored investigation with the frozen validator v2 (CPU only; writes validation_v2.json next to
#     each validation.json; v1 files untouched). (2) Local LLM judges on the QA-4B sheet (claims only; human labels not
#     read). Plans: notes/validator_v2_plan.md, notes/qa_llm_judge_plan.md.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\qa\v2_rescore_judgeB_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
Say "===== $(Get-Date -Format s)  start ====="
Say ("  validate_v2.py: {0}" -f (Get-FileHash src\agent\validate_v2.py -Algorithm SHA256).Hash)
Invoke-Expression "python src\agent\validate_v2.py --all results\evaluation 2>&1" | ForEach-Object { Say ("$_") }
foreach ($m in "ministral-3:3b", "qwen3:4b") {
    foreach ($r in 1, 2) {
        Say "===== $(Get-Date -Format s)  judge $m run $r on QA-4B ====="
        Invoke-Expression "python src\qa\llm_judge.py --model $m --run $r --sheet claim_audit_B_BLIND.csv 2>&1" | ForEach-Object { Say ("$_") }
    }
}
Say "===== $(Get-Date -Format s)  FINISHED ====="
