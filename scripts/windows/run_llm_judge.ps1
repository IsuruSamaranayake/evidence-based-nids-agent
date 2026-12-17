# Local LLM judge for QA-4 (plan: notes/qa_llm_judge_plan.md). Ministral 3 3B and Qwen3 4B, 2 runs each, then comparison.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\qa\llm_judge_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
Say "===== $(Get-Date -Format s)  LLM judge session start ====="
Say ("  llm_judge.py: {0}" -f (Get-FileHash src\qa\llm_judge.py -Algorithm SHA256).Hash)
foreach ($m in "ministral-3:3b", "qwen3:4b") {
    foreach ($r in 1, 2) {
        Say "===== $(Get-Date -Format s)  START: judge $m run $r ====="
        Invoke-Expression "python src\qa\llm_judge.py --model $m --run $r 2>&1" | ForEach-Object { Say ("$_") }
        Say "===== $(Get-Date -Format s)  END:   judge $m run $r ====="
    }
}
Invoke-Expression "python src\qa\llm_judge_compare.py 2>&1" | ForEach-Object { Say ("$_") }
Say "===== $(Get-Date -Format s)  LLM JUDGE FINISHED ====="
