# Set D Qwen3-4B, 3 runs (plan: notes/part4_setD_4b_plan.md). Frozen v11 harness.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\evaluation\setD_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
Say "===== $(Get-Date -Format s)  SET D Qwen3-4B session start ====="
foreach ($f in "src\agent\harness.py", "src\agent\llm.py", "src\agent\tools.py", "src\agent\validate.py", "src\evaluate_agent.py") {
    Say ("  {0}: {1}" -f $f, (Get-FileHash $f -Algorithm SHA256).Hash)
}
foreach ($r in 1, 2, 3) {
    Say "===== $(Get-Date -Format s)  START: SET D Qwen3-4B run $r ====="
    Invoke-Expression "python src\evaluate_agent.py --config configs\agent_qwen3_4b_compact.json --cases configs\eval_cases_setD_typical.json --label setD --run $r 2>&1" | ForEach-Object { Say ("$_") }
    Say "===== $(Get-Date -Format s)  END:   SET D Qwen3-4B run $r ====="
}
