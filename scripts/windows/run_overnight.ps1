# Part 4 evaluation (see notes/part4_evaluation_plan.md). Every step saves after each case and resumes if restarted.
# Before starting: close other apps, plug in the charger. After the first case line appears: QUIT the Claude desktop app.
# Start:  powershell -ExecutionPolicy Bypass -File scripts\windows\run_overnight.ps1
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "results\evaluation\overnight_log.txt"
New-Item -ItemType Directory -Force "results\evaluation" | Out-Null
function Step($title, $cmd) {
    "`n===== $(Get-Date -Format s)  $title =====" | Tee-Object -FilePath $log -Append
    Invoke-Expression "$cmd 2>&1" | Tee-Object -FilePath $log -Append
}
Step "1/3 IMPROVED agent (compact tool responses), qwen3:1.7b, 25 cases" "python src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json"
Step "2/3 BASELINE agent (verbose tool responses), qwen3:1.7b, 25 cases" "python src\evaluate_agent.py --config configs\agent_qwen3_1.7b_verbose.json"
Step "3/3 DIAGNOSTIC: improved agent with explain_prediction disabled, first 10 cases" "python src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --label diagnostic --fail-tool explain_prediction --limit 10"
"`n===== $(Get-Date -Format s)  ALL STEPS FINISHED =====" | Tee-Object -FilePath $log -Append
