# SIZE TEST Qwen3-0.6B (plan: notes/part4_size_test_plan.md, written before the runs). Frozen v11 harness.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null
$log = "results\evaluation\size_test_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Stage($title, $argline) {
    Say "===== $(Get-Date -Format s)  START: $title ====="
    Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") }
    Say "===== $(Get-Date -Format s)  END:   $title ====="
}
Say "===== $(Get-Date -Format s)  SIZE TEST (Qwen3-0.6B) session start ====="
foreach ($f in "src\agent\harness.py", "src\agent\llm.py", "src\agent\tools.py", "src\agent\validate.py", "src\evaluate_agent.py") {
    Say ("  {0}: {1}" -f $f, (Get-FileHash $f -Algorithm SHA256).Hash)
}
Stage "smoke test (development case C123460)" "src\evaluate_agent.py --config configs\agent_qwen3_0.6b_compact.json --cases configs\dev_cases.json --limit 1 --label smoke --run 1"
$ok = $false
$sm = "results\evaluation\agent_qwen3_0.6b_compact__smoke\run1\rows.jsonl"
if (Test-Path $sm) {
    foreach ($l in Get-Content $sm) { $r = $l | ConvertFrom-Json; if ($r.status -eq "complete" -and $r.tool_calls -ge 1) { $ok = $true } }
}
Say "  smoke test passed: $ok"
if (-not $ok) { Say "SKIPPED: all 0.6B stages (smoke test not complete with a tool call: too small to follow the protocol)" }
else {
    foreach ($r in 1, 2, 3) { Stage "0.6B set A WITH detector run $r" "src\evaluate_agent.py --config configs\agent_qwen3_0.6b_compact.json --run $r" }
    foreach ($r in 1, 2, 3) { Stage "0.6B set A NO detector run $r" "src\evaluate_agent.py --config configs\agent_qwen3_0.6b_nodet.json --run $r" }
    foreach ($r in 1, 2, 3) { Stage "0.6B set D run $r" "src\evaluate_agent.py --config configs\agent_qwen3_0.6b_compact.json --cases configs\eval_cases_setD_typical.json --label setD --run $r" }
}
Say "===== $(Get-Date -Format s)  SIZE TEST FINISHED ====="
