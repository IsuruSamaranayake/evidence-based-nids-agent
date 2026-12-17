# OVERNIGHT CHAIN (16 Dec): each step in its own PowerShell process, one after the other (no GPU overlap).
# 1 validator v2 re-scoring + LLM judges on QA-4B   2 size test Qwen3-0.6B   3 set D Qwen3-4B (3 runs)   4 rerun demo
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null
$log = "results\evaluation\overnight_chain_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
Say "===== $(Get-Date -Format s)  CHAIN start ====="
foreach ($s in "run_v2_rescore_and_judgeB.ps1", "run_size_0.6b.ps1", "run_setD_4b.ps1", "run_rerun_demo.ps1") {
    Say "===== $(Get-Date -Format s)  START step $s ====="
    powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $s)
    Say "===== $(Get-Date -Format s)  END   step $s (exit $LASTEXITCODE) ====="
}
Say "===== $(Get-Date -Format s)  CHAIN FINISHED ====="
