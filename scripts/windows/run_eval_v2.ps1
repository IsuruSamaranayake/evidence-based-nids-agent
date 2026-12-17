# Part 4 evaluation, paired runs (see notes/part4_evaluation_plan.md, "Deviation 1" and "Deviation 2").
# Run 2 = old laptop (incomplete); run 3 = new laptop (default). All parts of one run use the same machine.
# Each session runs up to -Pairs cases; run the same command again to continue. Finished cases are always kept.
#   1. IMPROVED and BASELINE on the same 25 cases, alternating order per case (A-B, B-A, B-A, A-B, ...)  -> run<Run>
#   2. then DIAGNOSTIC: improved agent with explain_prediction disabled, first 10 cases                  -> run<Run>
# Start (charger in, Ollama running):  powershell -ExecutionPolicy Bypass -File scripts\windows\run_eval_v2.ps1
# Larger session (e.g. overnight):       powershell -ExecutionPolicy Bypass -File scripts\windows\run_eval_v2.ps1 -Pairs 25
param([int]$Pairs = 6, [int]$Run = 3)
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\evaluation\run${Run}_log.txt"
New-Item -ItemType Directory -Force "results\evaluation" | Out-Null

function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Count($path) { if (Test-Path $path) { @(Get-Content $path | Where-Object { $_.Trim() }).Count } else { 0 } }
function RunPy($argline) {
    # stderr lines (CodeCarbon notices) are shown as plain text instead of red PowerShell error records
    Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") }
}

# --- pre-flight checks -------------------------------------------------------------------------------
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
if ($bat -and @(1, 4, 5) -contains [int]$bat.BatteryStatus) {     # 1 = discharging, 4 = low, 5 = critical
    Write-Host "STOP: the charger does not seem to be connected (BatteryStatus=$($bat.BatteryStatus)). Plug it in and start again." -ForegroundColor Red
    exit 1
}
try { $v = Invoke-RestMethod -Uri "http://localhost:11434/api/version" -TimeoutSec 10 }
catch { Write-Host "STOP: Ollama is not running. Start the Ollama app and start again." -ForegroundColor Red; exit 1 }

$imp  = "results\evaluation\agent_qwen3_1.7b\run$Run\rows.jsonl"
$base = "results\evaluation\agent_qwen3_1.7b_verbose\run$Run\rows.jsonl"
$diag = "results\evaluation\agent_qwen3_1.7b__diagnostic__fail-explain_prediction\run$Run\rows.jsonl"

Say ""
Say "===== $(Get-Date -Format s)  session start (run $Run, Ollama $($v.version), battery $($bat.EstimatedChargeRemaining)%, status $($bat.BatteryStatus)) ====="
Say "progress before: improved $(Count $imp)/25, baseline $(Count $base)/25, diagnostic $(Count $diag)/10"

if ((Count $imp) -lt 25 -or (Count $base) -lt 25) {
    Say "--- IMPROVED vs BASELINE, paired, up to $Pairs case pairs this session"
    RunPy "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --paired-config configs\agent_qwen3_1.7b_verbose.json --run $Run --max-cases $Pairs"
} elseif ((Count $diag) -lt 10) {
    Say "--- DIAGNOSTIC (explain_prediction disabled), up to $Pairs cases this session"
    RunPy "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --label diagnostic --fail-tool explain_prediction --limit 10 --run $Run --max-cases $Pairs"
} else {
    Say "Nothing left to run: all evaluation runs are complete."
}
Say "progress after:  improved $(Count $imp)/25, baseline $(Count $base)/25, diagnostic $(Count $diag)/10"
Say "===== $(Get-Date -Format s)  SESSION FINISHED ====="
