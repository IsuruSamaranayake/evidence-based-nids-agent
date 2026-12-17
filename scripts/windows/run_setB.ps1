# Day session 14 Dec: frozen v11 agent on NEW unseen case set B (see notes/part4_machine_change.md, "Deviation 6").
# One command; every stage saves after each case, so a restart of the same command resumes where it stopped.
# Start (charger in, Ollama running, laptop idle):  powershell -ExecutionPolicy Bypass -File scripts\windows\run_setB.ps1
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\evaluation\setB2_log.txt"
New-Item -ItemType Directory -Force "results\evaluation" | Out-Null

function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Count($path) { if (Test-Path $path) { @(Get-Content $path | Where-Object { $_.Trim() }).Count } else { 0 } }
function RunPy($argline) {
    # stderr lines (CodeCarbon notices) are shown as plain text instead of red PowerShell error records
    Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") }
}
function Stage($title, $argline) {
    Say ""
    Say "===== $(Get-Date -Format s)  START: $title ====="
    RunPy $argline
    Say "===== $(Get-Date -Format s)  END:   $title ====="
}

# --- pre-flight checks and environment record ---------------------------------------------------------
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
if ($bat -and @(1, 4, 5) -contains [int]$bat.BatteryStatus) {     # 1 = discharging, 4 = low, 5 = critical
    Write-Host "STOP: the charger does not seem to be connected (BatteryStatus=$($bat.BatteryStatus)). Plug it in and start again." -ForegroundColor Red
    exit 1
}
try { $v = Invoke-RestMethod -Uri "http://localhost:11434/api/version" -TimeoutSec 10 }
catch { Write-Host "STOP: Ollama is not running. Start the Ollama app and start again." -ForegroundColor Red; exit 1 }

Say ""
Say "===== $(Get-Date -Format s)  SET B (attempt 2, GPU) session start (Ollama $($v.version), battery $($bat.EstimatedChargeRemaining)%, status $($bat.BatteryStatus)) ====="
Say "GPU (name, driver, power limit, max power limit):"
nvidia-smi --query-gpu=name,driver_version,power.limit,power.max_limit --format=csv,noheader 2>&1 | ForEach-Object { Say ("  $_") }
Say "Ollama models:"
ollama list 2>&1 | ForEach-Object { Say ("  $_") }
$blobs = "$HOME\.ollama\models\blobs"
foreach ($pair in @(@("qwen3:1.7b weights", "sha256-3d0b790534fe4b79525fc3692950408dca41171676ed7e21db57af5c65ef6ab6"),
                    @("qwen3:4b weights",   "sha256-3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f"))) {
    $f = Join-Path $blobs $pair[1]
    if (Test-Path $f) { Say ("  {0}: SHA-256 {1} (file name {2})" -f $pair[0], (Get-FileHash $f -Algorithm SHA256).Hash, $pair[1]) }
    else { Say ("  {0}: blob file NOT FOUND ({1})" -f $pair[0], $pair[1]) }
}

# Unload all models so that the first request loads qwen3:1.7b with default (GPU) placement. A runner left over from
# a CPU-only run (num_gpu 0) would otherwise be reused and the whole session would run on the CPU (happened 14 Dec).
Say "Unloading models (ollama stop) so that the model is loaded fresh on the GPU:"
ollama stop qwen3:1.7b 2>&1 | ForEach-Object { Say ("  $_") }
ollama stop qwen3:4b 2>&1 | ForEach-Object { Say ("  $_") }
Start-Sleep -Seconds 5

# --- stages ------------------------------------------------------------------------------------------
foreach ($r in 1, 2, 3) {
    Stage "set B paired run $r (qwen3:1.7b, compact vs verbose, ABBA, 25 unseen cases)" `
          "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --paired-config configs\agent_qwen3_1.7b_verbose.json --cases configs\eval_cases_setB.json --label setB2 --run $r"
}
Stage "set B diagnostic run 1 (explain_prediction disabled, first 10 unseen cases)" `
      "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --cases configs\eval_cases_setB.json --label setB2_diagnostic --fail-tool explain_prediction --limit 10 --run 1"

$e = "results\evaluation"
Say ""
Say "===== $(Get-Date -Format s)  ALL STAGES FINISHED. Recorded cases: ====="
foreach ($r in 1, 2, 3) {
    Say ("  set B run {0}: compact {1}/25, verbose {2}/25" -f $r, (Count "$e\agent_qwen3_1.7b__setB2\run$r\rows.jsonl"), (Count "$e\agent_qwen3_1.7b_verbose__setB2\run$r\rows.jsonl"))
}
Say ("  set B diagnostic run 1: {0}/10" -f (Count "$e\agent_qwen3_1.7b__setB2_diagnostic__fail-explain_prediction\run1\rows.jsonl"))
