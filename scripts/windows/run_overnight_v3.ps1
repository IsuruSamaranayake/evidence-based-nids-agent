# Overnight exploratory session, 14 Dec (see notes/part4_machine_change.md, "Deviation 5").
# One command; every stage saves after each case, so a restart of the same command resumes where it stopped.
# Start (charger in, Ollama running, laptop idle):  powershell -ExecutionPolicy Bypass -File scripts\windows\run_overnight_v3.ps1
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
$log = "results\evaluation\overnight_v3_log.txt"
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
Say "===== $(Get-Date -Format s)  OVERNIGHT V3 session start (Ollama $($v.version), battery $($bat.EstimatedChargeRemaining)%, status $($bat.BatteryStatus)) ====="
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

# --- stages (most valuable first) ----------------------------------------------------------------------
Stage "1/6 qwen3:4b smoke test, development case C123460 (not scored)" `
      "src\investigate.py --config configs\agent_qwen3_4b_compact.json --case C123460"

Stage "2/6 qwen3:4b paired run 1 (compact vs verbose, ABBA, 25 cases)" `
      "src\evaluate_agent.py --config configs\agent_qwen3_4b_compact.json --paired-config configs\agent_qwen3_4b_verbose.json --run 1"

Stage "3/6 qwen3:1.7b diagnostic repeat run 4 (explain_prediction disabled, 10 cases)" `
      "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --label diagnostic --fail-tool explain_prediction --limit 10 --run 4"
Stage "3/6 qwen3:1.7b diagnostic repeat run 5 (explain_prediction disabled, 10 cases)" `
      "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --label diagnostic --fail-tool explain_prediction --limit 10 --run 5"

Stage "4/6 qwen3:4b paired run 2" `
      "src\evaluate_agent.py --config configs\agent_qwen3_4b_compact.json --paired-config configs\agent_qwen3_4b_verbose.json --run 2"
Stage "4/6 qwen3:4b paired run 3" `
      "src\evaluate_agent.py --config configs\agent_qwen3_4b_compact.json --paired-config configs\agent_qwen3_4b_verbose.json --run 3"

Stage "5/6 qwen3:4b diagnostic run 1 (explain_prediction disabled, 10 cases)" `
      "src\evaluate_agent.py --config configs\agent_qwen3_4b_compact.json --label diagnostic --fail-tool explain_prediction --limit 10 --run 1"

Stage "6/6 determinism test: qwen3:1.7b on CPU only (num_gpu 0), first 5 cases, two runs" `
      "src\evaluate_agent.py --config configs\agent_qwen3_1.7b_cpu.json --limit 5 --repeat 2"

# --- summary ---------------------------------------------------------------------------------------------
$e = "results\evaluation"
Say ""
Say "===== $(Get-Date -Format s)  ALL STAGES FINISHED. Recorded cases: ====="
Say ("  4B compact runs 1/2/3: {0}/{1}/{2} of 25" -f (Count "$e\agent_qwen3_4b_compact\run1\rows.jsonl"), (Count "$e\agent_qwen3_4b_compact\run2\rows.jsonl"), (Count "$e\agent_qwen3_4b_compact\run3\rows.jsonl"))
Say ("  4B verbose runs 1/2/3: {0}/{1}/{2} of 25" -f (Count "$e\agent_qwen3_4b_verbose\run1\rows.jsonl"), (Count "$e\agent_qwen3_4b_verbose\run2\rows.jsonl"), (Count "$e\agent_qwen3_4b_verbose\run3\rows.jsonl"))
Say ("  1.7B diagnostic runs 4/5: {0}/{1} of 10" -f (Count "$e\agent_qwen3_1.7b__diagnostic__fail-explain_prediction\run4\rows.jsonl"), (Count "$e\agent_qwen3_1.7b__diagnostic__fail-explain_prediction\run5\rows.jsonl"))
Say ("  4B diagnostic run 1: {0} of 10" -f (Count "$e\agent_qwen3_4b_compact__diagnostic__fail-explain_prediction\run1\rows.jsonl"))
Say ("  CPU determinism runs 1/2: {0}/{1} of 5" -f (Count "$e\agent_qwen3_1.7b_cpu\run1\rows.jsonl"), (Count "$e\agent_qwen3_1.7b_cpu\run2\rows.jsonl"))
