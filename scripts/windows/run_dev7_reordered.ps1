# REORDERED version (14 Dec 10:45): same stages as run_deviation7.ps1, but the GPU runs the Qwen stages first while the two
# model downloads run in a separate minimised window (the internet line is slow). Reason recorded in notes/part4_deviation7_plan.md.
# Plan fixed BEFORE the runs: notes/part4_deviation7_plan.md
# One command; every stage saves after each case, so starting the same command again resumes where it stopped.
# Start (charger in, Ollama running, internet on for the two downloads):
#     powershell -ExecutionPolicy Bypass -File scripts\windows\run_deviation7.ps1
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
# keep the computer awake for as long as this window runs (released automatically when it closes)
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null
$log = "results\evaluation\deviation7_log.txt"
New-Item -ItemType Directory -Force "results\evaluation" | Out-Null

function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Count($path) { if (Test-Path $path) { @(Get-Content $path | Where-Object { $_.Trim() }).Count } else { 0 } }
function RunPy($argline) {
    # stderr lines (CodeCarbon notices) are shown as plain text instead of red PowerShell error records
    Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") }
}
function StopAll() {
    # unload every model so that the next stage loads its model alone, with default (GPU) placement
    foreach ($m in @("qwen3:1.7b", "qwen3:4b", "ministral-3:3b", "mistral:7b")) { ollama stop $m 2>&1 | Out-Null }
    Start-Sleep -Seconds 5
}
function Stage($title, $argline) {
    Say ""
    Say "===== $(Get-Date -Format s)  START: $title ====="
    StopAll
    RunPy $argline
    Say "===== $(Get-Date -Format s)  END:   $title ====="
}
function HasModel($name) { return [bool](ollama list 2>$null | Select-String -SimpleMatch $name) }
function LogBlobs($name) {
    # SHA-256 of the model's weight files; only the blob FILE NAME is written to the log (no folder paths)
    $mf = ollama show $name --modelfile 2>$null
    foreach ($line in ($mf | Select-String '^FROM ')) {
        $p = ($line.Line -replace '^FROM\s+', '').Trim()
        if (Test-Path $p) { Say ("  {0}: SHA-256 {1} (file name {2})" -f $name, (Get-FileHash $p -Algorithm SHA256).Hash, (Split-Path $p -Leaf)) }
    }
}
function PullModel($name) {
    if (HasModel $name) { Say "  $name already present"; return $true }
    Say "  downloading $name ..."
    ollama pull $name 2>&1 | Select-Object -Last 3 | ForEach-Object { Say ("    $_") }
    if (HasModel $name) { return $true }
    Say "  DOWNLOAD FAILED: $name (its stages will be skipped)"; return $false
}
function SmokeOK($tag) {
    # skip a model only if its API calls failed or it made no tool call at all (plan: notes/part4_deviation7_plan.md)
    $f = "results\evaluation\$tag\run1\rows.jsonl"
    if (-not (Test-Path $f)) { Say "  smoke test: no result row"; return $false }
    $r = Get-Content $f | Where-Object { $_.Trim() } | Select-Object -Last 1 | ConvertFrom-Json
    Say ("  smoke test: status={0} decision={1} tool_calls={2} reason={3}" -f $r.status, $r.decision, $r.tool_calls, $r.incomplete_reason)
    if ($r.incomplete_reason -and ($r.incomplete_reason -like "LLM unavailable*")) { return $false }
    return ([int]$r.tool_calls -ge 1)
}

# --- pre-flight checks -------------------------------------------------------------------------------
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
if ($bat -and @(1, 4, 5) -contains [int]$bat.BatteryStatus) {     # 1 = discharging, 4 = low, 5 = critical
    Write-Host "STOP: the charger does not seem to be connected (BatteryStatus=$($bat.BatteryStatus)). Plug it in and start again." -ForegroundColor Red
    exit 1
}
try { $v = Invoke-RestMethod -Uri "http://localhost:11434/api/version" -TimeoutSec 10 }
catch { Write-Host "STOP: Ollama is not running. Start the Ollama app and start again." -ForegroundColor Red; exit 1 }
if (-not (Select-String -Path "src\agent\harness.py" -SimpleMatch "SYSTEM_PROMPT_NO_DETECTOR" -Quiet)) {
    Write-Host "STOP: the agent code for Deviation 7 is not installed yet (src\agent\harness.py). Tell Claude." -ForegroundColor Red
    exit 1
}
foreach ($c in @("agent_qwen3_1.7b_nodet", "agent_qwen3_4b_nodet", "agent_ministral3_3b_compact", "agent_ministral3_3b_nodet",
                 "agent_mistral_7b_compact", "agent_mistral_7b_nodet", "agent_qwen3_1.7b_v12")) {
    if (-not (Test-Path "configs\$c.json")) { Write-Host "STOP: configs\$c.json is missing. Tell Claude." -ForegroundColor Red; exit 1 }
}

Say ""
Say "===== $(Get-Date -Format s)  DEVIATION 7 session start (Ollama $($v.version), battery $($bat.EstimatedChargeRemaining)%, status $($bat.BatteryStatus)) ====="
Say "GPU (name, driver, power limit, max power limit):"
nvidia-smi --query-gpu=name,driver_version,power.limit,power.max_limit --format=csv,noheader 2>&1 | ForEach-Object { Say ("  $_") }
Say "Agent code fingerprints (SHA-256):"
foreach ($f in @("src\agent\harness.py", "src\agent\llm.py", "src\agent\tools.py", "src\agent\validate.py", "src\evaluate_agent.py")) {
    Say ("  {0}: {1}" -f $f, (Get-FileHash $f -Algorithm SHA256).Hash)
}

# --- downloads in a separate minimised window (network only; the GPU is not used by downloading) ----------
Say "Model downloads: started in a separate minimised window (ministral-3:3b, then mistral:7b)"
$pull = Start-Process -FilePath "powershell" -ArgumentList "-NoProfile", "-Command", "ollama pull ministral-3:3b; ollama pull mistral:7b" -WindowStyle Minimized -PassThru

$evalpy = "src\evaluate_agent.py"

# --- stage 1: Qwen3 1.7B without detector (primary model) --------------------------------------------
foreach ($r in 1, 2, 3) {
    Stage "Qwen3 1.7B NO DETECTOR run $r (25 evaluation cases)" "$evalpy --config configs\agent_qwen3_1.7b_nodet.json --run $r"
}

# --- stage 2: v12 (validator in the loop) on the SEALED set C -------------------------------------------
Stage "v12 smoke test (2 development cases)" "$evalpy --config configs\agent_qwen3_1.7b_v12.json --cases configs\dev_cases.json --limit 2 --label smoke --run 1"
if ((Count "results\evaluation\agent_qwen3_1.7b_v12__smoke\run1\rows.jsonl") -ge 2) {
    foreach ($r in 1, 2, 3) {
        Stage "SET C (sealed, 25 unseen cases) paired run ${r}, v11 compact vs v12, ABBA" `
              "$evalpy --config configs\agent_qwen3_1.7b.json --paired-config configs\agent_qwen3_1.7b_v12.json --cases configs\eval_cases_setC_SEALED.json --label setC --run $r"
    }
} else { Say "SKIPPED: set C (v12 smoke test did not record both development cases); set C stays sealed" }

# --- stage 3: Qwen3 4B without detector ---------------------------------------------------------------
foreach ($r in 1, 2, 3) {
    Stage "Qwen3 4B NO DETECTOR run $r" "$evalpy --config configs\agent_qwen3_4b_nodet.json --run $r"
}

# --- wait for the downloads ------------------------------------------------------------------------------
Say "===== $(Get-Date -Format s)  waiting for the model downloads to finish ====="
while (-not $pull.HasExited) {
    Write-Host "$(Get-Date -Format t)  downloads still running ..."
    Start-Sleep -Seconds 300
}
$haveMinistral = HasModel "ministral-3:3b"
$haveMistral = HasModel "mistral:7b"
Say "===== $(Get-Date -Format s)  downloads finished: ministral-3:3b present=$haveMinistral, mistral:7b present=$haveMistral ====="
Say "Ollama models:"
ollama list 2>&1 | ForEach-Object { Say ("  $_") }
Say "Model weight files:"
foreach ($m in @("qwen3:1.7b", "qwen3:4b", "ministral-3:3b", "mistral:7b")) { if (HasModel $m) { LogBlobs $m } }

# --- stage 4: Ministral 3 3B with tools, without detector, diagnostic ---------------------------------
$ministralOK = $false
if ($haveMinistral) {
    Stage "Ministral 3 3B smoke test (development case C123460)" "$evalpy --config configs\agent_ministral3_3b_compact.json --cases configs\dev_cases.json --limit 1 --label smoke --run 1"
    $ministralOK = SmokeOK "agent_ministral3_3b_compact__smoke"
    if ($ministralOK) {
        foreach ($r in 1, 2, 3) {
            Stage "Ministral 3 3B WITH TOOLS (compact) run $r" "$evalpy --config configs\agent_ministral3_3b_compact.json --run $r"
        }
        foreach ($r in 1, 2, 3) {
            Stage "Ministral 3 3B NO DETECTOR run $r" "$evalpy --config configs\agent_ministral3_3b_nodet.json --run $r"
        }
        Stage "Ministral 3 3B DIAGNOSTIC (explain_prediction disabled, first 10 cases)" `
              "$evalpy --config configs\agent_ministral3_3b_compact.json --label diagnostic --fail-tool explain_prediction --limit 10 --run 1"
    } else { Say "SKIPPED: Ministral 3 3B stages (smoke test: API rejected or no tool call)" }
} else { Say "SKIPPED: Ministral 3 3B stages (not downloaded)" }

# --- stage 5: Mistral 7B (model used by Wang & Vemuri 2026) ----------------------------------------------
if ($haveMistral) {
    Stage "Mistral 7B smoke test (development case C123460)" "$evalpy --config configs\agent_mistral_7b_compact.json --cases configs\dev_cases.json --limit 1 --label smoke --run 1"
    if (SmokeOK "agent_mistral_7b_compact__smoke") {
        foreach ($r in 1, 2) { Stage "Mistral 7B WITH TOOLS (compact) run $r" "$evalpy --config configs\agent_mistral_7b_compact.json --run $r" }
        Stage "Mistral 7B NO DETECTOR run 1" "$evalpy --config configs\agent_mistral_7b_nodet.json --run 1"
    } else { Say "SKIPPED: Mistral 7B stages (smoke test: API rejected or no tool call)" }
} else { Say "SKIPPED: Mistral 7B stages (not downloaded)" }

StopAll
$res = "results\evaluation"
Say ""
Say "===== $(Get-Date -Format s)  ALL STAGES FINISHED. Recorded cases: ====="
foreach ($t in @("agent_qwen3_1.7b_nodet", "agent_ministral3_3b_compact", "agent_ministral3_3b_nodet", "agent_qwen3_4b_nodet",
                 "agent_mistral_7b_compact", "agent_mistral_7b_nodet")) {
    foreach ($r in 1, 2, 3) {
        $n = Count "$res\$t\run$r\rows.jsonl"
        if ($n -gt 0) { Say ("  {0} run {1}: {2}/25" -f $t, $r, $n) }
    }
}
foreach ($r in 1, 2, 3) {
    $n1 = Count "$res\agent_qwen3_1.7b__setC\run$r\rows.jsonl"; $n2 = Count "$res\agent_qwen3_1.7b_v12__setC\run$r\rows.jsonl"
    if ($n1 + $n2 -gt 0) { Say ("  set C run {0}: v11 {1}/25, v12 {2}/25" -f $r, $n1, $n2) }
}
Say ("  Ministral diagnostic run 1: {0}/10" -f (Count "$res\agent_ministral3_3b_compact__diagnostic__fail-explain_prediction\run1\rows.jsonl"))
