# Started by Claude on 14 Dec 2026 (the user asked for the Deviation 7 runs to start as soon as set B ends).
# 1) waits until the set B session has finished (does not touch it), 2) installs the Deviation 7 agent code
#    (old files kept in archive\v11_code_before_dev7), 3) keeps the laptop awake and runs run_deviation7.ps1.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
$log = "results\evaluation\deviation7_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }

# keep the computer awake for as long as this window runs (released automatically when it closes)
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null

Say ""
Say "===== $(Get-Date -Format s)  LAUNCHER: waiting for set B to finish (results\evaluation\setB2_log.txt) ====="
$idle = 0; $n = 0
while ($true) {
    if ((Test-Path "results\evaluation\setB2_log.txt") -and (Select-String -Path "results\evaluation\setB2_log.txt" -SimpleMatch "ALL STAGES FINISHED" -Quiet)) {
        Say "===== $(Get-Date -Format s)  set B finished ====="; break
    }
    # safety net: if no Python process has run for 15 minutes, set B is no longer running
    if (Get-Process python -ErrorAction SilentlyContinue) { $idle = 0 } else { $idle++ }
    if ($idle -ge 15) { Say "===== $(Get-Date -Format s)  no Python process for 15 min and no finish line: continuing =====" ; break }
    if (($n % 10) -eq 0) { Write-Host "$(Get-Date -Format t)  set B still running ... (this window will start the next experiments by itself)" }
    $n++; Start-Sleep -Seconds 60
}
Start-Sleep -Seconds 20

# Set B run 3 lost ONE verbose investigation (case 9, C064865) to an Ollama HTTP 500 error; by design it was not
# recorded, so the same command resumes and runs only that missing investigation - still with the frozen v11 code,
# BEFORE the Deviation 7 code is installed below.
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
foreach ($m in @("qwen3:1.7b", "qwen3:4b")) { ollama stop $m 2>&1 | Out-Null }
Start-Sleep -Seconds 5
Say "===== $(Get-Date -Format s)  START: set B run 3 resume (missing verbose investigation only, v11 code) ====="
python src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --paired-config configs\agent_qwen3_1.7b_verbose.json --cases configs\eval_cases_setB.json --label setB2 --run 3 2>&1 | ForEach-Object { Say ("$_") }
Say "===== $(Get-Date -Format s)  END:   set B run 3 resume ====="

# install the Deviation 7 code (checked by SHA-256); the old files are kept, not deleted
$expect = @{ "harness.py" = "83E341A9D49B2948F63D60F607F57593B2109E4425D2CD31898E5281040B058A"; "llm.py" = "3F0F8ADAD0270EA4B2F10F873F5223D220A8BBCAD5595B3BD7E4C0EE60E8EA6F" }
$ok = $true
foreach ($f in $expect.Keys) {
    $h = (Get-FileHash "staging_dev7\$f" -Algorithm SHA256).Hash
    if ($h -ne $expect[$f]) { Say "STOP: staging_dev7\$f has an unexpected SHA-256 ($h)"; $ok = $false }
}
if (-not $ok) { Say "Deviation 7 NOT started. Tell Claude."; exit 1 }
New-Item -ItemType Directory -Force "archive\v11_code_before_dev7" | Out-Null
foreach ($f in $expect.Keys) {
    $old = "src\agent\$f"
    if (-not (Select-String -Path $old -SimpleMatch "NO_DETECTOR" -Quiet) -and -not (Select-String -Path $old -SimpleMatch "self.think is None" -Quiet)) {
        Copy-Item $old "archive\v11_code_before_dev7\$f" -Force
        Say ("  kept old {0} (SHA-256 {1}) in archive\v11_code_before_dev7" -f $f, (Get-FileHash $old -Algorithm SHA256).Hash)
    }
    Copy-Item "staging_dev7\$f" $old -Force
    Say ("  installed {0} (SHA-256 {1})" -f $old, (Get-FileHash $old -Algorithm SHA256).Hash)
}

# run the Deviation 7 session in this same window
& "$PSScriptRoot\run_deviation7.ps1"
Say "===== $(Get-Date -Format s)  LAUNCHER: Deviation 7 script returned. This window can be closed. ====="
