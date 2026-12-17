# SET D (typical traffic): plan in notes/part4_setD_plan.md (written before the run). 3 runs x 100 random test cases,
# frozen v11 compact agent: Qwen3-1.7B x3, then Ministral 3 3B x3 (addendum 23:58). Every case is saved when it finishes; starting this again resumes.
$ErrorActionPreference = "Continue"
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$env:PYTHONUNBUFFERED = "1"
Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null
$log = "results\evaluation\setD_log.txt"
function Say($text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function RunPy($argline) { Invoke-Expression "python $argline 2>&1" | ForEach-Object { Say ("$_") } }
Say "===== $(Get-Date -Format s)  SET D session start ====="
foreach ($f in "src\agent\harness.py", "src\agent\llm.py", "src\agent\tools.py", "src\agent\validate.py", "src\evaluate_agent.py") {
    Say ("  {0}: {1}" -f $f, (Get-FileHash $f -Algorithm SHA256).Hash)
}
foreach ($r in 1, 2, 3) {
    Say "===== $(Get-Date -Format s)  START: SET D run $r (100 random test cases) ====="
    RunPy "src\evaluate_agent.py --config configs\agent_qwen3_1.7b.json --cases configs\eval_cases_setD_typical.json --label setD --run $r"
    Say "===== $(Get-Date -Format s)  END:   SET D run $r ====="
}
# Ministral: the frozen evaluator stops a run after 3 model-server errors (HTTP 500) and retries the same cases first on
# resume, so a few always-failing cases would block the rest. Wrapper (no change to the evaluator): after a stop, the
# cases that failed in that attempt are left out of a temporary case file and the run resumes (max 4 attempts).
# Left-out cases are listed in the log and reported as runtime failures.
$all = Get-Content configs\eval_cases_setD_typical.json -Raw | ConvertFrom-Json
foreach ($r in 1, 2, 3) {
    $skip = @()
    foreach ($attempt in 1, 2, 3, 4) {
        Say "===== $(Get-Date -Format s)  START: SET D Ministral 3 3B run $r, attempt $attempt (skipping: $($skip -join ' ')) ====="
        $sub = $all.PSObject.Copy(); $sub.cases = @($all.cases | Where-Object { $skip -notcontains $_.case_id })
        [IO.File]::WriteAllText((Join-Path $PSScriptRoot '..\..\configs\eval_cases_setD_tmp.json'), ($sub | ConvertTo-Json -Depth 6))  # UTF-8 without BOM
        $out = @(Invoke-Expression "python src\evaluate_agent.py --config configs\agent_ministral3_3b_compact.json --cases configs\eval_cases_setD_tmp.json --label setD --run $r 2>&1" | ForEach-Object { Say ("$_"); "$_" })
        $failed = @($out | Select-String -Pattern '\] (C\d+) .*model server unreachable' | ForEach-Object { $_.Matches[0].Groups[1].Value })
        $stopped = [bool]($out | Select-String -SimpleMatch 'unreachable 3 times')
        Say "===== $(Get-Date -Format s)  END:   SET D Ministral 3 3B run $r, attempt $attempt ====="
        if (-not $stopped) { break }
        $skip += $failed
        Say ("  runtime failures left out of run {0}: {1}" -f $r, ($skip -join ' '))
    }
}
Say "===== $(Get-Date -Format s)  SET D FINISHED ====="
