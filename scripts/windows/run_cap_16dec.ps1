# Output-cap test (v13b). Plan: notes/part4_cap_plan.md (written before this run).
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "results\evaluation\cap_log.txt"
"start $(Get-Date -Format s)" | Tee-Object -FilePath $log
$A = "configs\agent_qwen3_1.7b_anchored.json"; $B = "configs\agent_qwen3_1.7b_anchored_cap2048.json"
# 1. diagnostic on the 9 development cases that hit the cap
python src\evaluate_agent_anchored.py --config $B --cases configs\diag_cap_cases_setD.json --label diagcap --run 1 2>&1 | Tee-Object -FilePath $log -Append
$ok = python -c "import json;r=[json.loads(l) for l in open('results/evaluation/agent_qwen3_1.7b_anchored_cap2048__diagcap/run1/rows.jsonl')];print(sum(x['status']=='complete' for x in r))"
"diagnostic complete: $ok of 9" | Tee-Object -FilePath $log -Append
if ([int]$ok -lt 5) { "STOP: larger cap does not fix the cut-offs (stop rule)" | Tee-Object -FilePath $log -Append; python src\analyze_cap.py 2>&1 | Tee-Object -FilePath $log -Append; exit 1 }
# 2. set F (sealed): 3 paired runs v13 vs v13b, alternating order
foreach ($k in 1,2,3) {
  python src\evaluate_agent_anchored.py --config $B --paired-config $A --cases configs\eval_cases_setF_SEALED.json --label setF --run $k 2>&1 | Tee-Object -FilePath $log -Append
  "setF run $k exit $LASTEXITCODE $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
}
# 3. set E (secondary): 3 runs of v13b
foreach ($k in 1,2,3) {
  python src\evaluate_agent_anchored.py --config $B --cases configs\eval_cases_setE_SEALED.json --label setE --run $k 2>&1 | Tee-Object -FilePath $log -Append
  "setE run $k exit $LASTEXITCODE $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
}
# 4. validator v2 and the pre-written analysis
python src\agent\validate_v2.py --all results\evaluation 2>&1 | Select-Object -Last 3 | Tee-Object -FilePath $log -Append
python src\analyze_cap.py 2>&1 | Tee-Object -FilePath $log -Append
"end $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
