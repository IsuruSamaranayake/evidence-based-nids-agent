# Detector-anchored agent (v13). Plan: notes/part4_anchored_plan.md (written before this run).
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "results\evaluation\anchored_log.txt"
"start $(Get-Date -Format s)" | Tee-Object -FilePath $log
$A = "configs\agent_qwen3_1.7b_anchored.json"; $B = "configs\agent_qwen3_1.7b.json"
# 1. smoke test on the 6 development cases (validation split)
python src\evaluate_agent_anchored.py --config $A --cases configs\dev_cases.json --label dev --run 1 2>&1 | Tee-Object -FilePath $log -Append
$ok = python -c "import json;r=[json.loads(l) for l in open('results/evaluation/agent_qwen3_1.7b_anchored__dev/run1/rows.jsonl')];print(sum(x['status']=='complete' for x in r))"
"smoke complete: $ok of 6" | Tee-Object -FilePath $log -Append
if ([int]$ok -lt 5) { "STOP: smoke test failed (stop rule)" | Tee-Object -FilePath $log -Append; exit 1 }
# 2. set E (sealed), 3 paired runs: v13 vs v11 compact, alternating order
foreach ($k in 1,2,3) {
  python src\evaluate_agent_anchored.py --config $A --paired-config $B --cases configs\eval_cases_setE_SEALED.json --label setE --run $k 2>&1 | Tee-Object -FilePath $log -Append
  "setE run $k exit $LASTEXITCODE $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
}
# 3. set D (development check), 3 runs of v13
foreach ($k in 1,2,3) {
  python src\evaluate_agent_anchored.py --config $A --cases configs\eval_cases_setD_typical.json --label setD --run $k 2>&1 | Tee-Object -FilePath $log -Append
  "setD run $k exit $LASTEXITCODE $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
}
# 4. validator v2 on everything, then the pre-written analysis
python src\agent\validate_v2.py --all results\evaluation 2>&1 | Select-Object -Last 3 | Tee-Object -FilePath $log -Append
python src\analyze_anchored.py 2>&1 | Tee-Object -FilePath $log -Append
"end $(Get-Date -Format s)" | Tee-Object -FilePath $log -Append
