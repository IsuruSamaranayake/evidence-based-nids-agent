# Practice run of the exact video demo commands (17 Dec 2026). Foreground; window stays open at the end.
# Output is also saved to ..\demo_practice_17dec_log.txt (outside the project, so it is not exported).
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
$log = "..\demo_practice_17dec_log.txt"
"=== demo practice $(Get-Date -Format o)" | Tee-Object -FilePath $log
"--- ollama list" | Tee-Object -FilePath $log -Append
ollama list 2>&1 | Tee-Object -FilePath $log -Append
"--- ollama show qwen3:1.7b" | Tee-Object -FilePath $log -Append
ollama show qwen3:1.7b 2>&1 | Tee-Object -FilePath $log -Append
"--- nvidia-smi" | Tee-Object -FilePath $log -Append
nvidia-smi 2>&1 | Tee-Object -FilePath $log -Append
"--- python --version" | Tee-Object -FilePath $log -Append
python --version 2>&1 | Tee-Object -FilePath $log -Append
"--- findstr C114204 configs\eval_cases.json" | Tee-Object -FilePath $log -Append
findstr C114204 configs\eval_cases.json 2>&1 | Tee-Object -FilePath $log -Append
"--- investigate (anchored v13), started $(Get-Date -Format HH:mm:ss)" | Tee-Object -FilePath $log -Append
$t0 = Get-Date
python src\investigate.py --config configs\agent_qwen3_1.7b_anchored.json --case C114204 2>&1 | Tee-Object -FilePath $log -Append
"--- investigate wall time: $([math]::Round(((Get-Date) - $t0).TotalSeconds,1)) s" | Tee-Object -FilePath $log -Append
$inv = Get-ChildItem results\investigations -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
"--- newest investigation folder: $($inv.Name)" | Tee-Object -FilePath $log -Append
"--- validate (v1)" | Tee-Object -FilePath $log -Append
python src\investigate.py --validate $inv.FullName 2>&1 | Tee-Object -FilePath $log -Append
"--- validate_v2" | Tee-Object -FilePath $log -Append
python src\agent\validate_v2.py $inv.FullName 2>&1 | Tee-Object -FilePath $log -Append
"=== finished $(Get-Date -Format o)" | Tee-Object -FilePath $log -Append
Read-Host "Done. Press Enter to close"
