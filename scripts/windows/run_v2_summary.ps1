# After the overnight chain: re-score all stored investigations with validator v2 (includes the new set D Qwen3-4B
# runs), then summarise v1 vs v2 unsupported-claim rates per configuration. CPU only, about 10 minutes.
Set-Location -Path (Join-Path $PSScriptRoot '..\..')
& C:\venvs\nids\Scripts\Activate.ps1
python src\agent\validate_v2.py --all results\evaluation
python src\qa\v2_summary.py
