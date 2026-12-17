"""
Per-configuration unsupported-claim rates under validator v1 and v2, from the validation_v2.json files written by
`python src/agent/validate_v2.py --all results/evaluation`. Groups by configuration folder and run.
Usage: python src/qa/v2_summary.py -> results/evaluation/analysis/v1_v2_unsupported.json and .md
"""
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
E = ROOT / "results" / "evaluation"
agg = defaultdict(lambda: {"investigations": 0, "claims": 0, "unsupported_v1": 0, "unsupported_v2": 0})
for f in E.rglob("validation_v2.json"):
    rel = f.relative_to(E).parts
    if "investigations" not in rel:
        continue
    i = rel.index("investigations")
    key = "/".join(rel[:i])
    d = json.load(open(f, encoding="utf-8"))
    a = agg[key]; a["investigations"] += 1; a["claims"] += d["n_claims"]
    a["unsupported_v1"] += d["unsupported_v1"]; a["unsupported_v2"] += d["unsupported_v2"]
out = {}
for k in sorted(agg):
    a = agg[k]; n = a["claims"]
    out[k] = dict(a, rate_v1=round(a["unsupported_v1"] / n, 4) if n else None, rate_v2=round(a["unsupported_v2"] / n, 4) if n else None)
(E / "analysis").mkdir(exist_ok=True)
json.dump(out, open(E / "analysis/v1_v2_unsupported.json", "w"), indent=1)
L = ["# Unsupported-claim rate under validator v1 and v2", "", "| configuration / run | investigations | claims | v1 | v2 |", "|---|---|---|---|---|"]
L += [f"| {k} | {v['investigations']} | {v['claims']} | {v['rate_v1']} | {v['rate_v2']} |" for k, v in out.items()]
(E / "analysis/v1_v2_unsupported.md").write_text("\n".join(L), encoding="utf-8")
print("\n".join(L))
