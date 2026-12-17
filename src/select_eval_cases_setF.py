"""
Select set F (sealed, for the output-cap test of the anchored agent, v13b): a SIMPLE RANDOM sample of the TEST split (natural class mix, no stratification, no hand-picked hard
cases), to estimate how the agent behaves on typical traffic. Sets A-C were deliberately difficult (detector correct on
only 14-15 of 25), so their accuracy does not describe typical traffic (report limitation).

Written 16 Dec 2026 ~20:45, before any agent run on these cases; plan: notes/part4_cap_plan.md. Same design as set D (src/select_eval_cases_typical.py).
Seed 48; n = 100; excludes every case used before (sets A, B, C, D, E, the replaced case, development cases).
Labels go into the case file (as in configs/dev_cases.json); read only by the evaluator for scoring, never by the agent.
Usage: python src/select_eval_cases_setF.py -> configs/eval_cases_setF_SEALED.json
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
N, SEED = 100, 48
Y = pd.read_parquet(ROOT / "data/processed/labels_SCORING_ONLY.parquet")
P = pd.read_parquet(ROOT / "results/detector/5class_rf/predictions_test.parquet")
T = P.merge(Y[["case_id", "label5", "attack_type"]], on="case_id")
sc = T[[c for c in T.columns if c.startswith("score_")]].values
srt = np.sort(sc, axis=1)
T["margin"] = srt[:, -1] - srt[:, -2]

used = {"C020832", "C123460"}
for f in ("eval_cases.json", "eval_cases_setB.json", "eval_cases_setC_SEALED.json", "dev_cases.json", "eval_cases_setD_typical.json", "eval_cases_setE_SEALED.json"):
    used |= {c["case_id"] for c in json.load(open(ROOT / "configs" / f))["cases"]}
pool = T[~T.case_id.isin(used)].reset_index(drop=True)
idx = np.random.default_rng(SEED).choice(len(pool), size=N, replace=False)
cases = [{"case_id": r.case_id, "group": "random (typical traffic)", "label5": r.label5, "attack_type": r.attack_type,
          "detector_pred": r.pred, "detector_margin": round(float(r.margin), 4)} for r in pool.iloc[sorted(idx)].itertuples()]
json.dump({"seed": SEED, "n": N, "purpose": "set F (sealed): simple random sample of the test split (typical traffic) for the output-cap test (v13 vs v13b)",
           "design": "simple random sample without replacement from the test split minus all previously used cases",
           "excluded": sorted(used), "cases": cases}, open(ROOT / "configs/eval_cases_setF_SEALED.json", "w"), indent=1)
df = pd.DataFrame(cases)
print("pool", len(pool), "test class mix", T.label5.value_counts(normalize=True).round(3).to_dict())
print("set F", len(df), df.label5.value_counts().to_dict(), "detector correct", int((df.label5 == df.detector_pred).sum()), "/", N)
