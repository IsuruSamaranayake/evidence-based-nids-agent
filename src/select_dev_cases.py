"""
Development cases for tuning the agent: VALIDATION split only (never test), one per situation the agent must handle.
Usage: python src/select_dev_cases.py -> configs/dev_cases.json
"""
import json
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[1]
P = pd.read_parquet(ROOT / "results/detector/5class_rf/predictions_val.parquet")
Y = pd.read_parquet(ROOT / "data/processed/labels_SCORING_ONLY.parquet")
T = P.merge(Y[["case_id", "label5", "attack_type", "split"]], on="case_id")
assert set(T.split) == {"val"}
s = np.sort(T[[c for c in T.columns if c.startswith("score_")]].values, axis=1); T["margin"] = s[:, -1] - s[:, -2]
X = pd.read_parquet(ROOT / "data/processed/features.parquet")[["case_id", "service"]]
svc = X.set_index("case_id")["service"]   # an observable field (not a label); ensures an on-target brute force
rng = np.random.default_rng(7)
spec = [("benign predicted bruteforce (label-noise pattern)", (T.label5 == "benign") & (T.pred == "bruteforce")),
        ("bruteforce on an SSH/FTP service, correct, clear margin", (T.label5 == "bruteforce") & (T.pred == "bruteforce")
         & (T.margin > .5) & T.case_id.map(svc).isin(["ssh", "ftp"])),
        ("flood, correct, clear margin", (T.label5 == "flood") & (T.pred == "flood") & (T.margin > .5)),
        ("probe, correct", (T.label5 == "probe") & (T.pred == "probe")),
        ("benign, correct", (T.label5 == "benign") & (T.pred == "benign") & (T.margin > .5)),
        ("xss or sql_injection (payload attack)", T.attack_type.isin(["xss", "sql_injection"]))]
cases = []
for name, m in spec:
    d = T[m]; r = d.iloc[int(rng.integers(len(d)))]
    cases.append({"case_id": r.case_id, "situation": name, "label5": r.label5, "attack_type": r.attack_type,
                  "detector_pred": r.pred, "detector_margin": round(float(r.margin), 3)})
json.dump({"split": "val", "seed": 7, "cases": cases}, open(ROOT / "configs/dev_cases.json", "w"), indent=1)
for c in cases: print(c)
