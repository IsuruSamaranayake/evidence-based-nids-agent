"""
Training-seed variation of the chosen detector (5-class Random Forest).
The bootstrap CI only covers test-set sampling; this measures how much the result changes when the
model is retrained with different random seeds (same data and split).

Usage: python src/seed_variation.py   -> results/detector/seed_variation.json
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import f1_score

ROOT = Path(__file__).resolve().parents[1]
X = pd.read_parquet(ROOT / "data/processed/features.parquet")
Y = pd.read_parquet(ROOT / "data/processed/labels_SCORING_ONLY.parquet")
pipe = joblib.load(ROOT / "models/detector_5class_rf.joblib")["pipeline"]
feat = [c for c in X.columns if c not in ("case_id", "split")]
tr, te = X.split == "train", X.split == "test"
y = Y.label5; cl = sorted(y.unique()); runs = []
for s in (1, 2, 3):
    p = clone(pipe); p.set_params(clf__random_state=s); p.fit(X.loc[tr, feat], y[tr])
    pr = p.predict(X.loc[te, feat]); yt = y[te].values; b = yt == "benign"
    runs.append({"seed": s, "macro_f1": float(f1_score(yt, pr, labels=cl, average="macro")),
                 "fpr": float(((pr != "benign") & b).sum() / b.sum())})
    print(runs[-1])
a = np.array([[r["macro_f1"], r["fpr"]] for r in runs])
out = {"model": "5class_rf", "runs": runs,
       "macro_f1_mean": float(a[:, 0].mean()), "macro_f1_sd": float(a[:, 0].std(ddof=1)),
       "fpr_mean": float(a[:, 1].mean()), "fpr_sd": float(a[:, 1].std(ddof=1))}
json.dump(out, open(ROOT / "results/detector/seed_variation.json", "w"), indent=1)
print(out)
