"""
Save the benign reference rows: benign flows of the TRAINING split only (features, no labels column).

The traffic-inspection tool compares a case with this reference (percentile ranks, category shares).
Labels are read here only to select benign TRAIN rows, which is part of fitting the reference on training data
(PDF Part 1: "fit preprocessing and benign reference statistics using training data only"). Validation and test
labels are not used. Consistency with data/processed/benign_reference.json is checked.

Usage: python src/build_benign_reference_rows.py  -> data/processed/benign_reference_rows.parquet
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "data" / "processed"
X = pd.read_parquet(P / "features.parquet")
Y = pd.read_parquet(P / "labels_SCORING_ONLY.parquet")
assert (X.case_id.values == Y.case_id.values).all()
m = (Y.split.values == "train") & (Y.label5.values == "benign")
rows = X[m].drop(columns=["case_id", "split"]).reset_index(drop=True)
ref = json.load(open(P / "benign_reference.json"))["numeric"]
for f, r in ref.items():
    assert abs(float(rows[f].median()) - r["median"]) < 1e-9, f
    assert int(rows[f].notna().sum()) == r["n"], f
rows.to_parquet(P / "benign_reference_rows.parquet", index=False)
print(f"saved {len(rows)} benign training rows; medians match benign_reference.json for {len(ref)} features")
