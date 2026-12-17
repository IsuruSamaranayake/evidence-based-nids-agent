"""
Reproducibility check for Part 1 (works on Windows, macOS and Linux).

Rebuilds the processed data and the chosen detector from the raw CSV in a SEPARATE folder
(data/repro_check/), then compares the result with what is reported in results/detector/.
Nothing in data/processed, models or results is overwritten.

Checks:
  1. Processed data (features, labels, context, benign reference) is identical to data/processed.
  2. A Random Forest retrained on the rebuilt data with the same settings and seed gives the same
     test predictions and the same macro-F1 / FPR as results/detector/5class_rf/metrics.json.

Usage (from the nids-agent folder):
  python src/verify_reproduction.py            # step 1 + step 2 (about 2-3 minutes)
  python src/verify_reproduction.py --skip-prepare   # reuse data/repro_check from an earlier run
Writes results/reproduction_check.json and prints PASS/FAIL per check.
"""
import argparse
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.metrics import f1_score

ROOT = Path(__file__).resolve().parents[1]
REF, TMP = ROOT / "data" / "processed", ROOT / "data" / "repro_check"


def frames_equal(a: Path, b: Path):
    x, y = pd.read_parquet(a), pd.read_parquet(b)
    if x.shape != y.shape or list(x.columns) != list(y.columns):
        return False, f"shape/columns differ {x.shape} vs {y.shape}"
    num = x.select_dtypes("number").columns
    other = [c for c in x.columns if c not in num]
    max_abs = float(np.nanmax(np.abs(x[num].values - y[num].values))) if len(num) else 0.0
    same_other = bool((x[other].astype(str).values == y[other].astype(str).values).all()) if other else True
    return (max_abs <= 1e-9 and same_other), f"max numeric difference {max_abs:.3g}, non-numeric identical: {same_other}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-prepare", action="store_true")
    a = ap.parse_args()
    rep = {"platform": platform.platform(), "python": sys.version.split()[0], "pandas": pd.__version__,
           "numpy": np.__version__, "scikit_learn": sklearn.__version__, "checks": {}}
    t0 = time.time()

    if not a.skip_prepare:
        print("Step 1: rebuilding processed data from the raw CSV into data/repro_check ...")
        subprocess.run([sys.executable, str(ROOT / "src" / "prepare_data.py"),
                        "--csv", str(ROOT / "data" / "raw" / "Network_Dataset.csv"), "--out", str(TMP)],
                       check=True, stdout=subprocess.DEVNULL)
    for f in ("features.parquet", "labels_SCORING_ONLY.parquet", "context.parquet"):
        ok, msg = frames_equal(REF / f, TMP / f)
        rep["checks"][f"data_{f}"] = {"pass": ok, "detail": msg}
    r1, r2 = json.load(open(REF / "benign_reference.json")), json.load(open(TMP / "benign_reference.json"))
    d = max(abs(r1["numeric"][c][k] - r2["numeric"][c][k]) for c in r1["numeric"] for k in r1["numeric"][c]
            if isinstance(r1["numeric"][c][k], float) and not np.isnan(r1["numeric"][c][k]))
    rep["checks"]["data_benign_reference"] = {"pass": d <= 1e-9, "detail": f"max difference {d:.3g}"}

    print("Step 2: retraining the chosen detector (5-class Random Forest, seed 42) on the rebuilt data ...")
    saved = joblib.load(ROOT / "models" / "detector_5class_rf.joblib")
    X = pd.read_parquet(TMP / "features.parquet"); Y = pd.read_parquet(TMP / "labels_SCORING_ONLY.parquet")
    feat = saved["features"]; tr, te = X.split == "train", X.split == "test"
    pipe = clone(saved["pipeline"]).fit(X.loc[tr, feat], Y.label5[tr])
    pred = pipe.predict(X.loc[te, feat])
    ref_pred = pd.read_parquet(ROOT / "results" / "detector" / "5class_rf" / "predictions_test.parquet")
    same_order = (ref_pred.case_id.values == X.loc[te, "case_id"].values).all()
    agree = float((ref_pred.pred.values == pred).mean()) if same_order else float("nan")
    rep["checks"]["model_test_predictions"] = {"pass": bool(same_order and agree == 1.0),
                                               "detail": f"agreement with reported predictions {agree:.4%}"}
    m = json.load(open(ROOT / "results" / "detector" / "5class_rf" / "metrics.json"))["test"]
    yt = Y.label5[te].values; cl = sorted(Y.label5.unique()); b = yt == "benign"
    f1 = f1_score(yt, pred, labels=cl, average="macro"); fpr = float(((pred != "benign") & b).sum() / b.sum())
    rep["checks"]["model_metrics"] = {"pass": abs(f1 - m["f1_macro"]) < 1e-9 and abs(fpr - m["false_positive_rate"]) < 1e-9,
                                      "detail": f"macro-F1 {f1:.4f} (reported {m['f1_macro']:.4f}), "
                                                f"FPR {fpr:.4f} (reported {m['false_positive_rate']:.4f})"}
    rep["seconds"] = round(time.time() - t0, 1)
    rep["all_pass"] = all(c["pass"] for c in rep["checks"].values())
    out = ROOT / "results" / f"reproduction_check_{platform.system().lower()}.json"
    json.dump(rep, open(out, "w"), indent=1)
    for k, v in rep["checks"].items():
        print(f"  [{'PASS' if v['pass'] else 'FAIL'}] {k}: {v['detail']}")
    print(f"Overall: {'PASS' if rep['all_pass'] else 'FAIL'}  ({rep['platform']}, {rep['seconds']} s) -> {out.name}")


if __name__ == "__main__":
    main()
