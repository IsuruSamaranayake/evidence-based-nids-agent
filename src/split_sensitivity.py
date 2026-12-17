"""
Split-sensitivity check for the detector (session / host leakage).

The main split (prepare_data.py) keeps every Zeek connection (uid) and every identical feature vector in one
split, but flows from the same source host can still appear in both train and test. This script re-splits
the SAME prepared rows so that all flows of one source IP fall into one split (GroupShuffleSplit by src_ip),
retrains the SAME Random Forest configuration and reports test metrics. The drop from the main split
estimates how much of the main result depends on having seen the same hosts during training.

Source IPs are used ONLY to form groups, never as model features. No labels reach the agent.

Usage:  python src/split_sensitivity.py --seeds 0 1 2
Output: results/detector/split_sensitivity.json
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from train_detector import build  # same pipeline and hyper-parameters as the submitted detector

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"


def group_split(groups, seed, frac=(0.70, 0.15, 0.15)):
    ug = np.unique(groups)
    u = np.random.default_rng(seed).random(len(ug))
    s = np.where(u < frac[0], "train", np.where(u < frac[0] + frac[1], "val", "test"))
    return pd.Series(s, index=ug).reindex(groups).values


def evaluate(X, y, split, feat, classes, n_jobs):
    pipe = build("rf", classes)
    pipe.set_params(clf__n_jobs=n_jobs)
    tr, te = split == "train", split == "test"
    t0 = time.time(); pipe.fit(X.loc[tr, feat], y[tr]); fit_s = time.time() - t0
    p = pipe.predict(X.loc[te, feat]); t = y[te].values
    P, R, F, S = precision_recall_fscore_support(t, p, labels=classes, zero_division=0)
    ben = t == "benign"
    return {"n_train": int(tr.sum()), "n_test": int(te.sum()),
            "train_class_counts": y[tr].value_counts().to_dict(),
            "test_class_counts": pd.Series(t).value_counts().to_dict(),
            "accuracy": float(accuracy_score(t, p)),
            "f1_macro": float(f1_score(t, p, labels=classes, average="macro", zero_division=0)),
            "per_class_f1": {c: float(F[i]) for i, c in enumerate(classes)},
            "fpr": float(((p != "benign") & ben).sum() / max(ben.sum(), 1)),
            "fit_seconds": round(fit_s, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2])
    ap.add_argument("--n-jobs", type=int, default=4)
    a = ap.parse_args()
    X = pd.read_parquet(PROC / "features.parquet")
    y = pd.read_parquet(PROC / "labels_SCORING_ONLY.parquet")["label5"]
    ctx = pd.read_parquet(PROC / "context.parquet")
    assert (X.case_id.values == ctx.case_id.values).all()
    feat = [c for c in X.columns if c not in ("case_id", "split")]
    classes = sorted(y.unique())
    out = {"note": "same rows, features and RF configuration as the submitted detector; only the split differs",
           "main_split": evaluate(X, y, X.split.values, feat, classes, a.n_jobs), "src_ip_grouped": {}}
    for s in a.seeds:
        sp = group_split(ctx.src_ip.astype(str).values, s)
        tr_ips = set(ctx.src_ip[sp == "train"]); te_ips = set(ctx.src_ip[sp == "test"])
        r = evaluate(X, y, sp, feat, classes, a.n_jobs)
        r["shared_src_ips_train_test"] = len(tr_ips & te_ips)
        out["src_ip_grouped"][f"seed{s}"] = r
        print(s, round(r["accuracy"], 4), round(r["f1_macro"], 4), r["test_class_counts"], flush=True)
    f1s = [v["f1_macro"] for v in out["src_ip_grouped"].values()]
    out["src_ip_grouped_f1_macro_mean"] = float(np.mean(f1s))
    out["src_ip_grouped_f1_macro_range"] = [float(min(f1s)), float(max(f1s))]
    p = ROOT / "results" / "detector" / "split_sensitivity.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(p, "w"), indent=1)
    print("main split macro-F1", round(out["main_split"]["f1_macro"], 4), "| src_ip grouped mean",
          round(out["src_ip_grouped_f1_macro_mean"], 4), out["src_ip_grouped_f1_macro_range"])


if __name__ == "__main__":
    main()
