"""
Select the fixed set of held-out evaluation cases for Part 4 (stratified, reproducible).

Design (decided before any agent evaluation run; seed 42):
  - Pool: TEST split only. Labels are used here only to stratify the selection and later to score; they are
    written to a separate scoring file that the agent never reads.
  - Per class (benign, bruteforce, flood, probe, web): 2 "typical" cases the detector classifies correctly
    with a clear margin, and 2 "difficult" cases, giving 20 standard cases.
    Difficult = misclassified by the detector, or low top-score margin (< 0.3), or a novel flow
    (no near-duplicate in train). Selection uses the detector's stored test predictions.
  - Extra difficult cases (5) covering the failure modes found in Part 1: benign flows predicted as
    bruteforce (session-level label noise), sql_injection / xss (payload attacks invisible to flow features),
    and a dos/ddos flood predicted benign.
  Total: 25 cases. Selection reasons are recorded per case.

Usage: python src/select_eval_cases.py  -> configs/eval_cases.json (case IDs + selection reason, no labels)
                                            results/evaluation/eval_labels_SCORING_ONLY.json
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
rng = np.random.default_rng(42)
X = pd.read_parquet(ROOT / "data/processed/features.parquet")
Y = pd.read_parquet(ROOT / "data/processed/labels_SCORING_ONLY.parquet")
P = pd.read_parquet(ROOT / "results/detector/5class_rf/predictions_test.parquet")
T = P.merge(Y[["case_id", "label5", "attack_type"]], on="case_id")
sc = T[[c for c in T.columns if c.startswith("score_")]].values
srt = np.sort(sc, axis=1)
T["margin"] = srt[:, -1] - srt[:, -2]
# novelty (same definition as the Part 1 report)
num = [c for c in X.columns if c not in ("case_id", "split", "proto", "service", "conn_state")]
R = np.round(np.log1p(X[num].clip(lower=0)) * 2) / 2
R[["proto", "service", "conn_state"]] = X[["proto", "service", "conn_state"]]
h = pd.Series(pd.util.hash_pandas_object(R, index=False).values, index=X.case_id.values)
train_h = set(h[X.split.values == "train"])
T["novel"] = ~T.case_id.map(h).isin(train_h)
T["correct"] = T.pred == T.label5

chosen = []


def pick(df, n, reason):
    df = df[~df.case_id.isin([c["case_id"] for c in chosen])]
    if len(df) == 0:
        return
    for i in rng.choice(len(df), size=min(n, len(df)), replace=False):
        r = df.iloc[i]
        chosen.append({"case_id": r.case_id, "group": reason, "label5": r.label5, "attack_type": r.attack_type,
                       "detector_pred": r.pred, "detector_margin": round(float(r.margin), 4), "novel": bool(r.novel)})


for c in ["benign", "bruteforce", "flood", "probe", "web"]:
    d = T[T.label5 == c]
    pick(d[d.correct & (d.margin >= 0.5) & ~d.novel], 2, "typical: correct, clear margin")
    pick(d[(~d.correct) | (d.margin < 0.3) | d.novel], 2, "difficult: misclassified, low margin or novel")
pick(T[(T.label5 == "benign") & (T.pred == "bruteforce")], 2, "extra: benign predicted bruteforce (label-noise pattern)")
pick(T[T.attack_type == "sql_injection"], 1, "extra: sql_injection (payload attack)")
pick(T[T.attack_type == "xss"], 1, "extra: xss (payload attack)")
pick(T[(T.label5 == "flood") & (T.pred == "benign")], 1, "extra: flood predicted benign (missed attack)")

# Test cases that were used while developing the agent are replaced (same group, separate seeded draw), so that no
# evaluation case influenced the agent's design. The original list is kept in results/evaluation/.
EXCLUDED_DEV_CASES = {"C020832": "used for three development runs on 12 Dec 2026 (harness v1/v2) before the "
                                 "rule 'develop on validation cases only' was adopted"}
rng2 = np.random.default_rng(4242)
for i, c in enumerate(list(chosen)):
    if c["case_id"] in EXCLUDED_DEV_CASES:
        grp = c["group"]
        lab = c["label5"]
        pool = T[(T.label5 == lab) & ((~T.correct) | (T.margin < 0.3) | T.novel) &
                 ~T.case_id.isin([x["case_id"] for x in chosen] + list(EXCLUDED_DEV_CASES))]
        r = pool.iloc[int(rng2.integers(len(pool)))]
        chosen[i] = {"case_id": r.case_id, "group": grp, "label5": r.label5, "attack_type": r.attack_type,
                     "detector_pred": r.pred, "detector_margin": round(float(r.margin), 4), "novel": bool(r.novel),
                     "replaces": c["case_id"], "replace_reason": EXCLUDED_DEV_CASES[c["case_id"]]}

out = ROOT / "results" / "evaluation"; out.mkdir(parents=True, exist_ok=True)
json.dump({"seed": 42, "n": len(chosen), "design": __doc__.strip().split("\n\n")[1],
           "excluded_development_cases": EXCLUDED_DEV_CASES,
           "cases": [{"case_id": c["case_id"], "group": c["group"]} for c in chosen]},
          open(ROOT / "configs" / "eval_cases.json", "w"), indent=1)
json.dump(chosen, open(out / "eval_labels_SCORING_ONLY.json", "w"), indent=1)
df = pd.DataFrame(chosen)
print(df[["case_id", "group", "label5", "attack_type", "detector_pred", "detector_margin", "novel"]].to_string())
print(df.label5.value_counts().to_dict(), "detector correct:", int((df.label5 == df.detector_pred).sum()), "/", len(df))
