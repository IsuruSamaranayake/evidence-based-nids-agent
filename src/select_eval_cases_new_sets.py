"""
Select two NEW held-out case sets from the TEST split, with exactly the same stratified design as
src/select_eval_cases.py (20 standard + 5 extra difficult cases), excluding every case used before
(the 25 evaluation cases, the replaced case C020832, and all development cases).

  set B (seed 43): replication of the frozen v11 agent on unseen cases (overnight/day run of 14 Dec).
  set C (seed 44): SEALED for testing a later agent version (v12) against v11; not run before v12 is frozen.

Written 14 Dec 2026 ~05:55, before any run on these cases. Labels go into the case files (as in
configs/dev_cases.json); they are read only by the evaluator for scoring, never by the agent.
Usage: python src/select_eval_cases_new_sets.py -> configs/eval_cases_setB.json, configs/eval_cases_setC_SEALED.json
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
X = pd.read_parquet(ROOT / "data/processed/features.parquet")
Y = pd.read_parquet(ROOT / "data/processed/labels_SCORING_ONLY.parquet")
P = pd.read_parquet(ROOT / "results/detector/5class_rf/predictions_test.parquet")
T = P.merge(Y[["case_id", "label5", "attack_type"]], on="case_id")
sc = T[[c for c in T.columns if c.startswith("score_")]].values
srt = np.sort(sc, axis=1)
T["margin"] = srt[:, -1] - srt[:, -2]
num = [c for c in X.columns if c not in ("case_id", "split", "proto", "service", "conn_state")]
R = np.round(np.log1p(X[num].clip(lower=0)) * 2) / 2
R[["proto", "service", "conn_state"]] = X[["proto", "service", "conn_state"]]
h = pd.Series(pd.util.hash_pandas_object(R, index=False).values, index=X.case_id.values)
train_h = set(h[X.split.values == "train"])
T["novel"] = ~T.case_id.map(h).isin(train_h)
T["correct"] = T.pred == T.label5

used = {c["case_id"] for c in json.load(open(ROOT / "configs/eval_cases.json"))["cases"]}
used |= {"C020832", "C123460"}
used |= {c["case_id"] for c in json.load(open(ROOT / "configs/dev_cases.json"))["cases"]}


def select(seed, exclude):
    rng = np.random.default_rng(seed)
    chosen = []

    def pick(df, n, reason):
        df = df[~df.case_id.isin([c["case_id"] for c in chosen] + list(exclude))]
        if len(df) == 0:
            return
        for i in rng.choice(len(df), size=min(n, len(df)), replace=False):
            r = df.iloc[i]
            chosen.append({"case_id": r.case_id, "group": reason, "label5": r.label5, "attack_type": r.attack_type,
                           "detector_pred": r.pred, "detector_margin": round(float(r.margin), 4),
                           "novel": bool(r.novel)})

    for c in ["benign", "bruteforce", "flood", "probe", "web"]:
        d = T[T.label5 == c]
        pick(d[d.correct & (d.margin >= 0.5) & ~d.novel], 2, "typical: correct, clear margin")
        pick(d[(~d.correct) | (d.margin < 0.3) | d.novel], 2, "difficult: misclassified, low margin or novel")
    pick(T[(T.label5 == "benign") & (T.pred == "bruteforce")], 2, "extra: benign predicted bruteforce (label-noise pattern)")
    pick(T[T.attack_type == "sql_injection"], 1, "extra: sql_injection (payload attack)")
    pick(T[T.attack_type == "xss"], 1, "extra: xss (payload attack)")
    pick(T[(T.label5 == "flood") & (T.pred == "benign")], 1, "extra: flood predicted benign (missed attack)")
    return chosen


B = select(43, used)
C = select(44, used | {c["case_id"] for c in B})
assert not ({c["case_id"] for c in B} & {c["case_id"] for c in C}) and not ({c["case_id"] for c in B} & used)
for name, s, seed, note in (("eval_cases_setB.json", B, 43, "v11 replication on unseen cases"),
                            ("eval_cases_setC_SEALED.json", C, 44, "SEALED: for v12 vs v11 only")):
    json.dump({"seed": seed, "n": len(s), "purpose": note, "excluded": sorted(used), "cases": s},
              open(ROOT / "configs" / name, "w"), indent=1)
    df = pd.DataFrame(s)
    print(name, len(s), df.label5.value_counts().to_dict(), "detector correct:",
          int((df.label5 == df.detector_pred).sum()), "/", len(s))
