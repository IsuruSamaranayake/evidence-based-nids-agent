"""
Set D (typical traffic) analysis, as planned in notes/part4_setD_plan.md (written before the runs).
Per run and majority vote over 3 runs (ties -> label of the lowest run, as in the plan), for Qwen3-1.7B and
Ministral 3 3B (compact). Abstention counts as wrong in accuracy (as everywhere). McNemar exact test of agent vs
detector on the majority labels. Usage: python src/analyze_setD.py -> results/evaluation/analysis/setD.json and setD.md
"""
import json
from collections import Counter
from math import comb

import numpy as np

from analyze_runs import ROOT, metrics, rows, r3, wilson

MODELS = {"qwen3_1.7b": "agent_qwen3_1.7b__setD", "ministral3_3b": "agent_ministral3_3b_compact__setD", "qwen3_4b": "agent_qwen3_4b_compact__setD"}
CASES = json.load(open(ROOT / "configs/eval_cases_setD_typical.json"))["cases"]


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def majority_lowest(runs_rows):
    labs = [{r["case_id"]: r for r in R} for R in runs_rows]
    cases = [c["case_id"] for c in CASES if any(c["case_id"] in d for d in labs)]
    out, ties, partial = [], 0, 0
    for c in cases:
        present = [d[c] for d in labs if c in d]
        partial += len(present) < len(labs)
        cnt = Counter(r["agent_label"] for r in present).most_common()
        if len(cnt) > 1 and cnt[0][1] == cnt[1][1]:
            ties += 1
            lab = present[0]["agent_label"]  # lowest run that has the case
        else:
            lab = cnt[0][0]
        out.append(dict(present[0], agent_label=lab))
    return out, ties, partial


res = {}
for m, tag in MODELS.items():
    R = [rows(tag, k) for k in (1, 2, 3)]
    per_run = [metrics(x) for x in R]
    M, ties, partial = majority_lowest(R)
    mm = metrics(M)
    det_ok = [r["detector_pred"] == r["label5"] for r in M]
    ag_ok = [r["agent_label"] == r["label5"] for r in M]
    b = sum(a and not d for a, d in zip(ag_ok, det_ok)); c = sum(d and not a for a, d in zip(ag_ok, det_ok))
    wrong = [r for r in M if r["detector_pred"] != r["label5"]]
    right = [r for r in M if r["detector_pred"] == r["label5"]]
    expected = {x["case_id"] for x in CASES}
    missing = {k + 1: sorted(expected - {r["case_id"] for r in x}) for k, x in enumerate(R)}
    res[m] = {
        "per_run": [{k: v[k] for k in ("n", "accuracy", "macro_f1", "fpr", "abstention_rate", "unsupported_claim_rate",
                                       "prompt_tokens", "completion_tokens", "latency_s", "energy_kwh", "valid_rate",
                                       "incomplete_rate")} for v in per_run],
        "missing_cases_runtime_failures": missing,
        "majority": {"n": mm["n"], "accuracy": mm["accuracy"], "accuracy_ci95": mm["accuracy_ci95"],
                     "macro_f1": mm["macro_f1"], "fpr": mm["fpr"], "abstention_rate": mm["abstention_rate"],
                     "ties_resolved_to_lowest_run": ties, "cases_missing_in_some_run": partial},
        "detector_on_same_cases": {"accuracy": r3(np.mean(det_ok)),
                                   "accuracy_ci95": wilson(sum(det_ok), len(det_ok)),
                                   "fpr": r3(np.mean([r["detector_pred"] != "benign" for r in M if r["label5"] == "benign"]))},
        "agreement_with_detector": r3(np.mean([r["agent_label"] == r["detector_pred"] for r in M])),
        "mcnemar_agent_vs_detector": {"agent_right_detector_wrong": b, "detector_right_agent_wrong": c,
                                      "exact_p": r3(mcnemar_exact(b, c))},
        "on_detector_errors": {"n": len(wrong), "corrected": sum(r["agent_label"] == r["label5"] for r in wrong),
                               "repeated": sum(r["agent_label"] == r["detector_pred"] for r in wrong),
                               "abstained": sum(r["agent_label"] == "abstain" for r in wrong),
                               "cases": [(r["case_id"], r["label5"], r["detector_pred"], r["agent_label"]) for r in wrong]},
        "on_detector_correct": {"n": len(right), "kept": sum(r["agent_label"] == r["label5"] for r in right),
                                "abstained": sum(r["agent_label"] == "abstain" for r in right),
                                "changed_to_wrong_class": sum(r["agent_label"] not in (r["label5"], "abstain") for r in right)},
        "agent_wrong_by_true_class": dict(Counter(r["label5"] for r in M if r["agent_label"] != r["label5"])),
        "agent_labels_on_benign": dict(Counter(r["agent_label"] for r in M if r["label5"] == "benign")),
    }
out = ROOT / "results/evaluation/analysis"
json.dump(res, open(out / "setD.json", "w"), indent=1)
L = ["# Set D (typical traffic): results", "", "Plan: notes/part4_setD_plan.md. 100 random test cases (seed 45), 3 runs per model.", ""]
for m, v in res.items():
    L += [f"## {m}", "", "```", json.dumps(v, indent=1), "```", ""]
open(out / "setD.md", "w").write("\n".join(L))
print(json.dumps(res, indent=1))
