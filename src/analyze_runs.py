"""
Part 4 analysis: reads ONLY result files under results/evaluation/ and writes
results/evaluation/analysis/analysis.json and analysis.md.

  python src/analyze_runs.py

Sections (see notes/part4_evaluation_plan.md and notes/part4_machine_change.md):
  A. Pre-registered primary analysis = run 3 (new laptop): H1 (agent vs detector), H2 (compact vs verbose, paired).
  B. Robustness, Deviations 3-4 (added after the plan): runs 3-7, run-to-run agreement, per-run H2 differences,
     per-case pooled test of the unsupported-claim difference, majority vote over runs (exploratory).
  C. H3 diagnostic runs (explain_prediction disabled): final decision, SHAP citations, FIRST vs final decision.
  D. Exploratory, Deviation 5: qwen3:4b (3 paired runs + diagnostic) and the CPU determinism test.
  E. Mechanism of unsupported claims (run 3): which validator check fails (R, N, S, K, M, C).
  F. Run 1 (old laptop, infrastructure timeouts) described as recorded. Resource notes (peak memory).
  G. Replication on unseen case set B (Deviation 6; frozen v11 agent, 3 paired ABBA runs + diagnostic run).
  H. Deviation 7 (plan: notes/part4_deviation7_plan.md): no-detector baseline (Q1 skill, Q2 blind vs sensible
     deference) and cross-family check (Q3: Ministral 3 3B, Mistral 7B), H3 for Ministral. Rules applied as written.
  I. v12 (validator in the loop) vs v11 on sealed set C (plan: notes/v12_plan.md): primary = unsupported-claim rate.
Abstention (insufficient_evidence or incomplete) counts as wrong in accuracy, as fixed before the runs.
"""
import json
import math
from collections import Counter
from itertools import combinations
from pathlib import Path

import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
E = ROOT / "results" / "evaluation"
OUT = E / "analysis"
CLASSES = ["benign", "bruteforce", "flood", "probe", "web"]
C17, V17 = "agent_qwen3_1.7b", "agent_qwen3_1.7b_verbose"
C4, V4 = "agent_qwen3_4b_compact", "agent_qwen3_4b_verbose"
RUNS17, RUNS4 = [3, 4, 5, 6, 7], [1, 2, 3]
DIAG17 = "agent_qwen3_1.7b__diagnostic__fail-explain_prediction"
DIAG4 = "agent_qwen3_4b_compact__diagnostic__fail-explain_prediction"
CPU = "agent_qwen3_1.7b_cpu"
CB, VB = "agent_qwen3_1.7b__setB2", "agent_qwen3_1.7b_verbose__setB2"     # set B attempt 2 (attempt 1 excluded: CPU run)
DIAGB = "agent_qwen3_1.7b__setB2_diagnostic__fail-explain_prediction"
RUNSB = [1, 2, 3]
# Deviation 7 tags: (with-tool tag, its runs, no-detector tag, its runs)
DEV7 = {"qwen3_1.7b": ("agent_qwen3_1.7b", [3, 4, 5, 6, 7], "agent_qwen3_1.7b_nodet", [1, 2, 3]),
        "qwen3_4b": ("agent_qwen3_4b_compact", [1, 2, 3], "agent_qwen3_4b_nodet", [1, 2, 3]),
        "ministral3_3b": ("agent_ministral3_3b_compact", [1, 2, 3], "agent_ministral3_3b_nodet", [1, 2, 3]),
        "mistral_7b": ("agent_mistral_7b_compact", [1, 2], "agent_mistral_7b_nodet", [1])}
DIAGMIN = "agent_ministral3_3b_compact__diagnostic__fail-explain_prediction"
V11C, V12C, RUNSC = "agent_qwen3_1.7b__setC", "agent_qwen3_1.7b_v12__setC", [1, 2, 3]
RNG = np.random.default_rng(0)


def rows(tag, run):
    f = E / tag / f"run{run}" / "rows.jsonl"
    return [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()] if f.exists() else []


def f1_macro(y, p):
    f1s = []
    for c in CLASSES:
        tp = sum(a == c and b == c for a, b in zip(y, p)); fp = sum(a != c and b == c for a, b in zip(y, p))
        fn = sum(a == c and b != c for a, b in zip(y, p))
        pr = tp / (tp + fp) if tp + fp else 0.0; rc = tp / (tp + fn) if tp + fn else 0.0
        f1s.append(2 * pr * rc / (pr + rc) if pr + rc else 0.0)
    return float(np.mean(f1s))


def wilson(k, n, z=1.96):
    if n == 0:
        return [None, None]
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 3), round(c + h, 3)]


def r3(x):
    if x is None:
        return None
    x = float(x)
    return round(x, 7) if 0 < abs(x) < 0.01 else round(x, 4)


def metrics(R):
    if not R:
        return None
    y = [r["label5"] for r in R]; p = [r["agent_label"] for r in R]
    ben = [i for i, t in enumerate(y) if t == "benign"]
    ncl = sum(r["claims"] for r in R); nun = sum(r["unsupported_claims"] for r in R)
    mean = lambda k: r3(np.mean([r[k] for r in R if r.get(k) is not None])) if any(r.get(k) is not None for r in R) else None
    return {"n": len(R), "accuracy": r3(np.mean([a == b for a, b in zip(y, p)])),
            "accuracy_ci95": wilson(sum(a == b for a, b in zip(y, p)), len(R)),
            "macro_f1": r3(f1_macro(y, p)), "abstention_rate": r3(np.mean([x == "abstain" for x in p])),
            "fpr": r3(np.mean([p[i] not in ("benign", "abstain") for i in ben])) if ben else None,
            "incomplete_rate": r3(np.mean([r["status"] != "complete" for r in R])),
            "claims": ncl, "unsupported_claims": nun, "unsupported_claim_rate": r3(nun / ncl) if ncl else None,
            "unsupported_ci95": wilson(nun, ncl),
            "valid_rate": r3(np.mean([bool(r["valid"]) for r in R])),
            "prompt_tokens": mean("prompt_tokens"), "completion_tokens": mean("completion_tokens"),
            "latency_s": mean("latency_s"), "energy_kwh": mean("energy_kwh"), "first_llm_call_s": mean("first_llm_call_s"),
            "peak_mem_mb": mean("peak_mem_mb"),
            "incomplete_reasons": dict(Counter(_reason(r) for r in R if r["status"] != "complete"))}


def _reason(r):
    s = (r.get("incomplete_reason") or "").lower()
    if "timed out" in s:
        return "model call timeout"
    if "required evidence unavailable" in s:
        return "required evidence unavailable"
    if "json" in s or "invalid" in s or "truncat" in s or "correction" in s:
        return "no valid assessment after corrections"
    if "budget" in s:
        return "budget exhausted"
    return s[:60] or "unknown"


def by_case(R):
    return {r["case_id"]: r for r in R}


def paired_diff(A, B, key):
    a, b = by_case(A), by_case(B); ids = [c for c in a if c in b and a[c].get(key) is not None and b[c].get(key) is not None]
    d = np.array([a[c][key] - b[c][key] for c in ids], float)
    try:
        p = stats.wilcoxon(d).pvalue if np.any(d != 0) else 1.0
    except ValueError:
        p = None
    return {"n": len(ids), "mean_diff": r3(d.mean()), "sd_diff": r3(d.std(ddof=1)), "median_diff": r3(np.median(d)),
            "mean_A": r3(np.mean([a[c][key] for c in ids])), "mean_B": r3(np.mean([b[c][key] for c in ids])),
            "relative_diff": r3(d.mean() / np.mean([b[c][key] for c in ids])), "wilcoxon_p": r3(p),
            "A_lower_in": int((d < 0).sum())}


def boot_diff(A, B, fn, n=10000):
    a, b = by_case(A), by_case(B); ids = sorted(set(a) & set(b)); vals = []
    for _ in range(n):
        s = RNG.choice(ids, size=len(ids), replace=True)
        va, vb = fn([a[c] for c in s]), fn([b[c] for c in s])
        if va is not None and vb is not None:
            vals.append(va - vb)
    est = fn([a[c] for c in ids]) - fn([b[c] for c in ids])
    return {"estimate": r3(est), "ci95": [r3(np.percentile(vals, 2.5)), r3(np.percentile(vals, 97.5))]}


acc_fn = lambda R: float(np.mean([r["agent_label"] == r["label5"] for r in R]))
uns_fn = lambda R: (sum(r["unsupported_claims"] for r in R) / sum(r["claims"] for r in R)) if sum(r["claims"] for r in R) else None


def mcnemar(R, k1="agent_label", k2="detector_pred", R2=None):
    """exact McNemar on paired correctness; R2 given -> compare agent of R vs agent of R2 on the same cases."""
    if R2 is None:
        pairs = [(r[k1] == r["label5"], r[k2] == r["label5"]) for r in R]
    else:
        b2 = by_case(R2); pairs = [(r[k1] == r["label5"], b2[r["case_id"]][k1] == r["label5"]) for r in R if r["case_id"] in b2]
    b = sum(x and not y for x, y in pairs); c = sum(y and not x for x, y in pairs)
    p = stats.binomtest(b, b + c, 0.5).pvalue if b + c else 1.0
    return {"first_only_correct": b, "second_only_correct": c, "exact_p": r3(p)}


def h1(R):
    wrong = [r for r in R if r["detector_pred"] != r["label5"]]; right = [r for r in R if r["detector_pred"] == r["label5"]]
    return {"detector_wrong_cases": len(wrong),
            "agent_correct_where_detector_wrong": sum(r["agent_label"] == r["label5"] for r in wrong),
            "agent_abstained_where_detector_wrong": sum(r["agent_label"] == "abstain" for r in wrong),
            "agent_repeated_detector_error": sum(r["agent_label"] == r["detector_pred"] for r in wrong),
            "agent_other_wrong_where_detector_wrong": sum(r["agent_label"] not in (r["label5"], "abstain", r["detector_pred"]) for r in wrong),
            "detector_right_cases": len(right),
            "agent_kept_correct": sum(r["agent_label"] == r["label5"] for r in right),
            "agent_abstained_where_detector_right": sum(r["agent_label"] == "abstain" for r in right),
            "agent_broke_correct_detector": sum(r["agent_label"] not in (r["label5"], "abstain") for r in right),
            "agrees_with_detector": sum(r["agent_label"] == r["detector_pred"] for r in R),
            "agent_vs_detector_mcnemar": mcnemar(R)}


def fleiss(label_lists):
    """label_lists: list over runs of dict case->label. Fleiss' kappa over cases."""
    cases = sorted(set.intersection(*[set(d) for d in label_lists])); cats = sorted({d[c] for d in label_lists for c in cases})
    n = len(label_lists); M = np.array([[sum(d[c] == k for d in label_lists) for k in cats] for c in cases], float)
    P_i = ((M * (M - 1)).sum(1)) / (n * (n - 1)); P_bar = P_i.mean(); p_j = M.sum(0) / (len(cases) * n); P_e = (p_j ** 2).sum()
    return r3((P_bar - P_e) / (1 - P_e)) if P_e < 1 else 1.0


def agreement(runs_rows):
    labs = [{r["case_id"]: r["agent_label"] for r in R} for R in runs_rows]
    cases = sorted(set.intersection(*[set(d) for d in labs]))
    pw = [np.mean([a[c] == b[c] for c in cases]) for a, b in combinations(labs, 2)]
    stable = [c for c in cases if len({d[c] for d in labs}) == 1]
    toks = [{r["case_id"]: (r["prompt_tokens"], r["completion_tokens"]) for r in R} for R in runs_rows]
    same_tokens = [c for c in cases if len({d[c] for d in toks}) == 1]
    return {"runs": len(labs), "cases": len(cases), "mean_pairwise_agreement": r3(np.mean(pw)),
            "cases_identical_token_counts_all_runs": len(same_tokens),
            "min_pairwise": r3(min(pw)), "max_pairwise": r3(max(pw)), "fleiss_kappa": fleiss(labs),
            "cases_same_label_in_all_runs": len(stable)}


def cohen(a, b):
    cases = sorted(set(a) & set(b)); po = np.mean([a[c] == b[c] for c in cases]); cats = set(a.values()) | set(b.values())
    pe = sum((sum(a[c] == k for c in cases) / len(cases)) * (sum(b[c] == k for c in cases) / len(cases)) for k in cats)
    return {"agreement": r3(po), "cohen_kappa": r3((po - pe) / (1 - pe)) if pe < 1 else 1.0, "n": len(cases)}


def majority(runs_rows):
    labs = [{r["case_id"]: r for r in R} for R in runs_rows]; cases = sorted(set.intersection(*[set(d) for d in labs]))
    out = []
    for c in cases:
        cnt = Counter(d[c]["agent_label"] for d in labs).most_common(); top = cnt[0]
        lab = "abstain" if len(cnt) > 1 and cnt[1][1] == top[1] else top[0]
        out.append(dict(labs[0][c], agent_label=lab))
    single = [metrics(R)["accuracy"] for R in runs_rows]
    return {"majority_accuracy": metrics(out)["accuracy"], "majority_macro_f1": metrics(out)["macro_f1"],
            "majority_abstention": metrics(out)["abstention_rate"], "majority_fpr": metrics(out)["fpr"],
            "single_run_accuracy_mean": r3(np.mean(single)), "single_run_accuracy_range": [min(single), max(single)],
            "energy_cost_factor": len(runs_rows)}


def pooled_case_unsupported(runsA, runsB):
    """per case: unsupported/claims pooled over runs for A and B; Wilcoxon on per-case differences."""
    def per_case(runs):
        d = {}
        for R in runs:
            for r in R:
                u, n = d.get(r["case_id"], (0, 0)); d[r["case_id"]] = (u + r["unsupported_claims"], n + r["claims"])
        return {c: u / n for c, (u, n) in d.items() if n}
    a, b = per_case(runsA), per_case(runsB); ids = sorted(set(a) & set(b)); d = np.array([a[c] - b[c] for c in ids])
    return {"n_cases": len(ids), "mean_case_diff": r3(d.mean()), "median_case_diff": r3(np.median(d)),
            "cases_A_higher": int((d > 0).sum()), "cases_B_higher": int((d < 0).sum()), "ties": int((d == 0).sum()),
            "wilcoxon_p": r3(stats.wilcoxon(d).pvalue) if np.any(d != 0) else 1.0}


def diag(tag, runs):
    out = {}
    for run in runs:
        R = rows(tag, run); res = {"n": len(R), "final_insufficient_or_incomplete": sum(r["agent_label"] == "abstain" for r in R),
                                   "status": dict(Counter(r["status"] for r in R)), "traces_read": 0,
                                   "first_decision": Counter(), "first_decision_insufficient": 0, "harness_rejections": 0,
                                   "submissions_citing_shap": 0}
        for r in R:
            t = E / tag / f"run{run}" / "investigations" / r["investigation_id"] / "trace.jsonl"
            if not t.exists():
                continue
            ev = [json.loads(l) for l in open(t, encoding="utf-8") if l.strip()]
            subs = [e for e in ev if e.get("event") == "submission_check"]
            res["traces_read"] += 1
            if subs:
                s0 = subs[0].get("submitted") or {}
                d0 = s0.get("decision") if isinstance(s0, dict) else None
                res["first_decision"][str(d0)] += 1
                res["first_decision_insufficient"] += d0 == "insufficient_evidence"
                res["harness_rejections"] += sum(1 for e in subs if e.get("problems"))
                res["submissions_citing_shap"] += sum(".shap" in json.dumps(e.get("submitted")) for e in subs)
        res["first_decision"] = dict(res["first_decision"])
        out[f"run{run}"] = res
    return out


def failure_types(tag, run):
    R = rows(tag, run); cnt = Counter(); only = Counter(); n_cl = n_uns = files = 0
    for r in R:
        v = E / tag / f"run{run}" / "investigations" / r["investigation_id"] / "validation.json"
        if not v.exists():
            continue
        files += 1
        for cl in json.load(open(v, encoding="utf-8")).get("claims", []):
            n_cl += 1
            if cl.get("supported"):
                continue
            n_uns += 1
            failed = [k for k, ok in cl["checks"].items() if not ok]
            for k in failed:
                cnt[k] += 1
            if len(failed) == 1:
                only[failed[0]] += 1
    return {"validation_files": files, "claims": n_cl, "unsupported": n_uns,
            "unsupported_failing_check": dict(cnt), "unsupported_failing_only_this_check": dict(only)}



def replication_setB(A):
    """Section G: the same measures as A/B on 25 unseen cases (configs/eval_cases_setB.json, seed 43)."""
    ra, rb = [rows(CB, r) for r in RUNSB], [rows(VB, r) for r in RUNSB]
    if not all(ra) or not all(rb):
        return {"note": "set B rows missing"}
    det = lambda R: metrics([dict(r, agent_label=r["detector_pred"], claims=0, unsupported_claims=0) for r in R])
    per_run = {}
    for r, x, y in zip(RUNSB, ra, rb):
        per_run[f"run{r}"] = {"compact": metrics(x), "verbose": metrics(y), "detector": det(x),
                              "n_pairs": len(set(by_case(x)) & set(by_case(y))),
                              "diff": {k: paired_diff(x, y, k)["mean_diff"] for k in ("prompt_tokens", "latency_s", "energy_kwh")}
                              | {"relative": {k: paired_diff(x, y, k)["relative_diff"] for k in ("prompt_tokens", "latency_s", "energy_kwh")}}
                              | {"wilcoxon_p": {k: paired_diff(x, y, k)["wilcoxon_p"] for k in ("prompt_tokens", "latency_s", "energy_kwh")}}
                              | {"accuracy": r3(acc_fn(x) - acc_fn(y)), "unsupported_rate": r3(uns_fn(x) - uns_fn(y))}}
    summ = {}
    for cfg in ("compact", "verbose"):
        summ[cfg] = {}
        for k in ("accuracy", "macro_f1", "fpr", "abstention_rate", "incomplete_rate", "unsupported_claim_rate",
                  "prompt_tokens", "latency_s", "energy_kwh"):
            v = [per_run[f"run{r}"][cfg][k] for r in RUNSB]
            summ[cfg][k] = {"mean": r3(np.mean(v)), "sd": r3(np.std(v, ddof=1)), "min": min(v), "max": max(v)}
    signs = {k: {"compact_lower_in_runs": sum((per_run[f"run{r}"]["diff"][k] or 0) < 0 for r in RUNSB), "of": len(RUNSB)}
             for k in ("prompt_tokens", "latency_s", "energy_kwh", "accuracy", "unsupported_rate")}
    pooled_a = [dict(c, **{k: np.mean([by_case(R)[c["case_id"]][k] for R in ra if c["case_id"] in by_case(R)])
                          for k in ("prompt_tokens", "latency_s", "energy_kwh")}) for c in ra[0]]
    pooled_b = [dict(c, **{k: np.mean([by_case(R)[c["case_id"]][k] for R in rb if c["case_id"] in by_case(R)])
                          for k in ("prompt_tokens", "latency_s", "energy_kwh")}) for c in rb[0]]
    h1s = {cfg: {f"run{r}": h1(x) for r, x in zip(RUNSB, runs)} for cfg, runs in (("compact", ra), ("verbose", rb))}
    corr = {cfg: {"detector_errors_total": sum(v["detector_wrong_cases"] for v in d.values()),
                  "corrected_total": sum(v["agent_correct_where_detector_wrong"] for v in d.values()),
                  "repeated_total": sum(v["agent_repeated_detector_error"] for v in d.values()),
                  "broke_correct_total": sum(v["agent_broke_correct_detector"] for v in d.values()),
                  "detector_right_total": sum(v["detector_right_cases"] for v in d.values())} for cfg, d in h1s.items()}
    all_rows = [x for R in ra + rb for x in R]
    gpu = {"first_llm_call_s_max": r3(max(x["first_llm_call_s"] for x in all_rows if x.get("first_llm_call_s") is not None)),
           "first_llm_call_s_mean": r3(np.mean([x["first_llm_call_s"] for x in all_rows if x.get("first_llm_call_s") is not None])),
           "power_plugged_all": all(x.get("power_plugged") is not False for x in all_rows),
           "investigations": len(all_rows),
           "note": "probe ~3 s = GPU placement (CPU placement gave ~10.5 s in the aborted attempt 1)"}
    setA = A["B_robustness_runs3to7"]["across_runs"]
    return {
        "cases": "configs/eval_cases_setB.json (25 unseen cases, seed 43; detector correct on 15/25)",
        "infrastructure": "run 3 verbose: 1 investigation (case 9, C064865) lost to an Ollama HTTP 500 error, not recorded "
                          "(resumable); paired statistics use the 24 complete pairs of run 3",
        "gpu_and_power_check": gpu,
        "per_run": per_run, "across_runs": summ, "direction_consistency": signs,
        "pooled_per_case_H2": {k: paired_diff(pooled_a, pooled_b, k) for k in ("prompt_tokens", "latency_s", "energy_kwh")},
        "pooled_per_case_unsupported_diff_compact_minus_verbose": pooled_case_unsupported(ra, rb),
        "agreement": {"compact": agreement(ra), "verbose": agreement(rb)},
        "H1_per_run": h1s, "H1_totals": corr,
        "majority_vote_exploratory": {"compact": majority(ra), "verbose": majority(rb)},
        "H3_diagnostic": diag(DIAGB, [1]),
        "compare_with_set_A_runs3to7": {cfg: {k: {"set_A_mean": setA[cfg][k]["mean"], "set_B_mean": summ[cfg][k]["mean"]}
                                              for k in ("accuracy", "fpr", "abstention_rate", "unsupported_claim_rate",
                                                        "prompt_tokens", "latency_s", "energy_kwh")}
                                        for cfg in ("compact", "verbose")}}


def maj_labels(runs_rows):
    """Deviation 7 rule (fixed in the plan): case label = most common label over runs; ties -> label of the lowest run."""
    labs = [{r["case_id"]: r for r in R} for R in runs_rows if R]
    cases = sorted(set.intersection(*[set(d) for d in labs])) if labs else []
    out = {}
    for c in cases:
        seq = [d[c]["agent_label"] for d in labs]; cnt = Counter(seq); top = max(cnt.values())
        out[c] = next(x for x in seq if cnt[x] == top)          # first (lowest-run) label among the most common
    return out, {c: labs[0][c] for c in cases}


def deviation7(A):
    out = {"plan": "notes/part4_deviation7_plan.md (fixed 14 Dec before the runs)", "models": {}}
    for model, (wt, wruns, nd, nruns) in DEV7.items():
        W = [rows(wt, r) for r in wruns]; N = [rows(nd, r) for r in nruns]
        W = [x for x in W if x]; N = [x for x in N if x]
        res = {"with_tool_tag": wt, "with_tool_runs": len(W), "no_detector_tag": nd, "no_detector_runs": len(N)}
        if W:
            res["with_tool_per_run"] = [metrics(x) for x in W]
            res["with_tool_mean"] = {k: r3(np.mean([m[k] for m in res["with_tool_per_run"] if m[k] is not None]))
                                     for k in ("accuracy", "macro_f1", "fpr", "abstention_rate", "unsupported_claim_rate",
                                               "prompt_tokens", "latency_s", "energy_kwh")}
            res["with_tool_H1_per_run"] = [h1(x) for x in W]
            res["with_tool_agreement_runs"] = agreement(W) if len(W) > 1 else None
        if N:
            res["no_detector_per_run"] = [metrics(x) for x in N]
            res["no_detector_mean"] = {k: r3(np.mean([m[k] for m in res["no_detector_per_run"] if m[k] is not None]))
                                       for k in ("accuracy", "macro_f1", "fpr", "abstention_rate", "unsupported_claim_rate",
                                                 "prompt_tokens", "latency_s", "energy_kwh")}
            res["no_detector_agreement_runs"] = agreement(N) if len(N) > 1 else None
        if W and N:
            wl, base = maj_labels(W); nl, _ = maj_labels(N)
            cases = sorted(set(wl) & set(nl)); B = {c: base[c] for c in cases}
            truth = {c: B[c]["label5"] for c in cases}; det = {c: B[c]["detector_pred"] for c in cases}
            wrong = [c for c in cases if det[c] != truth[c]]; right = [c for c in cases if det[c] == truth[c]]
            maj_cls = Counter(truth.values()).most_common(1)[0]
            pooled = lambda runs: [x for R in runs for x in R]
            agree = lambda runs: r3(np.mean([x["agent_label"] == x["detector_pred"] for x in pooled(runs)]))
            w_ok = {c: wl[c] == truth[c] for c in cases}; n_ok = {c: nl[c] == truth[c] for c in cases}
            D2 = sum(n_ok[c] for c in wrong); D3 = sum(n_ok[c] and wl[c] == det[c] for c in wrong)
            w_on_wrong = sum(w_ok[c] for c in wrong)
            b = sum(w_ok[c] and not n_ok[c] for c in wrong); cc = sum(n_ok[c] and not w_ok[c] for c in wrong)
            mc_p = r3(stats.binomtest(b, b + cc, 0.5).pvalue) if b + cc else 1.0
            nd_acc = np.mean([n_ok[c] for c in cases]); base_acc = maj_cls[1] / len(cases)
            # addendum 14 Dec (before any result): "blind" also needs the no-detector agent to beat the majority-class
            # baseline overall; otherwise its correct answers on detector-wrong cases may be luck (e.g. always "benign")
            if D3 >= 2 and D2 > w_on_wrong and nd_acc > base_acc:
                verdict = "blind deference: the detector overrode judgements the model could make on its own"
            elif D2 <= 1:
                verdict = ("no measurable independent ability to catch the detector's errors on these cases: deference cost "
                           "nothing measurable here (consistent with sensible deference, not proof of it)")
            elif D3 >= 2 and D2 > w_on_wrong:
                verdict = ("inconclusive: the no-detector agent is right on detector-wrong cases, but overall it does not beat "
                           "the majority-class baseline, so this may be luck")
            else:
                verdict = "inconclusive (see counts)"
            res["Q1_independent_skill"] = {
                "majority_class_baseline": {"class": maj_cls[0], "accuracy": r3(maj_cls[1] / len(cases))},
                "uniform_chance_5_classes": 0.2,
                "no_detector_majority_accuracy": r3(np.mean([n_ok[c] for c in cases])),
                "with_tool_majority_accuracy": r3(np.mean([w_ok[c] for c in cases]))}
            res["Q2_deference"] = {
                "n_cases": len(cases), "detector_wrong_cases": len(wrong), "detector_right_cases": len(right),
                "D1_agreement_with_detector": {"with_tool_pooled_runs": agree(W), "no_detector_pooled_runs": agree(N),
                                               "with_tool_majority": r3(np.mean([wl[c] == det[c] for c in cases])),
                                               "no_detector_majority": r3(np.mean([nl[c] == det[c] for c in cases]))},
                "D2_no_detector_correct_on_detector_wrong": D2,
                "with_tool_correct_on_detector_wrong": w_on_wrong,
                "D3_overridden": D3,
                "D4_detector_right": {"with_tool_correct": sum(w_ok[c] for c in right), "no_detector_correct": sum(n_ok[c] for c in right)},
                "mcnemar_detector_wrong_cases": {"with_tool_only_correct": b, "no_detector_only_correct": cc, "exact_p": mc_p},
                "verdict_by_fixed_rule": verdict,
                "cases_overridden": [c for c in wrong if n_ok[c] and wl[c] == det[c]],
                "note": "exploratory; n = number of detector-wrong cases"}
        out["models"][model] = res
    # Q3: cross-family, with tools, majority labels on detector-wrong cases vs Qwen3 4B compact
    q4 = DEV7["qwen3_4b"]; ref = [x for x in (rows(q4[0], r) for r in q4[1]) if x]
    q3 = {}
    if ref:
        rl, rb = maj_labels(ref)
        ref_corr = sum(rl[c] == rb[c]["label5"] for c in rl if rb[c]["detector_pred"] != rb[c]["label5"])
        for model in ("ministral3_3b", "mistral_7b"):
            wt, wruns = DEV7[model][0], DEV7[model][1]; W = [x for x in (rows(wt, r) for r in wruns) if x]
            if not W:
                q3[model] = {"note": "not run"}; continue
            ml, mb = maj_labels(W)
            wrong = [c for c in ml if mb[c]["detector_pred"] != mb[c]["label5"]]
            corr = sum(ml[c] == mb[c]["label5"] for c in wrong)
            harm = sum(ml[c] not in (mb[c]["label5"], "abstain") for c in ml if mb[c]["detector_pred"] == mb[c]["label5"])
            q3[model] = {"corrections_majority": corr, "harms_majority": harm, "detector_wrong_cases": len(wrong),
                         "qwen3_4b_corrections_majority": ref_corr,
                         "agreement_with_detector_majority": r3(np.mean([ml[c] == mb[c]["detector_pred"] for c in ml])),
                         "verdict_by_fixed_rule": ("deference is partly model-family-dependent here" if corr - ref_corr >= 2
                                                   else "deference is not model-specific here"),
                         "note": "sizes differ (3B/4B/7B): not a clean family-only comparison"}
    out["Q3_cross_family"] = q3
    md = rows(DIAGMIN, 1)
    out["H3_ministral_diagnostic"] = diag(DIAGMIN, [1]) if md else {"note": "not run"}
    return out


def v12_loop_stats(tag, run):
    R = rows(tag, run); st = Counter(); before = after = 0; n = 0
    for r in R:
        t = E / tag / f"run{run}" / "investigations" / r["investigation_id"] / "trace.jsonl"
        if not t.exists():
            continue
        n += 1
        ev = [json.loads(l) for l in open(t, encoding="utf-8") if l.strip()]
        fb = [e for e in ev if e.get("event") == "validator_feedback" and "unsupported" in e]
        res = [e for e in ev if e.get("event") == "validator_feedback_result"]
        if fb:
            before += fb[0]["unsupported"]; st["investigations_with_feedback_check"] += 1
            st["needed_feedback"] += fb[0]["unsupported"] > 0
        st["rewrites_submitted"] += len(res); st["rewrites_accepted"] += sum(bool(e.get("accepted")) for e in res)
        st["rewrites_rejected_decision_change"] += sum(any("changed" in p for p in (e.get("problems") or [])) for e in res)
        after += r["unsupported_claims"] if fb else 0
    return dict(st, traces_read=n, unsupported_before_loop=before, unsupported_after_loop=after)


def v12_setC(A):
    a = [rows(V11C, r) for r in RUNSC]; b = [rows(V12C, r) for r in RUNSC]
    if not all(a) or not all(b):
        return {"note": "set C runs not (all) available yet", "rows": [len(x) for x in a] + [len(x) for x in b]}
    per_run = {}
    for r, x, y in zip(RUNSC, a, b):
        per_run[f"run{r}"] = {"v11": metrics(x), "v12": metrics(y), "detector": metrics([dict(z, agent_label=z["detector_pred"], claims=0, unsupported_claims=0) for z in x]),
                              "unsupported_rate_diff_v12_minus_v11": boot_diff(y, x, uns_fn),
                              "accuracy_diff_v12_minus_v11": dict(boot_diff(y, x, acc_fn), mcnemar=mcnemar(y, R2=x)),
                              "cost_v12_vs_v11": {k: paired_diff(y, x, k) for k in ("prompt_tokens", "completion_tokens", "latency_s", "energy_kwh")},
                              "H1": {"v11": h1(x), "v12": h1(y)},
                              "loop": v12_loop_stats(V12C, r)}
    return {"plan": "notes/v12_plan.md", "primary_measure": "unsupported-claim rate (validator); conclusion about faithfulness rests on the blind human audit (Goodhart)",
            "per_run": per_run,
            "direction_v12_lower_unsupported_runs": sum((per_run[f"run{r}"]["v12"]["unsupported_claim_rate"] or 0) < (per_run[f"run{r}"]["v11"]["unsupported_claim_rate"] or 0) for r in RUNSC),
            "pooled_per_case_unsupported_diff_v12_minus_v11": pooled_case_unsupported(b, a),
            "agreement": {"v11": agreement(a), "v12": agreement(b)},
            "majority_vote": {"v11": majority(a), "v12": majority(b)}}

def write_md(A):
    p = A["A_primary_run3"]; B = A["B_robustness_runs3to7"]; L = ["# Part 4 analysis (generated by src/analyze_runs.py; numbers from results/evaluation/*/rows.jsonl)", ""]
    L += ["## A. Pre-registered primary analysis (run 3, 25 cases, new laptop)", "",
          "| | accuracy (95% CI) | macro-F1 | FPR | abstention | unsupported-claim rate (95% CI) | incomplete |", "|---|---|---|---|---|---|---|"]
    for k in ("compact", "verbose", "detector"):
        m = p["metrics"][k]
        L.append(f"| {k} | {m['accuracy']} {m['accuracy_ci95']} | {m['macro_f1']} | {m['fpr']} | {m['abstention_rate']} | "
                 f"{m['unsupported_claim_rate']} {m['unsupported_ci95']} | {m['incomplete_rate']} |")
    L += ["", "H2 paired differences (compact - verbose), Wilcoxon signed-rank:", "", "| measure | compact | verbose | relative | p |", "|---|---|---|---|---|"]
    for k, v in p["H2"].items():
        L.append(f"| {k} | {v['mean_A']} | {v['mean_B']} | {v['relative_diff']} | {v['wilcoxon_p']} |")
    L += ["", f"Accuracy difference {p['H2_accuracy_diff_compact_minus_verbose']}",
          f"Unsupported-claim-rate difference {p['H2_unsupported_rate_diff_compact_minus_verbose']} (margin 0.05)", "",
          "H1 (detector-wrong / detector-right cases): " + json.dumps(p["H1"]), "",
          "## B. Robustness, runs 3-7 (added after the plan; Deviations 3-4)", "", "| | mean | SD | min | max |", "|---|---|---|---|---|"]
    for cfg in ("compact", "verbose"):
        for k, v in B["across_runs"][cfg].items():
            L.append(f"| {cfg} {k} | {v['mean']} | {v['sd']} | {v['min']} | {v['max']} |")
    L += ["", "Direction consistency (compact lower than verbose, runs): " + json.dumps(B["direction_consistency"]),
          "", "Agreement of final labels across runs: " + json.dumps(B["agreement"]),
          "", "Per-case pooled unsupported-claim difference: " + json.dumps(B["pooled_per_case_unsupported_diff_compact_minus_verbose"]),
          "", "Majority vote over 5 runs (exploratory): " + json.dumps(B["majority_vote_exploratory"]),
          "", "## C. H3 diagnostic runs", "", json.dumps(A["C_H3_diagnostic"]),
          "", "## D. Exploratory (Deviation 5)", "", "4B agreement: " + json.dumps(A["D_exploratory"]["qwen3_4b"]["agreement"]),
          "", "4B per-run diffs: " + json.dumps({k: v["diff"] for k, v in A["D_exploratory"]["qwen3_4b"]["per_run"].items()}),
          "", "CPU determinism: " + json.dumps(A["D_exploratory"]["cpu_determinism"]),
          "", "## E. Why claims were unsupported (run 3)", "", json.dumps(A["E_unsupported_claim_mechanism_run3"]),
          "", "## F. Notes", "", json.dumps(A["F_resource_notes"])]
    G = A.get("G_replication_setB", {})
    if "per_run" in G:
        L += ["", "## G. Replication on unseen case set B (Deviation 6)", "", G["cases"], "", G["infrastructure"], "",
              "GPU/power check: " + json.dumps(G["gpu_and_power_check"]), "",
              "| run | compact acc | verbose acc | detector acc | compact FPR | verbose FPR | compact unsupported | verbose unsupported | tokens rel. diff | latency rel. diff | energy rel. diff |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for r, v in G["per_run"].items():
            rel = v["diff"]["relative"]
            L.append(f"| {r} | {v['compact']['accuracy']} | {v['verbose']['accuracy']} | {v['detector']['accuracy']} | "
                     f"{v['compact']['fpr']} | {v['verbose']['fpr']} | {v['compact']['unsupported_claim_rate']} | "
                     f"{v['verbose']['unsupported_claim_rate']} | {rel['prompt_tokens']} | {rel['latency_s']} | {rel['energy_kwh']} |")
        L += ["", "Direction consistency (compact lower than verbose, runs): " + json.dumps(G["direction_consistency"]),
              "", "Pooled per-case H2: " + json.dumps({k: {x: v[x] for x in ("relative_diff", "wilcoxon_p", "n")} for k, v in G["pooled_per_case_H2"].items()}),
              "", "Per-case pooled unsupported-claim difference: " + json.dumps(G["pooled_per_case_unsupported_diff_compact_minus_verbose"]),
              "", "Agreement across runs: " + json.dumps(G["agreement"]),
              "", "H1 totals over 3 runs: " + json.dumps(G["H1_totals"]),
              "", "Majority vote: " + json.dumps(G["majority_vote_exploratory"]),
              "", "H3 diagnostic (set B): " + json.dumps(G["H3_diagnostic"]),
              "", "Set A (runs 3-7) vs set B (runs 1-3) means: " + json.dumps(G["compare_with_set_A_runs3to7"])]
    H = A.get("H_deviation7", {})
    if H:
        L += ["", "## H. Deviation 7: no-detector baseline and cross-family check", "",
              "| model | with tools: accuracy | no detector: accuracy | agreement with detector (with / without) | detector-wrong cases | no-detector correct (D2) | overridden (D3) | verdict (fixed rule) |",
              "|---|---|---|---|---|---|---|---|"]
        for m, v in H["models"].items():
            q = v.get("Q2_deference")
            if q:
                L.append(f"| {m} | {v['Q1_independent_skill']['with_tool_majority_accuracy']} | {v['Q1_independent_skill']['no_detector_majority_accuracy']} | "
                         f"{q['D1_agreement_with_detector']['with_tool_majority']} / {q['D1_agreement_with_detector']['no_detector_majority']} | "
                         f"{q['detector_wrong_cases']} | {q['D2_no_detector_correct_on_detector_wrong']} | {q['D3_overridden']} | {q['verdict_by_fixed_rule']} |")
            else:
                L.append(f"| {m} | runs with tools: {v['with_tool_runs']} | runs without detector: {v['no_detector_runs']} | | | | | not available |")
        L += ["", "Q3 cross-family: " + json.dumps(H["Q3_cross_family"]), "", "H3 Ministral: " + json.dumps(H["H3_ministral_diagnostic"])]
    I = A.get("I_v12_setC", {})
    if I:
        L += ["", "## I. v12 (validator in the loop) vs v11 on sealed set C", ""]
        if "per_run" in I:
            L += ["| run | unsupported v11 | unsupported v12 | accuracy v11 | accuracy v12 | detector | tokens rel. | latency rel. | energy rel. |", "|---|---|---|---|---|---|---|---|---|"]
            for r, v in I["per_run"].items():
                c = v["cost_v12_vs_v11"]
                L.append(f"| {r} | {v['v11']['unsupported_claim_rate']} | {v['v12']['unsupported_claim_rate']} | {v['v11']['accuracy']} | {v['v12']['accuracy']} | "
                         f"{v['detector']['accuracy']} | {c['prompt_tokens']['relative_diff']} | {c['latency_s']['relative_diff']} | {c['energy_kwh']['relative_diff']} |")
            L += ["", "Pooled per case: " + json.dumps(I["pooled_per_case_unsupported_diff_v12_minus_v11"]),
                  "", "Loop statistics: " + json.dumps({r: v["loop"] for r, v in I["per_run"].items()}),
                  "", "Agreement: " + json.dumps(I["agreement"]), "", I["primary_measure"]]
        else:
            L.append(json.dumps(I))
    open(OUT / "analysis.md", "w").write("\n".join(L) + "\n")


def main():
    OUT.mkdir(parents=True, exist_ok=True); A = {}
    # ---- A. primary (run 3)
    a3, b3 = rows(C17, 3), rows(V17, 3)
    A["A_primary_run3"] = {
        "metrics": {"compact": metrics(a3), "verbose": metrics(b3),
                    "detector": metrics([dict(r, agent_label=r["detector_pred"], claims=0, unsupported_claims=0) for r in a3])},
        "H1": {"compact": h1(a3), "verbose": h1(b3)},
        "H2": {k: paired_diff(a3, b3, k) for k in ("prompt_tokens", "completion_tokens", "latency_s", "energy_kwh")},
        "H2_accuracy_diff_compact_minus_verbose": dict(boot_diff(a3, b3, acc_fn), mcnemar=mcnemar(a3, R2=b3)),
        "H2_unsupported_rate_diff_compact_minus_verbose": boot_diff(a3, b3, uns_fn),
        "H2_margin": 0.05}
    # ---- B. robustness (runs 3-7)
    ra, rb = [rows(C17, r) for r in RUNS17], [rows(V17, r) for r in RUNS17]
    per_run = {f"run{r}": {"compact": metrics(x), "verbose": metrics(y),
                           "diff": {k: paired_diff(x, y, k)["mean_diff"] for k in ("prompt_tokens", "latency_s", "energy_kwh")}
                           | {"accuracy": r3(acc_fn(x) - acc_fn(y)), "unsupported_rate": r3(uns_fn(x) - uns_fn(y))}}
               for r, x, y in zip(RUNS17, ra, rb)}
    summ = {}
    for cfg in ("compact", "verbose"):
        summ[cfg] = {}
        for k in ("accuracy", "macro_f1", "fpr", "abstention_rate", "incomplete_rate", "unsupported_claim_rate",
                  "prompt_tokens", "latency_s", "energy_kwh"):
            v = [per_run[f"run{r}"][cfg][k] for r in RUNS17]
            summ[cfg][k] = {"mean": r3(np.mean(v)), "sd": r3(np.std(v, ddof=1)), "min": min(v), "max": max(v)}
    signs = {k: {"compact_lower_in_runs": sum(per_run[f"run{r}"]["diff"][k] < 0 for r in RUNS17), "of": len(RUNS17)}
             for k in ("prompt_tokens", "latency_s", "energy_kwh", "accuracy", "unsupported_rate")}
    A["B_robustness_runs3to7"] = {
        "per_run": per_run, "across_runs": summ, "direction_consistency": signs,
        "detector_accuracy": metrics([dict(r, agent_label=r["detector_pred"], claims=0, unsupported_claims=0) for r in a3])["accuracy"],
        "agreement": {"compact": agreement(ra), "verbose": agreement(rb)},
        "run3_vs_run4": {"compact": cohen({r["case_id"]: r["agent_label"] for r in ra[0]}, {r["case_id"]: r["agent_label"] for r in ra[1]}),
                         "verbose": cohen({r["case_id"]: r["agent_label"] for r in rb[0]}, {r["case_id"]: r["agent_label"] for r in rb[1]})},
        "pooled_per_case_unsupported_diff_compact_minus_verbose": pooled_case_unsupported(ra, rb),
        "pooled_per_case_H2": {k: paired_diff([dict(c, **{k: np.mean([by_case(R)[c["case_id"]][k] for R in ra])}) for c in ra[0]],
                                              [dict(c, **{k: np.mean([by_case(R)[c["case_id"]][k] for R in rb])}) for c in rb[0]], k)
                               for k in ("prompt_tokens", "latency_s", "energy_kwh")},
        "H1_per_run_compact": {f"run{r}": h1(x) for r, x in zip(RUNS17, ra)},
        "majority_vote_exploratory": {"compact": majority(ra), "verbose": majority(rb)}}
    # ---- C. H3
    A["C_H3_diagnostic"] = {"qwen3_1.7b": diag(DIAG17, [3, 4, 5]), "qwen3_4b": diag(DIAG4, [1])}
    # ---- D. exploratory: 4B and CPU determinism
    qa, qb = [rows(C4, r) for r in RUNS4], [rows(V4, r) for r in RUNS4]
    A["D_exploratory"] = {
        "qwen3_4b": {"per_run": {f"run{r}": {"compact": metrics(x), "verbose": metrics(y),
                                              "diff": {k: paired_diff(x, y, k)["mean_diff"] for k in ("prompt_tokens", "latency_s", "energy_kwh")}
                                              | {"accuracy": r3(acc_fn(x) - acc_fn(y)), "unsupported_rate": r3(uns_fn(x) - uns_fn(y))}}
                                  for r, x, y in zip(RUNS4, qa, qb)},
                     "agreement": {"compact": agreement(qa), "verbose": agreement(qb)},
                     "H1_compact_run1": h1(qa[0])}}
    c1, c2 = rows(CPU, 1), rows(CPU, 2)
    gpu_c = [{r["case_id"]: r["agent_label"] for r in R} for R in ra]
    A["D_exploratory"]["cpu_determinism"] = {
        "cases": [{"case_id": r["case_id"], "cpu_run1": r["agent_label"], "cpu_run2": by_case(c2)[r["case_id"]]["agent_label"],
                   "cpu_tokens_equal": (r["prompt_tokens"], r["completion_tokens"]) == (by_case(c2)[r["case_id"]]["prompt_tokens"], by_case(c2)[r["case_id"]]["completion_tokens"]),
                   "gpu_runs3to7": [g.get(r["case_id"]) for g in gpu_c]} for r in c1 if r["case_id"] in by_case(c2)],
        "cpu_same_label": sum(r["agent_label"] == by_case(c2)[r["case_id"]]["agent_label"] for r in c1 if r["case_id"] in by_case(c2)),
        "n": len(c1)}
    # ---- E. mechanism
    A["E_unsupported_claim_mechanism_run3"] = {"compact": failure_types(C17, 3), "verbose": failure_types(V17, 3)}
    # ---- F. run 1 and resources
    A["F_run1_old_laptop"] = {"compact": metrics(rows(C17, 1)), "verbose_partial": metrics(rows(V17, 1))}
    A["F_resource_notes"] = {
        "peak_mem_mb_definition": "peak of (resident memory of the evaluation Python process + all processes whose name "
                                  "contains 'ollama' or 'llama-server'), sampled every 0.2 s; GPU memory is not included; "
                                  "models kept loaded by Ollama (keep_alive 30 min) count while resident",
        "peak_mem_mb_means": {"1.7b_compact_run3": metrics(a3)["peak_mem_mb"], "1.7b_verbose_run3": metrics(b3)["peak_mem_mb"],
                              "4b_compact_run1": metrics(qa[0])["peak_mem_mb"], "4b_verbose_run1": metrics(qb[0])["peak_mem_mb"]}}

    # ---- G. replication on unseen set B (Deviation 6)
    A["G_replication_setB"] = replication_setB(A)
    A["H_deviation7"] = deviation7(A)
    A["I_v12_setC"] = v12_setC(A)
    json.dump(A, open(OUT / "analysis.json", "w"), indent=1, default=str)
    write_md(A)
    print(json.dumps(A, indent=1, default=str)[:3000])


if __name__ == "__main__":
    main()
