"""
Analysis of the detector-anchored agent (v13). Written 16 Dec 2026 before any v13 run (plan:
notes/part4_anchored_plan.md); applied unchanged after the runs.

Per set (E = sealed confirmation, D = development check):
  - majority vote over runs 1-3 per case (ties -> label of the lowest run, as for set D);
  - accuracy (abstain = wrong), macro-F1, benign FPR, abstention, for v13, the paired baseline (compact v11, set E
    only), and the detector;
  - exact McNemar tests: v13 vs baseline (primary, set E) and v13 vs detector;
  - correct detector decisions lost (changed / abstained) and detector errors fixed;
  - low-margin cases (detector margin < 0.3): accuracy of v13 vs detector;
  - detector_check: how often "conflicting" was raised on detector errors vs on correct detector decisions;
  - evidence and resources: unsupported-claim rate (v1, and v2 when validation_v2.json exists), tokens, latency,
    energy per investigation.
Usage: python src/analyze_anchored.py  ->  results/evaluation/analysis/anchored.json and anchored.md
"""
import collections
import json
from pathlib import Path

from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "results" / "evaluation"
CLS = ["benign", "bruteforce", "flood", "probe", "web"]
TAU = 0.3


def load_runs(folder):
    runs = {}
    for k in (1, 2, 3):
        f = EV / folder / f"run{k}" / "rows.jsonl"
        if f.exists():
            runs[k] = {}
            for line in open(f, encoding="utf-8"):
                r = json.loads(line)
                runs[k][r["case_id"]] = r
    return runs


def majority(runs, cases):
    out = {}
    for c in cases:
        labs = [runs[k][c]["agent_label"] for k in sorted(runs) if c in runs[k]]
        if not labs:
            continue
        cnt = collections.Counter(labs); top = max(cnt.values())
        out[c] = next(x for x in labs if cnt[x] == top)
    return out


def f1_macro(y, p):
    s = 0.0
    for c in CLS:
        tp = sum(a == c and b == c for a, b in zip(y, p)); fp = sum(a != c and b == c for a, b in zip(y, p))
        fn = sum(a == c and b != c for a, b in zip(y, p))
        pr = tp / (tp + fp) if tp + fp else 0.0; rc = tp / (tp + fn) if tp + fn else 0.0
        s += 2 * pr * rc / (pr + rc) if pr + rc else 0.0
    return s / len(CLS)


def scores(truth, pred, cases):
    y = [truth[c] for c in cases]; p = [pred.get(c, "abstain") for c in cases]
    ben = [i for i, t in enumerate(y) if t == "benign"]
    return {"n": len(cases), "accuracy": round(sum(a == b for a, b in zip(y, p)) / len(y), 4),
            "f1_macro": round(f1_macro(y, p), 4),
            "fpr_benign": round(sum(p[i] not in ("benign", "abstain") for i in ben) / len(ben), 4) if ben else None,
            "abstention": round(sum(x == "abstain" for x in p) / len(p), 4)}


def mcnemar(truth, a, b, cases):
    a_only = sum(a.get(c) == truth[c] and b.get(c) != truth[c] for c in cases)
    b_only = sum(b.get(c) == truth[c] and a.get(c) != truth[c] for c in cases)
    p = binomtest(a_only, a_only + b_only, 0.5).pvalue if a_only + b_only else 1.0
    return {"first_right_second_wrong": a_only, "second_right_first_wrong": b_only, "exact_p": float(p)}


def evidence_and_cost(runs, folder_name):
    agg = collections.defaultdict(float); n = 0; claims = unsup = 0; v2c = v2u = 0
    checks = []
    for k, rs in runs.items():
        for c, r in rs.items():
            n += 1
            for m in ("prompt_tokens", "latency_s", "energy_kwh"):
                agg[m] += r.get(m) or 0
            claims += r["claims"]; unsup += r["unsupported_claims"]
            folder = EV / folder_name / f"run{k}" / "investigations" / r["investigation_id"]
            v2 = folder / "validation_v2.json"
            if v2.exists():
                cl = json.load(open(v2, encoding="utf-8")).get("claims", [])
                v2c += len(cl); v2u += sum(not x.get("supported") for x in cl)
            a = json.load(open(folder / "assessment.json", encoding="utf-8"))["assessment"]
            checks.append((c, k, a.get("detector_check")))
    return ({m: round(v / max(n, 1), 6) for m, v in agg.items()} |
            {"investigations": n, "unsupported_v1": round(unsup / max(claims, 1), 4),
             "unsupported_v2": round(v2u / v2c, 4) if v2c else None}), checks


def analyse(set_name, anchored_folder, baseline_folder=None):
    A = load_runs(anchored_folder)
    if not A:
        return None
    cases = sorted(set().union(*[set(v) for v in A.values()]))
    any_row = {c: next(A[k][c] for k in sorted(A) if c in A[k]) for c in cases}
    truth = {c: any_row[c]["label5"] for c in cases}; det = {c: any_row[c]["detector_pred"] for c in cases}
    case_meta = {c["case_id"]: c for c in json.load(open(ROOT / "configs" / (
        "eval_cases_setE_SEALED.json" if set_name == "E" else "eval_cases_setD_typical.json")))["cases"]}
    margin = {c: case_meta[c]["detector_margin"] for c in cases}
    mA = majority(A, cases)
    res = {"set": set_name, "runs": sorted(A), "detector": scores(truth, det, cases), "anchored": scores(truth, mA, cases),
           "anchored_per_run": {k: scores(truth, {c: A[k][c]["agent_label"] for c in A[k]}, sorted(A[k])) for k in A},
           "anchored_vs_detector": mcnemar(truth, mA, det, cases)}
    res["detector_right_anchored_wrong"] = {
        "changed": sum(det[c] == truth[c] and mA[c] not in (truth[c], "abstain") for c in cases),
        "abstained": sum(det[c] == truth[c] and mA[c] == "abstain" for c in cases),
        "detector_errors": sum(det[c] != truth[c] for c in cases),
        "detector_errors_fixed": sum(det[c] != truth[c] and mA[c] == truth[c] for c in cases)}
    low = [c for c in cases if margin[c] < TAU]
    res["low_margin"] = {"n": len(low), "detector": scores(truth, det, low) if low else None,
                         "anchored": scores(truth, mA, low) if low else None}
    res["anchored_evidence_cost"], checks = evidence_and_cost(A, anchored_folder)
    conf = [(c, k) for c, k, ch in checks if ch == "conflicting"]
    res["detector_check"] = {
        "investigations": len(checks), "conflicting": len(conf),
        "conflicting_on_detector_error": sum(det[c] != truth[c] for c, _ in conf),
        "detector_error_investigations": sum(det[c] != truth[c] for c, _, _ in checks),
        "missing": sum(ch is None for _, _, ch in checks)}
    if baseline_folder:
        B = load_runs(baseline_folder)
        if B:
            mB = majority(B, cases)
            res["baseline"] = scores(truth, mB, cases)
            res["baseline_per_run"] = {k: scores(truth, {c: B[k][c]["agent_label"] for c in B[k]}, sorted(B[k])) for k in B}
            res["anchored_vs_baseline"] = mcnemar(truth, mA, mB, cases)
            res["baseline_low_margin"] = scores(truth, mB, low) if low else None
            res["baseline_evidence_cost"], _ = evidence_and_cost(B, baseline_folder)
    return res


def main():
    out = {"E": analyse("E", "agent_qwen3_1.7b_anchored__setE", "agent_qwen3_1.7b__setE"),
           "D": analyse("D", "agent_qwen3_1.7b_anchored__setD")}
    if out["D"]:
        B = load_runs("agent_qwen3_1.7b__setD")
        cases = sorted(set().union(*[set(v) for v in load_runs("agent_qwen3_1.7b_anchored__setD").values()]))
        if B:
            truth = {c: next(B[k][c] for k in sorted(B) if c in B[k])["label5"] for c in cases}
            out["D"]["earlier_v11_compact_on_D"] = scores(truth, majority(B, cases), cases)
    p = EV / "analysis"; p.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(p / "anchored.json", "w"), indent=1)
    L = ["# Detector-anchored agent (v13)", ""]
    for s, r in out.items():
        if not r:
            L.append(f"## Set {s}: no runs yet"); continue
        L += [f"## Set {s} (runs {r['runs']})", "",
              "| | accuracy | macro-F1 | benign FPR | abstention |", "|---|---|---|---|---|"]
        for name in ("detector", "anchored", "baseline", "earlier_v11_compact_on_D"):
            if name in r and r[name]:
                v = r[name]; L.append(f"| {name} | {v['accuracy']} | {v['f1_macro']} | {v['fpr_benign']} | {v['abstention']} |")
        L += ["", f"- anchored vs detector: {r['anchored_vs_detector']}",
              f"- anchored vs baseline: {r.get('anchored_vs_baseline')}",
              f"- detector right, anchored wrong / detector errors fixed: {r['detector_right_anchored_wrong']}",
              f"- low-margin cases: {r['low_margin']}; baseline: {r.get('baseline_low_margin')}",
              f"- detector_check: {r['detector_check']}",
              f"- anchored evidence and cost: {r['anchored_evidence_cost']}",
              f"- baseline evidence and cost: {r.get('baseline_evidence_cost')}",
              f"- per run anchored: {r['anchored_per_run']}", f"- per run baseline: {r.get('baseline_per_run')}", ""]
    (p / "anchored.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
