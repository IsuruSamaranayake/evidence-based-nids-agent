"""
Output-cap test of the anchored agent: v13 (1,024 output tokens per LLM call) vs v13b (2,048). Written 16 Dec 2026
~20:50 before any v13b run (plan: notes/part4_cap_plan.md); applied unchanged after the runs.

Set F (sealed; v13 and v13b paired, alternating, 3 runs):
  - H-B1 (primary): fewer incomplete investigations with v13b; exact McNemar on the 300 paired (run, case)
    investigations, complete vs incomplete.
  - H-B2: v13b majority-vote accuracy within 0.03 of the detector (the H-A2 criterion), and v13b accuracy >= v13.
  - descriptive: accuracy / macro-F1 / benign FPR / abstention for detector, v13, v13b; exact McNemar v13b vs v13 and
    v13b vs detector (majority vote); labels differing from the detector; unsupported claims (v1, v2); tokens,
    latency, energy; reasons for incompleteness.
Set E (secondary; v13b only, 3 runs): the same table next to the stored v13 and v11 runs on set E.
Diagnostic (set D failures): completion count only.
Usage: python src/analyze_cap.py  ->  results/evaluation/analysis/cap.json, cap.md
"""
import json
from pathlib import Path

import analyze_anchored as A   # same majority vote, scores and McNemar as the v13 analysis
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "results" / "evaluation"
V13, V13B, V11 = "agent_qwen3_1.7b_anchored", "agent_qwen3_1.7b_anchored_cap2048", "agent_qwen3_1.7b"


def evid_cost(runs, folder):
    n = claims = unsup = v2c = v2u = 0; tok = lat = en = 0.0; inc = {}; diff = 0
    for k, rs in runs.items():
        for c, r in rs.items():
            n += 1; tok += r["prompt_tokens"]; lat += r["latency_s"]; en += r["energy_kwh"] or 0
            claims += r["claims"]; unsup += r["unsupported_claims"]
            if r["status"] != "complete":
                inc[str(r.get("incomplete_reason"))] = inc.get(str(r.get("incomplete_reason")), 0) + 1
            elif r["agent_label"] != r["detector_pred"]:
                diff += 1
            v2 = EV / folder / f"run{k}" / "investigations" / r["investigation_id"] / "validation_v2.json"
            if v2.exists():
                cl = json.load(open(v2, encoding="utf-8")).get("claims", [])
                v2c += len(cl); v2u += sum(not x.get("supported") for x in cl)
    return {"investigations": n, "incomplete": sum(inc.values()), "incomplete_reasons": inc,
            "complete_label_differs_from_detector": diff, "prompt_tokens": round(tok / n), "latency_s": round(lat / n, 2),
            "energy_wh": round(1000 * en / n, 4), "unsupported_v1": round(unsup / max(claims, 1), 4),
            "unsupported_v2": round(v2u / v2c, 4) if v2c else None}


def table(set_tag, case_file, folders):
    runs = {name: A.load_runs(f"{f}__{set_tag}") for name, f in folders.items()}
    runs = {k: v for k, v in runs.items() if v}
    if not runs:
        return None
    first = next(iter(runs.values()))
    cases = sorted(set().union(*[set(v) for v in first.values()]))
    row = {c: next(first[k][c] for k in sorted(first) if c in first[k]) for c in cases}
    truth = {c: row[c]["label5"] for c in cases}; det = {c: row[c]["detector_pred"] for c in cases}
    maj = {name: A.majority(r, cases) for name, r in runs.items()}
    out = {"set": set_tag, "detector": A.scores(truth, det, cases),
           "configs": {name: {"majority": A.scores(truth, maj[name], cases),
                              "per_run": {k: A.scores(truth, {c: r[k][c]["agent_label"] for c in r[k]}, sorted(r[k]))
                                          for k in r},
                              "vs_detector": A.mcnemar(truth, maj[name], det, cases),
                              "evidence_cost": evid_cost(r, f"{folders[name]}__{set_tag}")}
                       for name, r in runs.items()}}
    if "v13" in maj and "v13b" in maj:
        out["v13b_vs_v13_accuracy"] = A.mcnemar(truth, maj["v13b"], maj["v13"], cases)
        a, b = runs["v13"], runs["v13b"]
        only_v13b = sum(1 for k in a for c in a[k] if k in b and c in b[k]
                        and a[k][c]["status"] != "complete" and b[k][c]["status"] == "complete")
        only_v13 = sum(1 for k in a for c in a[k] if k in b and c in b[k]
                       and a[k][c]["status"] == "complete" and b[k][c]["status"] != "complete")
        p = binomtest(only_v13b, only_v13b + only_v13, 0.5).pvalue if only_v13b + only_v13 else 1.0
        out["H_B1_completion"] = {"complete_only_with_v13b": only_v13b, "complete_only_with_v13": only_v13,
                                  "exact_p": float(p)}
        out["H_B2"] = {"v13b_gap_to_detector": round(out["detector"]["accuracy"]
                                                     - out["configs"]["v13b"]["majority"]["accuracy"], 4),
                       "v13b_minus_v13": round(out["configs"]["v13b"]["majority"]["accuracy"]
                                               - out["configs"]["v13"]["majority"]["accuracy"], 4)}
    return out


def main():
    res = {"F": table("setF", "eval_cases_setF_SEALED.json", {"v13": V13, "v13b": V13B}),
           "E": table("setE", "eval_cases_setE_SEALED.json", {"v13b": V13B, "v13": V13, "v11": V11})}
    diag = A.load_runs(f"{V13B}__diagcap")
    res["diagnostic_setD_failures"] = ({k: sum(r["status"] == "complete" for r in v.values()) for k, v in diag.items()}
                                       if diag else None)
    p = EV / "analysis"; p.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(p / "cap.json", "w"), indent=1)
    L = ["# Output-cap test: v13 (1,024) vs v13b (2,048)", "",
         f"Diagnostic (9 set D cases that hit the cap): complete with v13b = {res['diagnostic_setD_failures']}", ""]
    for s in ("F", "E"):
        r = res[s]
        if not r:
            L.append(f"## Set {s}: no runs"); continue
        L += [f"## Set {s}", "", "| | accuracy | macro-F1 | benign FPR | abstention | incomplete | unsupported v1/v2 | tokens | latency s | energy Wh |",
              "|---|---|---|---|---|---|---|---|---|---|",
              f"| detector | {r['detector']['accuracy']} | {r['detector']['f1_macro']} | {r['detector']['fpr_benign']} | 0 | - | - | - | - | - |"]
        for name, v in r["configs"].items():
            m, e = v["majority"], v["evidence_cost"]
            L.append(f"| {name} | {m['accuracy']} | {m['f1_macro']} | {m['fpr_benign']} | {m['abstention']} | "
                     f"{e['incomplete']}/{e['investigations']} | {e['unsupported_v1']}/{e['unsupported_v2']} | "
                     f"{e['prompt_tokens']} | {e['latency_s']} | {e['energy_wh']} |")
        L += [""] + [f"- {name}: per run {v['per_run']}; vs detector {v['vs_detector']}; incomplete reasons "
                     f"{v['evidence_cost']['incomplete_reasons']}; complete labels differing from detector "
                     f"{v['evidence_cost']['complete_label_differs_from_detector']}" for name, v in r["configs"].items()]
        for key in ("H_B1_completion", "H_B2", "v13b_vs_v13_accuracy"):
            if key in r:
                L.append(f"- {key}: {r[key]}")
        L.append("")
    (p / "cap.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
