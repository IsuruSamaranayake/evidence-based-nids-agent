"""
Three-way comparison for QA-4: rule-based validator vs blind human audit vs local LLM judges.
Plan: notes/qa_llm_judge_plan.md. Human labels are the reference. Reports, per judge run:
 - 3-class agreement and Cohen's kappa with the human (S/P/U);
 - binary agreement and kappa with the human for "unsupported", strict (S only = supported) and lenient (S or P);
 - run-to-run consistency of each LLM judge (run 1 vs run 2);
 - the validator in the same binary views, for comparison.
Usage: python src/qa/llm_judge_compare.py -> results/qa/llm_judge/comparison.json, .md
"""
import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Q = ROOT / "results" / "qa"
J = Q / "llm_judge"


def kappa_cat(a, b):
    n = len(a); cats = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[c] * cb[c] for c in cats) / n / n
    return round((po - pe) / (1 - pe), 3) if pe < 1 else 1.0


def binview(labels, ok):
    return [lab not in ok for lab in labels]  # True = unsupported


def main():
    rows = list(csv.DictReader(open(Q / "claim_audit_BLIND.csv", encoding="utf-8-sig")))
    col = next(c for c in rows[0] if c.startswith("your_verdict"))
    ids = [r["claim_id"] for r in rows]
    human = [r[col].strip().upper()[:1] for r in rows]
    ver = {v["claim_id"]: v for v in json.load(open(Q / "claim_audit_validator_verdicts_DO_NOT_OPEN_BEFORE_LABELLING.json"))}
    val_uns = [not ver[c]["validator_supported"] for c in ids]
    out = {"n": len(ids), "human_counts": dict(Counter(human)), "judges": {}, "validator": {}}
    for view, ok in (("strict", ("S",)), ("lenient", ("S", "P"))):
        h = binview(human, ok)
        out["validator"][view] = {"agreement": round(sum(x == y for x, y in zip(h, val_uns)) / len(ids), 3),
                                  "kappa": kappa_cat(h, val_uns)}
    runs = {}
    for f in sorted(J.glob("claim_audit_BLIND__*_run*.json")):
        d = json.load(open(f)); m = {x["claim_id"]: x["verdict"] for x in d["results"]}
        lab = [m.get(c) or "U" for c in ids]  # a failed call counts as U (reported)
        failed = [c for c in ids if not m.get(c)]
        key = f.stem.split("__", 1)[1]
        runs.setdefault(d["model"], {})[d["run"]] = lab
        e = {"model": d["model"], "run": d["run"], "counts": dict(Counter(lab)), "failed_calls": failed,
             "agree3_with_human": round(sum(x == y for x, y in zip(lab, human)) / len(ids), 3),
             "kappa3_with_human": kappa_cat(lab, human)}
        for view, ok in (("strict", ("S",)), ("lenient", ("S", "P"))):
            h, j = binview(human, ok), binview(lab, ok)
            e[view] = {"agreement": round(sum(x == y for x, y in zip(h, j)) / len(ids), 3), "kappa": kappa_cat(h, j),
                       "agree_with_validator": round(sum(x == y for x, y in zip(j, val_uns)) / len(ids), 3)}
        out["judges"][key] = e
    out["consistency"] = {m: {"run1_vs_run2_exact": round(sum(x == y for x, y in zip(r[1], r[2])) / len(ids), 3)}
                          for m, r in runs.items() if 1 in r and 2 in r}
    json.dump(out, open(J / "comparison.json", "w"), indent=1)
    L = ["# QA-4 three-way comparison: validator vs human vs local LLM judges", "",
         f"{len(ids)} claims; human labels {out['human_counts']} (reference).", "",
         "| Judge | 3-class agreement | 3-class kappa | Strict agreement / kappa | Lenient agreement / kappa |", "|---|---|---|---|---|",
         f"| Rule-based validator | - | - | {out['validator']['strict']['agreement']} / {out['validator']['strict']['kappa']} | "
         f"{out['validator']['lenient']['agreement']} / {out['validator']['lenient']['kappa']} |"]
    for k, e in out["judges"].items():
        L.append(f"| {k} | {e['agree3_with_human']} | {e['kappa3_with_human']} | {e['strict']['agreement']} / {e['strict']['kappa']} | "
                 f"{e['lenient']['agreement']} / {e['lenient']['kappa']} |")
    L += ["", "Run-to-run consistency: " + json.dumps(out["consistency"])]
    (J / "comparison.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
