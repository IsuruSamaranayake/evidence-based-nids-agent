"""
QA-4: agreement between the automatic validator and the blind human audit.

Reads results/qa/claim_audit_BLIND.csv (human labels S / P / U) and
results/qa/claim_audit_validator_verdicts_DO_NOT_OPEN_BEFORE_LABELLING.json (validator supported True/False).
Human "supported" = S (strict view) or S+P (lenient view); both are reported.

Reports: agreement, Cohen's kappa, and for detecting UNSUPPORTED claims (the validator's job): precision, recall.
Usage: python src/qa/validator_agreement.py   -> results/qa/validator_agreement.json, .md
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Q = ROOT / "results" / "qa"


def kappa(a, b):
    n = len(a); po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def main():
    rows = list(csv.DictReader(open(Q / "claim_audit_BLIND.csv", encoding="utf-8-sig")))
    col = next(c for c in rows[0] if c.startswith("your_verdict"))
    rcol = next(c for c in rows[0] if c.startswith("your_reason"))
    ver = {v["claim_id"]: v for v in json.load(open(Q / "claim_audit_validator_verdicts_DO_NOT_OPEN_BEFORE_LABELLING.json"))}
    lab = [(r["claim_id"], r[col].strip().upper()[:1], r[rcol]) for r in rows]
    missing = [c for c, h, _ in lab if h not in ("S", "P", "U")]
    if missing:
        raise SystemExit(f"unlabelled or invalid rows: {missing}")
    out = {"n": len(lab), "human_counts": {k: sum(h == k for _, h, _ in lab) for k in "SPU"}}
    for view, ok in (("strict (S only)", ("S",)), ("lenient (S or P)", ("S", "P"))):
        hum_uns = [h not in ok for _, h, _ in lab]                     # True = human says unsupported
        val_uns = [not ver[c]["validator_supported"] for c, _, _ in lab]
        tp = sum(h and v for h, v in zip(hum_uns, val_uns)); fp = sum((not h) and v for h, v in zip(hum_uns, val_uns))
        fn = sum(h and (not v) for h, v in zip(hum_uns, val_uns))
        out[view] = {"agreement": sum(h == v for h, v in zip(hum_uns, val_uns)) / len(lab),
                     "cohen_kappa": kappa(hum_uns, val_uns),
                     "validator_precision_unsupported": tp / (tp + fp) if tp + fp else None,
                     "validator_recall_unsupported": tp / (tp + fn) if tp + fn else None,
                     "human_unsupported_rate": sum(hum_uns) / len(lab),
                     "validator_unsupported_rate": sum(val_uns) / len(lab),
                     "missed_by_validator": [c for (c, _, _), h, v in zip(lab, hum_uns, val_uns) if h and not v],
                     "flagged_but_human_supported": [c for (c, _, _), h, v in zip(lab, hum_uns, val_uns) if v and not h]}
    json.dump(out, open(Q / "validator_agreement.json", "w"), indent=1)
    L = ["# QA-4: validator vs blind human audit", "", f"{out['n']} claims; human labels {out['human_counts']}.", "",
         "| View | Agreement | Cohen's kappa | Validator precision (unsupported) | Validator recall (unsupported) | Human unsupported rate | Validator unsupported rate |",
         "|---|---|---|---|---|---|---|"]
    for view in ("strict (S only)", "lenient (S or P)"):
        v = out[view]; f = lambda x: "n/a" if x is None else f"{x:.2f}"
        L.append(f"| {view} | {f(v['agreement'])} | {f(v['cohen_kappa'])} | {f(v['validator_precision_unsupported'])} | "
                 f"{f(v['validator_recall_unsupported'])} | {f(v['human_unsupported_rate'])} | {f(v['validator_unsupported_rate'])} |")
    L += ["", "Disagreements (lenient view):",
          f"- unsupported by the human but passed by the validator: {out['lenient (S or P)']['missed_by_validator']}",
          f"- flagged by the validator but supported by the human: {out['lenient (S or P)']['flagged_but_human_supported']}"]
    (Q / "validator_agreement.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
