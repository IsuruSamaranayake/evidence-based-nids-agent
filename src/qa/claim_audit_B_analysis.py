"""
QA-4B analysis (run after the blind labelling of results/qa/claim_audit_B_BLIND.csv).

Reports, per configuration (compact / verbose), the human-judged unsupported rate re-weighted to the full run 3
(stratified by the validator's verdict, see src/qa/make_claim_audit_B.py), in two views (U only counts as unsupported; P or U counts
as unsupported), plus the compact - verbose difference; and the validator's
agreement with the human on these 32 claims (Cohen's kappa, precision and recall for unsupported claims).
Usage: python src/qa/claim_audit_B_analysis.py -> results/qa/claim_audit_B_analysis.json, .md
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Q = ROOT / "results" / "qa"


def kappa(a, b):
    n = len(a); po = sum(x == y for x, y in zip(a, b)) / n; pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def main():
    rows = list(csv.DictReader(open(Q / "claim_audit_B_BLIND.csv", encoding="utf-8-sig")))
    vcol = next(c for c in rows[0] if c.startswith("your_verdict")); rcol = next(c for c in rows[0] if c.startswith("your_reason"))
    K = json.load(open(Q / "claim_audit_B_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json"))
    lab = {r["claim_id"]: r[vcol].strip().upper()[:1] for r in rows}
    bad = [c for c, h in lab.items() if h not in ("S", "P", "U")]
    if bad:
        raise SystemExit(f"unlabelled or invalid rows: {bad}")
    out = {"n": len(lab), "views": {}}
    for view, unsupported in (("U only counts as unsupported", ("U",)), ("P or U counts as unsupported", ("P", "U"))):
        res = {}
        for cfg, st in K["strata"].items():
            n_all = st["validator_supported"] + st["validator_unsupported"]; est = 0.0; cells = {}
            for vs, n_str in ((True, st["validator_supported"]), (False, st["validator_unsupported"])):
                ids = [c for c, k in K["claims"].items() if k["configuration"] == cfg and k["validator_supported"] == vs]
                share = sum(lab[c] in unsupported for c in ids) / len(ids) if ids else 0.0
                cells["validator_" + ("supported" if vs else "unsupported")] = {"sampled": len(ids), "human_unsupported": sum(lab[c] in unsupported for c in ids)}
                est += (n_str / n_all) * share
            res[cfg] = {"weighted_human_unsupported_rate": round(est, 3), "strata": cells}
        res["compact_minus_verbose"] = round(res["compact"]["weighted_human_unsupported_rate"] - res["verbose"]["weighted_human_unsupported_rate"], 3)
        hum = [lab[c] in unsupported for c in K["claims"]]; val = [not K["claims"][c]["validator_supported"] for c in K["claims"]]
        tp = sum(h and v for h, v in zip(hum, val)); fp = sum((not h) and v for h, v in zip(hum, val)); fn = sum(h and not v for h, v in zip(hum, val))
        res["validator_agreement"] = {"agreement": round(sum(h == v for h, v in zip(hum, val)) / len(hum), 3), "cohen_kappa": round(kappa(hum, val), 3),
                                      "precision_unsupported": round(tp / (tp + fp), 3) if tp + fp else None,
                                      "recall_unsupported": round(tp / (tp + fn), 3) if tp + fn else None}
        out["views"][view] = res
    out["human_counts"] = {k: sum(v == k for v in lab.values()) for k in "SPU"}
    json.dump(out, open(Q / "claim_audit_B_analysis.json", "w"), indent=1)
    md = ["# QA-4B results (blind audit of run-3 claims, compact vs verbose)", "", "```", json.dumps(out, indent=1), "```"]
    open(Q / "claim_audit_B_analysis.md", "w").write("\n".join(md) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
