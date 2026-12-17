"""
QA-5: blind human audit of claims from SEALED set C, v11 (compact) vs v12 (validator in the loop).

Why (notes/v12_plan.md): v12 is optimised against the same validator that scores it, so a lower validator-judged
unsupported rate is partly guaranteed by construction (Goodhart). The conclusion about faithfulness therefore rests on
this blind human audit, which uses the same design and rules as QA-4B (results/qa/claim_audit_B_GUIDE.md).

Sampling (fixed seed 11): claims of all 3 set-C runs are pooled per version; per version, 8 claims the validator marked
supported and 8 it marked unsupported (stratified); stratum sizes are stored so per-version rates can be re-weighted
(estimate = sum over strata of stratum share x human-unsupported share in the sample). If a stratum has fewer than 8
claims, all of them are taken. Blinding: no version, investigation id, run or validator verdict on the sheet; rows are
shuffled; cited evidence is rendered with the same function for both versions from evidence.json.

Usage: python src/qa/make_claim_audit_C.py
  -> results/qa/claim_audit_C_BLIND.csv, results/qa/claim_audit_C_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json
  (--v11-tag/--v12-tag/--runs/--out-prefix exist only for testing the script on other runs)
"""
import argparse
import csv
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
E = ROOT / "results" / "evaluation"
Q = ROOT / "results" / "qa"
PER_STRATUM, SEED = 8, 11


def render(item):
    c = item.get("content", {})
    if isinstance(c, dict):
        if "text" in c:
            head = ", ".join(f"{k}={v}" for k, v in c.items() if k != "text")
            return f"{item['evidence_id']}: {head} | text: {c['text']}"
        return f"{item['evidence_id']}: " + "; ".join(f"{k}={v}" for k, v in c.items())
    return f"{item['evidence_id']}: {c}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v11-tag", default="agent_qwen3_1.7b__setC"); ap.add_argument("--v12-tag", default="agent_qwen3_1.7b_v12__setC")
    ap.add_argument("--runs", default="1,2,3"); ap.add_argument("--out-prefix", default="claim_audit_C")
    a = ap.parse_args(); runs = [int(x) for x in a.runs.split(",")]
    configs = {"v11": a.v11_tag, "v12": a.v12_tag}
    rnd = random.Random(SEED); rows, key, strata = [], {}, {}
    for cfg, tag in configs.items():
        pool = {True: [], False: []}
        for run in runs:
            f = E / tag / f"run{run}" / "rows.jsonl"
            if not f.exists():
                raise SystemExit(f"missing {f.relative_to(ROOT)}")
            for line in open(f, encoding="utf-8"):
                if not line.strip():
                    continue
                r = json.loads(line); d = E / tag / f"run{run}" / "investigations" / r["investigation_id"]
                ev = json.load(open(d / "evidence.json", encoding="utf-8"))
                for cl in json.load(open(d / "validation.json", encoding="utf-8")).get("claims", []):
                    pool[bool(cl["supported"])].append((run, r, cl, ev))
        strata[cfg] = {"validator_supported": len(pool[True]), "validator_unsupported": len(pool[False])}
        for verdict, items in pool.items():
            for run, r, cl, ev in rnd.sample(items, min(PER_STRATUM, len(items))):
                cited = [render(ev[i]) if i in ev else f"{i}: (not found in this investigation's evidence)" for i in cl["evidence_ids"]]
                rows.append({"case_id": r["case_id"], "agent_decision": f"{r['decision']} / {r.get('suspected_class')}",
                             "section": cl["section"], "statement": cl["statement"], "cited_evidence": "\n".join(cited),
                             "_cfg": cfg, "_run": run, "_inv": r["investigation_id"], "_index": cl["index"], "_validator": verdict})
    rnd.shuffle(rows)
    vcol, rcol = "your_verdict (S=supported, P=partly, U=unsupported)", "your_reason (short)"
    with open(Q / f"{a.out_prefix}_BLIND.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=["claim_id", "case_id", "agent_decision", "section", "statement", "cited_evidence", vcol, rcol])
        w.writeheader()
        for i, r in enumerate(rows, 1):
            cid = f"C{i:02d}"
            key[cid] = {"configuration": r["_cfg"], "run": r["_run"], "investigation_id": r["_inv"], "claim_index": r["_index"],
                        "validator_supported": r["_validator"]}
            w.writerow({"claim_id": cid, "case_id": r["case_id"], "agent_decision": r["agent_decision"], "section": r["section"],
                        "statement": r["statement"], "cited_evidence": r["cited_evidence"], vcol: "", rcol: ""})
    json.dump({"runs": runs, "seed": SEED, "per_stratum": PER_STRATUM, "strata": strata, "claims": key, "tags": configs},
              open(Q / f"{a.out_prefix}_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json", "w"), indent=1)
    print(len(rows), "claims;", strata)


if __name__ == "__main__":
    main()
