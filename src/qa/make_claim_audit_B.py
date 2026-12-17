"""
QA-4B: blind human audit of claims from the PRIMARY run (run 3), compact vs verbose.

Purpose (see notes/qa4b_plan.md, written before labelling):
  1. Does a human, blind to the configuration, also find more unsupported claims in the compact configuration?
  2. How well does the automatic validator agree with the human on these claims (second sample after QA-4)?

Sampling (fixed seed 7): per configuration, 8 claims the validator marked supported and 8 it marked unsupported
(stratified, so that both verdicts are represented). Stratum sizes are stored, so per-configuration rates can be
re-weighted to the full run (estimate = sum over strata of stratum share x human-unsupported share in the sample).
Blinding: the sheet shows no configuration, investigation id or validator verdict; rows are shuffled. Every cited
evidence item is rendered with the same function for both configurations from evidence.json. Residual cue: knowledge
passages are shorter in the compact configuration (clipped to 70 words), because that is the evidence the agent saw.

Usage: python src/qa/make_claim_audit_B.py
  -> results/qa/claim_audit_B_BLIND.csv, results/qa/claim_audit_B_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json
"""
import csv
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
E = ROOT / "results" / "evaluation"
Q = ROOT / "results" / "qa"
CONFIGS = {"compact": "agent_qwen3_1.7b", "verbose": "agent_qwen3_1.7b_verbose"}
RUN, PER_STRATUM, SEED = 3, 8, 7


def render(item):
    c = item.get("content", {})
    if isinstance(c, dict):
        if "text" in c:
            head = ", ".join(f"{k}={v}" for k, v in c.items() if k != "text")
            return f"{item['evidence_id']}: {head} | text: {c['text']}"
        return f"{item['evidence_id']}: " + "; ".join(f"{k}={v}" for k, v in c.items())
    return f"{item['evidence_id']}: {c}"


def main():
    rnd = random.Random(SEED); rows, key, strata = [], {}, {}
    for cfg, tag in CONFIGS.items():
        pool = {True: [], False: []}
        for line in open(E / tag / f"run{RUN}" / "rows.jsonl", encoding="utf-8"):
            r = json.loads(line); d = E / tag / f"run{RUN}" / "investigations" / r["investigation_id"]
            ev = json.load(open(d / "evidence.json", encoding="utf-8"))
            for cl in json.load(open(d / "validation.json", encoding="utf-8")).get("claims", []):
                pool[bool(cl["supported"])].append((r, cl, ev))
        strata[cfg] = {"validator_supported": len(pool[True]), "validator_unsupported": len(pool[False])}
        for verdict, items in pool.items():
            for r, cl, ev in rnd.sample(items, min(PER_STRATUM, len(items))):
                cited = [render(ev[i]) if i in ev else f"{i}: (not found in this investigation's evidence)"
                         for i in cl["evidence_ids"]]
                rows.append({"case_id": r["case_id"], "agent_decision": f"{r['decision']} / {r.get('suspected_class')}",
                             "section": cl["section"], "statement": cl["statement"], "cited_evidence": "\n".join(cited),
                             "_cfg": cfg, "_inv": r["investigation_id"], "_index": cl["index"], "_validator": verdict})
    rnd.shuffle(rows)
    vcol, rcol = "your_verdict (S=supported, P=partly, U=unsupported)", "your_reason (short)"
    with open(Q / "claim_audit_B_BLIND.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=["claim_id", "case_id", "agent_decision", "section", "statement",
                                           "cited_evidence", vcol, rcol])
        w.writeheader()
        for i, r in enumerate(rows, 1):
            cid = f"B{i:02d}"
            key[cid] = {"configuration": r["_cfg"], "investigation_id": r["_inv"], "claim_index": r["_index"],
                        "validator_supported": r["_validator"]}
            w.writerow({"claim_id": cid, "case_id": r["case_id"], "agent_decision": r["agent_decision"],
                        "section": r["section"], "statement": r["statement"], "cited_evidence": r["cited_evidence"],
                        vcol: "", rcol: ""})
    json.dump({"run": RUN, "seed": SEED, "per_stratum": PER_STRATUM, "strata": strata, "claims": key},
              open(Q / "claim_audit_B_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json", "w"), indent=1)
    print(len(rows), "claims;", strata)


if __name__ == "__main__":
    main()
