"""
Local LLM judge (QA-4 extension). Plan: notes/qa_llm_judge_plan.md (written before the run).
For every claim in results/qa/claim_audit_BLIND.csv the local model gets ONLY: the labelling rules (the same guide the
human used), the statement and its cited evidence. It never sees the human labels (those columns are dropped on
reading) or the validator's verdicts. Output is constrained to {"verdict": S|P|U, "reason": str}; temperature 0.
Usage: python src/qa/llm_judge.py --model ministral-3:3b --run 1
       -> results/qa/llm_judge/<model>_run<k>.json
"""
import argparse
import csv
import json
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Q = ROOT / "results" / "qa"
RULES = """You audit claims written by a network-security agent. Decide whether ONE claim is backed by the evidence cited next to it.
Use ONLY the cited evidence lines; ignore your own knowledge.

Verdicts:
S (supported): every factual part of the claim is backed by the cited evidence.
P (partly supported): the main point is backed, but one smaller part is not (an extra value not in the evidence, an exaggeration, a second clause with no support).
U (unsupported): the main point is not backed by the cited evidence, contradicts it, or relies on evidence that is not cited.

Rules:
1. Numbers: every number in the claim must appear in the cited evidence (rounding is fine).
2. High/low/large/normal: compare with the benign reference in the evidence. "within benign 5-95% range" means normal, so calling that value high, low or unusual is not backed. "above benign 95th percentile" means high.
3. Attack interpretations ("consistent with brute force", "indicates a flood"): need a cited knowledge passage about THAT attack AND observed values of this connection that fit it.
4. Detector or SHAP statements are backed only by detector (score, predicted class) or SHAP lines; they explain the model, not proof of an attack.
5. Lines from Zeek documentation (ZEEK-CONN-STATE-...) are definitions of a state; they do not show which state this connection has. Observations of this connection are lines such as "feature = value", "conn_state=X share of training flows", or SHAP "conn_state_X (value 1)".
6. Hedged words ("may", "could") are fine if the evidence makes the possibility reasonable.
First find the claim's main point, check each part, then answer."""
SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string", "enum": ["S", "P", "U"]},
                                           "reason": {"type": "string"}}, "required": ["verdict", "reason"]}


def ask(model, statement, evidence, think):
    body = {"model": model, "stream": False, "format": SCHEMA, "options": {"temperature": 0, "seed": 0, "num_ctx": 8192},
            "messages": [{"role": "system", "content": RULES},
                         {"role": "user", "content": f"CLAIM:\n{statement}\n\nCITED EVIDENCE:\n{evidence}\n\nAnswer as JSON with verdict and a short reason."}]}
    if think is not None:
        body["think"] = think
    req = urllib.request.Request("http://localhost:11434/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        out = json.loads(r.read())
    return json.loads(out["message"]["content"]), out.get("prompt_eval_count"), out.get("eval_count")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--model", required=True); a.add_argument("--run", type=int, default=1)
    a.add_argument("--sheet", default="claim_audit_BLIND.csv")
    a = a.parse_args()
    think = False if a.model.startswith("qwen3") else None
    rows = list(csv.DictReader(open(Q / a.sheet, encoding="utf-8-sig")))
    claims = [{"claim_id": r["claim_id"], "statement": r["statement"], "cited_evidence": r["cited_evidence"]} for r in rows]
    outdir = Q / "llm_judge"; outdir.mkdir(exist_ok=True)
    res = []
    for c in claims:
        t0 = time.time()
        for attempt in range(3):
            try:
                j, pt, ct = ask(a.model, c["statement"], c["cited_evidence"], think)
                break
            except Exception as e:  # noqa: BLE001
                j, pt, ct = {"verdict": None, "reason": f"error: {e}"}, None, None
                time.sleep(5)
        res.append({"claim_id": c["claim_id"], "verdict": j.get("verdict"), "reason": j.get("reason"),
                    "prompt_tokens": pt, "completion_tokens": ct, "latency_s": round(time.time() - t0, 2)})
        print(c["claim_id"], j.get("verdict"), (j.get("reason") or "")[:90], flush=True)
    tag = a.model.replace(":", "_").replace("/", "_")
    json.dump({"model": a.model, "run": a.run, "sheet": a.sheet, "rules": RULES, "results": res},
              open(outdir / f"{Path(a.sheet).stem}__{tag}_run{a.run}.json", "w"), indent=1)


if __name__ == "__main__":
    main()
