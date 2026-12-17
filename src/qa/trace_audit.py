"""
Trace audit over every stored evaluation investigation (read-only; added 16 Dec 2026 after the project audit).

1. Context limit: LLM calls whose prompt reached the model's context window (num_ctx). Ollama truncates the input
   of such calls, so the model may not have seen all of it. Threshold: prompt_tokens >= 97% of num_ctx.
2. Follow-up calls: how often the agent made an investigative call beyond the standard procedure, and whether this
   happens more on difficult cases or when the detector margin is small:
     - alt_explain: explain_prediction for a class other than the detector's predicted class;
     - alt_retrieve: retrieve_security_knowledge for an attack class other than the predicted one
       (for a benign prediction: any attack class);
     - repeat_inspect: a second inspect_traffic call (e.g. other features).
3. Example candidates: standard investigations with a follow-up call and a decision of insufficient_evidence or a
   decision that differs from the detector (for the report's "conflicting evidence" example).

Usage:  python src/qa/trace_audit.py
Output: results/qa/trace_audit.json, results/qa/trace_audit.md
"""
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EV = ROOT / "results" / "evaluation"


def num_ctx_of(cfg_name):
    base = cfg_name.split("__")[0]
    p = ROOT / "configs" / f"{base}.json"
    try:
        return int(json.load(open(p)).get("num_ctx", 8192))
    except Exception:  # noqa: BLE001
        return 8192


def main():
    rows = {}
    for f in EV.glob("*/run*/rows.jsonl"):
        for line in open(f, encoding="utf-8"):
            r = json.loads(line)
            rows[r["investigation_id"]] = r
    ctx = defaultdict(lambda: {"investigations": 0, "llm_calls": 0, "calls_at_limit": 0, "investigations_at_limit": 0,
                               "max_prompt_tokens": 0, "num_ctx": None, "affected": []})
    fu = defaultdict(lambda: defaultdict(int))
    examples = []
    for t in sorted(EV.glob("*/run*/investigations/*/trace.jsonl")):
        d = t.parent
        cfg = t.parts[-5]
        run = t.parts[-4]
        iid = d.name
        try:
            ev = [json.loads(line) for line in open(t, encoding="utf-8")]
        except Exception:  # noqa: BLE001
            continue
        n_ctx = num_ctx_of(cfg)
        c = ctx[cfg]; c["num_ctx"] = n_ctx; c["investigations"] += 1
        hits = [e["prompt_tokens"] for e in ev if e.get("event") == "llm_call" and e.get("status") == "ok"]
        c["llm_calls"] += len(hits)
        at = [p for p in hits if p >= 0.97 * n_ctx]
        c["calls_at_limit"] += len(at)
        c["max_prompt_tokens"] = max([c["max_prompt_tokens"]] + hits)
        end = next((e for e in ev if e.get("event") == "investigation_end"), {})
        if at:
            c["investigations_at_limit"] += 1
            c["affected"].append({"run": run, "investigation_id": iid, "prompt_tokens": at,
                                  "status": end.get("status"), "decision": end.get("decision")})
        # follow-up calls (standard, full-evidence runs only)
        if "diagnostic" in cfg or "nodet" in cfg or iid not in rows:
            continue
        r = rows[iid]
        pred = None
        calls = [e for e in ev if e.get("event") == "tool_call"]
        for e in calls:
            if e["tool"] == "run_intrusion_detector" and e["status"] == "ok":
                try:
                    res = json.load(open(d / e["result_file"], encoding="utf-8"))
                    pred = res["summary"]["predicted_class"]; margin = res["summary"]["margin_top1_top2"]
                except Exception:  # noqa: BLE001
                    margin = None
                break
        else:
            margin = None
        pred = pred or r.get("detector_pred")
        args = lambda e: e["arguments"] if isinstance(e.get("arguments"), dict) else {}
        alt_explain = any(e["tool"] == "explain_prediction" and args(e).get("target_class") not in (None, pred)
                          for e in calls)
        alt_retrieve = any(e["tool"] == "retrieve_security_knowledge" and args(e).get("topic") not in
                           (None, pred, "connection_state") for e in calls)
        repeat_inspect = sum(1 for e in calls if e["tool"] == "inspect_traffic") > 1
        follow = alt_explain or alt_retrieve or repeat_inspect
        grp = "difficult" if str(r.get("group", "")).startswith("difficult") else "other"
        mgrp = (None if margin is None else "margin<0.3" if margin < 0.3 else "margin>=0.3")
        for g in (f"group:{grp}", f"{mgrp}" if mgrp else None, "all"):
            if g is None:
                continue
            s = fu[g]
            s["n"] += 1; s["alt_explain"] += alt_explain; s["alt_retrieve"] += alt_retrieve
            s["repeat_inspect"] += repeat_inspect; s["any_follow_up"] += follow
            s["abstain"] += r["agent_label"] == "abstain"
            s["nudged"] += any(e.get("event") == "nudge" for e in ev)
        if (alt_explain or repeat_inspect) and r["status"] == "complete" and (
                r["decision"] == "insufficient_evidence" or r["agent_label"] != r["detector_pred"]):
            examples.append({"config": cfg, "run": run, "investigation_id": iid, "case_id": r["case_id"],
                             "truth": r["label5"], "detector": r["detector_pred"], "margin": margin,
                             "agent": r["agent_label"], "alt_explain": alt_explain, "repeat_inspect": repeat_inspect,
                             "valid": r["valid"], "unsupported_claims": r["unsupported_claims"], "claims": r["claims"]})
    out = {"context_limit": {k: {**v, "affected": v["affected"][:20]} for k, v in sorted(ctx.items())},
           "follow_up_calls": {k: dict(v) for k, v in fu.items()}, "example_candidates": examples}
    (ROOT / "results" / "qa").mkdir(parents=True, exist_ok=True)
    json.dump(out, open(ROOT / "results" / "qa" / "trace_audit.json", "w"), indent=1)
    L = ["# Trace audit", "", "## 1. LLM calls at the context limit (prompt >= 97% of num_ctx; input truncated)", "",
         "| configuration | investigations | LLM calls | calls at limit | investigations at limit | max prompt tokens |",
         "|---|---|---|---|---|---|"]
    for k, v in sorted(ctx.items()):
        L.append(f"| {k} | {v['investigations']} | {v['llm_calls']} | {v['calls_at_limit']} | "
                 f"{v['investigations_at_limit']} | {v['max_prompt_tokens']} |")
    L += ["", "## 2. Follow-up calls (standard runs with detector)", "",
          "| subset | n | any follow-up | alt explain | alt retrieve | repeat inspect | abstain | nudged |",
          "|---|---|---|---|---|---|---|---|"]
    for k in sorted(fu):
        v = fu[k]; n = max(v["n"], 1)
        L.append(f"| {k} | {v['n']} | {v['any_follow_up']} ({v['any_follow_up']/n:.0%}) | {v['alt_explain']} | "
                 f"{v['alt_retrieve']} | {v['repeat_inspect']} | {v['abstain']} | {v['nudged']} |")
    L += ["", f"## 3. Example candidates ({len(examples)})", ""]
    for e in examples[:40]:
        L.append(f"- {e['config']}/{e['run']} {e['investigation_id']} case {e['case_id']}: truth {e['truth']}, "
                 f"detector {e['detector']} (margin {e['margin']}), agent {e['agent']}, alt_explain {e['alt_explain']}, "
                 f"repeat_inspect {e['repeat_inspect']}, valid {e['valid']}, unsupported {e['unsupported_claims']}/{e['claims']}")
    open(ROOT / "results" / "qa" / "trace_audit.md", "w", encoding="utf-8").write("\n".join(L) + "\n")
    print("\n".join(L[:60]))


if __name__ == "__main__":
    main()
