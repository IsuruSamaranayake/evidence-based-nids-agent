"""Render the readable incident report (report.md) from assessment.json, evidence.json and validation.json."""
import json
from pathlib import Path


def render(inv_dir):
    d = Path(inv_dir)
    A = json.load(open(d / "assessment.json")); ev = json.load(open(d / "evidence.json"))
    V = json.load(open(d / "validation.json")) if (d / "validation.json").exists() else None
    a = A["assessment"]; u = A["usage"]
    dec = {"benign": "BENIGN", "attack": "ATTACK", "insufficient_evidence": "INSUFFICIENT EVIDENCE"}.get(a.get("decision"), "?")
    L = [f"# Incident report: case {A['case_id']}", "",
         f"- Investigation ID: `{A['investigation_id']}` ({A['label']} run, configuration `{A['config']}`)",
         f"- Model: {A['llm'].get('model')} ({A['llm'].get('parameter_size', '')} {A['llm'].get('quantization', '')}), "
         f"Ollama {A['llm'].get('ollama_version', 'n/a')}",
         f"- Investigation status: **{A['status']}**" + (f" ({A['incomplete_reason']})" if A.get("incomplete_reason") else ""),
         "", "## Decision", "",
         f"| Decision | Suspected class | Severity |", "|---|---|---|",
         f"| **{dec}** | {a.get('suspected_class', 'none')} | {a.get('severity', 'none')} |", ""]

    def section(title, items):
        L.extend([f"## {title}", ""])
        if not items:
            L.extend(["(none)", ""]); return
        for i, it in enumerate(items, 1):
            if isinstance(it, dict):
                L.append(f"{i}. {it.get('statement', '')} [{', '.join(it.get('evidence_ids') or [])}]")
            else:
                L.append(f"{i}. {it}")
        L.append("")
    section("Key findings (observed behaviour and model evidence)", a.get("key_findings"))
    section("Security interpretation", a.get("security_interpretation"))
    section("Alternative explanations", a.get("alternative_explanations"))
    L.extend(["## Uncertainty", "", a.get("uncertainty") or "(none)", ""])
    section("Limitations", a.get("limitations"))
    L.extend(["## Recommended response", "", a.get("recommended_response") or "(none)", ""])

    cited = []
    for it in (a.get("key_findings") or []) + (a.get("security_interpretation") or []):
        if isinstance(it, dict):
            cited += [x for x in it.get("evidence_ids") or [] if x not in cited]
    L.extend(["## Cited evidence", "", "| Evidence ID | Tool call | Kind | Content |", "|---|---|---|---|"])
    for x in cited:
        e = ev.get(x)
        if e is None:
            L.append(f"| {x} | - | - | **does not resolve** |"); continue
        c = dict(e["content"])
        if e["kind"] == "passage":
            src = f"{c['title']} ({c['url']}): \"{c['text'][:220]}...\""
            L.append(f"| {x} | `{e['call_id']}` | passage | {src} |")
        else:
            L.append(f"| {x} | `{e['call_id']}` | {e['kind']} | {json.dumps(c, default=str)[:260]} |")
    L.append("")
    if V:
        ch = V["checks"]
        L.extend(["## Execution validation", "",
                  f"- Required tools completed (from trace): {ch['required_tools']['completed']}",
                  f"- Evidence references resolved: {ch['evidence_references']['resolved']}/{ch['evidence_references']['cited']}",
                  f"- Claims: {ch['claims']['n_claims']}, unsupported: {ch['claims']['unsupported']} "
                  f"(rate {ch['claims']['unsupported_claim_rate']})",
                  f"- Trace integrity: {'pass' if ch['trace_integrity']['pass'] else 'FAIL'}; "
                  f"overall: **{'VALID' if V['valid'] else 'NOT VALID'}**"])
        for c in V["claims"]:
            if not c["supported"]:
                L.append(f"  - Unsupported: \"{c['statement'][:120]}\" ({', '.join(k for k, v in c['checks'].items() if not v)})")
        L.append("")
    L.extend(["## Resource use", "",
              f"{u['llm_calls']} LLM calls, {u['tool_calls']} tool calls, {u['prompt_tokens']} prompt + "
              f"{u['completion_tokens']} completion tokens, {u['seconds']} s total ({u['tool_seconds']} s in tools).", "",
              "Classifier scores are model confidence, not the certainty of this assessment. Feature attributions "
              "describe the model, not the real-world cause of the traffic."])
    (d / "report.md").write_text("\n".join(L), encoding="utf-8")
    return d / "report.md"
