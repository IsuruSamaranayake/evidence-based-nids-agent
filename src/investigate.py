"""
Run, rerun or validate an investigation.

  python src/investigate.py --config configs/agent_qwen3_1.7b.json --case C012345
  python src/investigate.py --config configs/agent_qwen3_1.7b.json --sample 3          # 3 random held-out test cases
  python src/investigate.py --rerun results/investigations/<investigation_id>          # same case + config, new run
  python src/investigate.py --validate results/investigations/<investigation_id>       # re-check an existing run

Prints the call IDs, tools, statuses and evidence IDs as they execute, then the decision and validation result.
"""
import argparse
import json
import sys
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent.harness_anchored import make_investigation  # noqa: E402  (anchored v13 when the config has anchor_margin, else the frozen harness)
from agent.report import render  # noqa: E402
from agent.tools import Toolbox  # noqa: E402
from agent.validate import validate  # noqa: E402


def load_cfg(p):
    cfg = json.load(open(p)); cfg["_path"] = str(p); return cfg


W = 78
LINE, THIN = "=" * W, "-" * W


def wrap(text, indent=5, width=W):
    return textwrap.fill(str(text), width=width, initial_indent=" " * indent, subsequent_indent=" " * indent)


def describe(r):
    """One short human-readable result for a tool call."""
    if r["status"] != "ok":
        return f"{r['status'].upper()}: {r['error']}"[:60]
    s = r["summary"] or {}
    if r["tool"] == "run_intrusion_detector":
        return f"predicts {s['predicted_class']} ({s['scores'][s['predicted_class']]})"
    if r["tool"] == "explain_prediction":
        return f"SHAP for {s['explained_class']}: top supporting {', '.join(s['top_supporting'][:2]) or '-'}"
    if r["tool"] == "retrieve_security_knowledge":
        return f"{len(r['evidence'])} passages: " + ", ".join(e["content"]["passage_id"] for e in r["evidence"])
    if r["tool"] == "inspect_traffic":
        rec = r["evidence"][0]["content"]
        return f"{rec['proto']}/{rec['service']} {rec['conn_state']} port {rec['dst_port']} ({len(r['evidence'])} items)"
    return f"{len(r['evidence'])} evidence items"


def run_one(cfg, case, tb=None, label="standard", out_root=None, quiet=False):
    inv = make_investigation(cfg, case, toolbox=tb, label=label, out_root=out_root)
    if not quiet:
        orig_exec, orig_log = inv.exec_tool, inv.log

        def show_tool(name, args):
            r = orig_exec(name, args)
            print(f"   {r['call_id'][-3:]}  {name:28s} {r['status']:8s} {r['duration_ms'] / 1000:6.2f} s  {describe(r)}")
            return r

        def show_log(event, **kw):
            orig_log(event, **kw)
            if event == "llm_call" and kw.get("status") == "ok":
                print(f"   ...  model call {kw['n']:<2d} ({kw.get('phase', '')}): {kw['wall_ms'] / 1000:5.1f} s, "
                      f"{kw['prompt_tokens']} tokens in / {kw['completion_tokens']} out")
            elif event == "phase" and kw.get("name") == "assessment_writing":
                print(f"\n STEP 2  Writing the assessment (JSON, evidence IDs restricted to collected evidence)\n {THIN[1:]}")
            elif event == "duplicate_call":
                print(f"   ---  repeated call to {kw['tool']} not executed (same as {kw['same_as'][-3:]})")
            elif event == "query_rejected":
                print(f"   ---  knowledge query refused (copied instruction text)")
            elif event == "argument_overridden":
                print(f"   ---  explain_prediction: guessed class {kw['removed'].get('target_class')} removed (detector not yet seen)")
            elif event in ("budget", "scope_violation"):
                print(f"   ---  {event}: {kw.get('detail', '')} {kw.get('tool', '')}")
            elif event == "submission_check":
                n = len(kw["problems"])
                print(f"   ...  assessment attempt {kw['attempt']}: " + ("accepted" if not n else f"rejected ({n} problems)"))
        inv.exec_tool, inv.log = show_tool, show_log
        print(f"\n{LINE}\n INVESTIGATION {inv.inv_id}    case {case}\n"
              f" model {cfg.get('model', cfg.get('backend'))}  (config {cfg['name']})    "
              f"started {time.strftime('%H:%M:%S')}\n{LINE}")
        print(f"\n STEP 1  Gathering evidence (the model chooses tools; the harness runs them)\n {THIN[1:]}")
        print(f"   {'#':3s}  {'tool':28s} {'status':8s} {'time':>8s}  result")
    out = inv.run()
    v = validate(inv.dir); render(inv.dir)
    if quiet:
        return out, v
    a, u, ch = out["assessment"], out["usage"], v["checks"]
    det = next((c["summary"] for c in inv.calls if c["tool"] == "run_intrusion_detector" and c["status"] == "ok"), None)
    print(f"\n{LINE}\n RESULT\n{THIN}")
    dec = {"benign": "BENIGN", "attack": "ATTACK", "insufficient_evidence": "INSUFFICIENT EVIDENCE"}.get(a.get("decision"), "?")
    print(f"   Agent decision   : {dec}")
    print(f"   Suspected class  : {a.get('suspected_class')}      Severity: {a.get('severity')}")
    if det:
        print(f"   Detector said    : {det['predicted_class']} ({det['scores'][det['predicted_class']]})")
    print(f"   Status           : {out['status']}" + (f"  ({out['incomplete_reason']})" if out.get("incomplete_reason") else ""))
    claims = {(c["section"], c["index"]): c for c in v["claims"]}
    for sect, title in (("key_findings", "KEY FINDINGS"), ("security_interpretation", "SECURITY INTERPRETATION")):
        items = a.get(sect) or []
        if not items:
            continue
        print(f"\n {title}   (validator: OK = supported by the cited evidence)\n {THIN[1:]}")
        for i, it in enumerate(items):
            c = claims.get((sect, i), {})
            mark = "OK  " if c.get("supported") else "FAIL"
            st = it.get("statement", it) if isinstance(it, dict) else it
            print(f"  [{mark}] {i + 1}.")
            print(wrap(st, 5))
            print(wrap("evidence: " + ", ".join(it.get("evidence_ids") or []) if isinstance(it, dict) else "", 5))
            if c and not c["supported"]:
                why = []
                if c["unmatched_numbers"]:
                    why.append(f"numbers not in cited evidence: {', '.join(c['unmatched_numbers'])}")
                if c["shap_sign_errors"]:
                    why.append("SHAP direction: " + "; ".join(c["shap_sign_errors"]))
                if c["missing_passage_citation"]:
                    why.append("no knowledge passage cited")
                if c["unsupported_technique_ids"]:
                    why.append("technique ID not in cited passages: " + ", ".join(c["unsupported_technique_ids"]))
                if c.get("magnitude_errors"):
                    why.append("magnitude: " + "; ".join(c["magnitude_errors"]))
                if c.get("class_mismatch"):
                    why.append("knowledge: " + "; ".join(c["class_mismatch"]))
                if c["unresolved_ids"]:
                    why.append("unknown evidence IDs: " + ", ".join(c["unresolved_ids"]))
                print(wrap("why FAIL: " + "; ".join(why), 5))
    for key, title in (("alternative_explanations", "ALTERNATIVE EXPLANATIONS"), ("uncertainty", "UNCERTAINTY"),
                       ("recommended_response", "RECOMMENDED RESPONSE")):
        val = a.get(key)
        if val:
            print(f"\n {title}\n {THIN[1:]}")
            for x in (val if isinstance(val, list) else [val]):
                print(wrap(("- " if isinstance(val, list) else "") + str(x), 3))
    req = ch["required_tools"]["completed"]
    print(f"\n VALIDATION (independent re-check of trace and evidence)\n {THIN[1:]}")
    print(f"   Required tools completed : {sum(req.values())}/{len(req)}")
    print(f"   Evidence references      : {ch['evidence_references']['resolved']}/{ch['evidence_references']['cited']} resolve")
    print(f"   Claims supported         : {ch['claims']['n_claims'] - ch['claims']['unsupported']}/{ch['claims']['n_claims']}")
    print(f"   Trace integrity          : {'pass' if ch['trace_integrity']['pass'] else 'FAIL'}")
    print(f"   Overall                  : {'VALID' if v['valid'] else 'NOT VALID'}")
    print(f"\n RESOURCES\n {THIN[1:]}")
    print(f"   Time {u['seconds']:.0f} s (tools {u['tool_seconds']:.1f} s) | model calls {u['llm_calls']} | "
          f"tool calls {u['tool_calls']} | tokens {u['prompt_tokens']:,} in + {u['completion_tokens']:,} out")
    rel = inv.dir.relative_to(ROOT)
    print(f"\n FILES\n {THIN[1:]}\n   Readable report : {rel / 'report.md'}\n   Full trace      : {rel / 'trace.jsonl'}\n{LINE}\n")
    return out, v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config"); ap.add_argument("--case"); ap.add_argument("--sample", type=int)
    ap.add_argument("--rerun"); ap.add_argument("--validate"); ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    if a.validate:
        v = validate(a.validate); render(a.validate)
        print(json.dumps({k: v["checks"][k] for k in v["checks"]}, indent=1)[:3000]); print("VALID" if v["valid"] else "NOT VALID")
        return
    if a.rerun:
        old = json.load(open(Path(a.rerun) / "assessment.json"))
        start = json.loads(open(Path(a.rerun) / "trace.jsonl").readline())
        cfg = load_cfg(next(p for p in (ROOT / "configs").glob("*.json") if json.load(open(p))["name"] == old["config"]))
        cfg.update({"fail_tools": start.get("fail_tools", []), "show_addresses": start.get("show_addresses", False)})
        print(f"Re-running {old['investigation_id']} (case {old['case_id']}, config {old['config']})")
        new, _ = run_one(cfg, old["case_id"], label=old["label"] + "-rerun")
        same = [t for t in old["required_tools"]]
        print(f"  original decision {old['assessment'].get('decision')} / rerun decision {new['assessment'].get('decision')}; "
              f"required tools executed in rerun: {new['required_tools']}")
        return
    cfg = load_cfg(a.config)
    if a.case:
        run_one(cfg, a.case)
    elif a.sample:
        tb = Toolbox(cfg)
        import numpy as np
        ids = sorted(c for c in tb.allowed if tb.X.loc[c, "split"] == "test")
        for c in np.random.default_rng(a.seed).choice(ids, a.sample, replace=False):
            run_one(cfg, str(c), tb=tb)


if __name__ == "__main__":
    main()
