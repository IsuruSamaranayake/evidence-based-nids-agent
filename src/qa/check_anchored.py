"""
Independent integrity check of the detector-anchored runs (v13), added 16 Dec 2026 after the runs (read-only).

For every investigation of agent_qwen3_1.7b_anchored__{dev,setE,setD} and of the paired v11 runs on set E:
  - v13: an `anchor` trace event exists; its top-two classes and margin match the detector call result; the final
    (decision, suspected_class) of every COMPLETE investigation is one of the allowed pairs; incomplete reasons;
  - all: LLM calls at >= 97% of the 8,192-token context (input truncated by Ollama);
  - set E pairs: run order counterbalanced, power state;
  - hashes (SHA-256 with LF line ends) of the frozen files and of the sealed set E case file, to compare with the
    values recorded in notes/part4_anchored_plan.md.
Usage: python src/qa/check_anchored.py   ->  results/qa/check_anchored.json and .md
"""
import collections
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EV = ROOT / "results" / "evaluation"
FOLDERS = ["agent_qwen3_1.7b_anchored__dev", "agent_qwen3_1.7b_anchored__setE", "agent_qwen3_1.7b_anchored__setD",
           "agent_qwen3_1.7b__setE"]
HASHED = ["src/agent/harness.py", "src/agent/llm.py", "src/agent/tools.py", "src/agent/validate.py",
          "src/agent/validate_v2.py", "src/evaluate_agent.py", "src/agent/harness_anchored.py",
          "src/evaluate_agent_anchored.py", "configs/agent_qwen3_1.7b_anchored.json",
          "configs/agent_qwen3_1.7b.json", "configs/eval_cases_setE_SEALED.json", "src/analyze_anchored.py"]


def sha(p):
    return hashlib.sha256((ROOT / p).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def pair(label):
    return ["benign", "none"] if label == "benign" else ["attack", label]


def main():
    out = {"hashes": {p: sha(p)[:16] for p in HASHED}, "folders": {}}
    for f in FOLDERS:
        s = collections.Counter(); problems = []; incomplete = collections.Counter(); order = collections.Counter()
        power = collections.Counter()
        for rows in sorted((EV / f).glob("run*/rows.jsonl")):
            for line in open(rows, encoding="utf-8"):
                r = json.loads(line); s["rows"] += 1
                order[r.get("order_in_pair")] += 1; power[r.get("power_plugged")] += 1
                d = rows.parent / "investigations" / r["investigation_id"]
                ev = [json.loads(x) for x in open(d / "trace.jsonl", encoding="utf-8")]
                if any(e.get("event") == "llm_call" and e.get("status") == "ok" and e["prompt_tokens"] >= 0.97 * 8192
                       for e in ev):
                    s["investigations_at_context_limit"] += 1
                if r["status"] != "complete":
                    incomplete[str(r.get("incomplete_reason"))[:80]] += 1
                if "anchored" not in f:
                    continue
                anc = [e for e in ev if e.get("event") == "anchor"]
                det = None
                for e in ev:
                    if e.get("event") == "tool_call" and e["tool"] == "run_intrusion_detector" and e["status"] == "ok":
                        det = json.load(open(d / e["result_file"], encoding="utf-8"))["summary"]; break
                if not anc:
                    s["no_anchor_event"] += 1
                    if r["status"] == "complete":
                        problems.append((rows.parent.name, r["case_id"], "complete without anchor event"))
                    continue
                a = anc[0]; s["anchor_event"] += 1
                if det:
                    sc = sorted(det["scores"].items(), key=lambda kv: -kv[1])
                    if (sc[0][0], sc[1][0]) != (a["top1"], a["top2"]) or abs((sc[0][1] - sc[1][1]) - a["margin"]) > 1e-3:
                        problems.append((rows.parent.name, r["case_id"], "anchor does not match detector result"))
                    else:
                        s["anchor_matches_detector"] += 1
                if a["margin"] >= a["tau"]:
                    s["high_margin"] += 1
                if r["status"] == "complete":
                    asm = json.load(open(d / "assessment.json", encoding="utf-8"))["assessment"]
                    got = [asm.get("decision"), asm.get("suspected_class")]
                    if got in a["allowed"]:
                        s["complete_within_allowed"] += 1
                    else:
                        problems.append((rows.parent.name, r["case_id"], f"decision {got} not in {a['allowed']}"))
        out["folders"][f] = {"counts": dict(s), "incomplete_reasons": dict(incomplete), "order_in_pair": dict(order),
                             "power_plugged": dict(power), "problems": problems[:50], "n_problems": len(problems)}
    (ROOT / "results" / "qa").mkdir(parents=True, exist_ok=True)
    json.dump(out, open(ROOT / "results" / "qa" / "check_anchored.json", "w"), indent=1)
    L = ["# Integrity check of the anchored runs", "", "## Hashes (first 16 hex, LF line ends)", ""]
    L += [f"- {p}: {h}" for p, h in out["hashes"].items()]
    for f, v in out["folders"].items():
        L += ["", f"## {f}", f"- counts: {v['counts']}", f"- incomplete reasons: {v['incomplete_reasons']}",
              f"- order_in_pair: {v['order_in_pair']}; power_plugged: {v['power_plugged']}",
              f"- problems ({v['n_problems']}): {v['problems'][:10]}"]
    (ROOT / "results" / "qa" / "check_anchored.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
