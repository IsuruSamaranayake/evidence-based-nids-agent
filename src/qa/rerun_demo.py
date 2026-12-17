"""
Reproducibility demo (plan: notes/integrity_log.md, item "rerun"). For 3 fixed stored investigations (the first 3
complete ones of set A, Qwen3-1.7B compact, run 3):
  (a) re-validation: the frozen validator is run again on a copy of the folder; the new validation.json must be
      byte-identical to the stored one (deterministic checking);
  (b) re-run: `python src/investigate.py --rerun <folder>` repeats the investigation (same case, same config,
      temperature 0, seed 42); decision, class, severity, tool sequence with arguments, cited evidence IDs and
      claim texts are compared with the original. Identity is reported per field (GPU inference can differ slightly).
Usage: python src/qa/rerun_demo.py -> results/qa/rerun_demo.json
"""
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "agent"))
from validate import validate  # noqa: E402

RUN = ROOT / "results/evaluation/agent_qwen3_1.7b/run3"


def h(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def summary(d):
    A = json.load(open(d / "assessment.json")); a = A["assessment"]
    tr = [json.loads(l) for l in open(d / "trace.jsonl")]
    tools = [(t["tool"], json.dumps(t.get("arguments", t.get("args", {})), sort_keys=True)) for t in tr if t["event"] == "tool_call"]
    claims = [(c.get("statement"), tuple(c.get("evidence_ids") or [])) for s in ("key_findings", "security_interpretation")
              for c in (a.get(s) or []) if isinstance(c, dict)]
    return {"decision": a.get("decision"), "suspected_class": a.get("suspected_class"), "severity": a.get("severity"),
            "tool_sequence": tools, "claims": claims, "status": A.get("status")}


def main():
    rows = [json.loads(l) for l in open(RUN / "rows.jsonl")]
    picks = [r for r in rows if r["status"] == "complete"][:3]
    out = []
    for r in picks:
        d = RUN / "investigations" / r["investigation_id"]
        rec = {"investigation_id": r["investigation_id"], "case_id": r["case_id"]}
        tmp = ROOT / "results/qa/rerun_tmp" / d.name
        if tmp.exists():
            shutil.rmtree(tmp)
        shutil.copytree(d, tmp)
        validate(tmp)
        rec["revalidation_identical"] = h(tmp / "validation.json") == h(d / "validation.json")
        before = {p.name for p in (ROOT / "results/investigations").glob("*")} if (ROOT / "results/investigations").exists() else set()
        t0 = time.time()
        p = subprocess.run([sys.executable, str(ROOT / "src/investigate.py"), "--rerun", str(d)], capture_output=True, text=True, cwd=ROOT)
        rec["rerun_seconds"] = round(time.time() - t0, 1)
        new = sorted({q.name for q in (ROOT / "results/investigations").glob("*")} - before)
        if p.returncode != 0 or not new:
            rec["rerun_error"] = (p.stderr or p.stdout)[-800:]
            out.append(rec); continue
        nd = ROOT / "results/investigations" / new[-1]
        o, n = summary(d), summary(nd)
        rec["rerun_folder"] = str(nd.relative_to(ROOT))
        rec["identical"] = {k: o[k] == n[k] for k in o}
        rec["original"] = {k: o[k] for k in ("decision", "suspected_class", "severity", "status")}
        rec["rerun"] = {k: n[k] for k in ("decision", "suspected_class", "severity", "status")}
        out.append(rec)
        print(json.dumps({k: rec[k] for k in rec if k not in ("rerun_folder",)}), flush=True)
    json.dump(out, open(ROOT / "results/qa/rerun_demo.json", "w"), indent=1)


if __name__ == "__main__":
    main()
