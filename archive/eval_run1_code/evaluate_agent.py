"""
Part 4 evaluation: run the agent on the fixed held-out case set and measure decision quality, evidence quality
and resource use.

  python src/evaluate_agent.py --config configs/agent_qwen3_4b.json --repeat 1
  python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --repeat 1
  python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --fail-tool explain_prediction --label diagnostic

Scoring rules (fixed before the runs):
  - Ground truth: label5 from results/evaluation/eval_labels_SCORING_ONLY.json (never visible to the agent).
  - Agent predicted label: 'benign' if decision=benign; the suspected class if decision=attack; 'abstain' if
    decision=insufficient_evidence or the investigation is incomplete.
  - Accuracy and macro-F1 are computed over ALL cases, with 'abstain' counted as wrong (it is an extra predicted
    label that matches no class). Selective accuracy (decided cases only) and coverage are reported beside them.
  - Binary view: attack = any non-benign label. FPR = benign cases decided 'attack' / benign cases.
    Benign cases that abstain are reported separately (not false positives, not true negatives).
  - Detector-only reference: the detector's prediction on the same cases.
  - Evidence: share of investigations with all required tools completed (from the trace), share of cited evidence
    references that resolve, unsupported-claim rate (validator definition, pooled over all claims).
  - Resources per investigation: wall-clock latency (LLM + tools + retrieval), tokens, LLM and tool calls, peak
    memory of this process plus the model-server processes (sampled every 0.2 s), and energy from CodeCarbon when
    installed (measured where the platform exposes power counters, otherwise modelled from CPU TDP x load; the
    mode is recorded). One warm-up investigation (not scored) loads the model before measurement.
"""
import argparse
import json
import warnings
import os
import platform
import statistics
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent.harness import Investigation  # noqa: E402
from agent.report import render  # noqa: E402
from agent.tools import Toolbox  # noqa: E402
from agent.validate import validate  # noqa: E402

CLASSES = ["benign", "bruteforce", "flood", "probe", "web"]
warnings.filterwarnings("ignore", category=FutureWarning, module="codecarbon")


class MemSampler(threading.Thread):
    """Peak resident memory (MB) of this process + model-server processes (ollama / llama-server)."""

    def __init__(self, interval=0.2):
        super().__init__(daemon=True); self.interval, self.peak, self.stop_flag = interval, 0.0, False
        try:
            import psutil
            self.psutil = psutil
        except ImportError:
            self.psutil = None

    def total(self):
        if not self.psutil:
            return 0.0
        tot = 0
        for p in self.psutil.process_iter(["name", "pid"]):
            try:
                n = (p.info["name"] or "").lower()
                if p.info["pid"] == os.getpid() or "ollama" in n or "llama-server" in n:
                    tot += p.memory_info().rss
            except (self.psutil.NoSuchProcess, self.psutil.AccessDenied):
                pass
        return tot / 1e6

    def run(self):
        while not self.stop_flag:
            self.peak = max(self.peak, self.total()); time.sleep(self.interval)


def energy_task_start(tracker, name):
    """Start a CodeCarbon task (one per investigation) on a single run-level tracker. Returns True if started."""
    if tracker is None:
        return False
    try:
        tracker.start_task(name); return True
    except Exception as e:  # noqa: BLE001 - energy is optional; never lose a case because of it
        print(f"   (energy task could not start: {e})"); return False


def energy_task_stop(tracker):
    try:
        d = tracker.stop_task()
        return float(d.energy_consumed) if d is not None else None
    except Exception as e:  # noqa: BLE001
        print(f"   (energy task could not stop: {e})"); return None


def energy_tracker(name, outdir):
    try:
        # Offline: no network lookup of the electricity mix (country set explicitly); energy (kWh) is unaffected.
        from codecarbon import OfflineEmissionsTracker
        return OfflineEmissionsTracker(project_name=name, output_dir=str(outdir), measure_power_secs=1,
                                       log_level="error", save_to_file=True, tracking_mode="machine",
                                       country_iso_code="LKA")
    except Exception:  # noqa: BLE001 - CodeCarbon is optional
        return None


def f1_macro(y, p, labels):
    f1s = []
    for c in labels:
        tp = sum(1 for a, b in zip(y, p) if a == c and b == c)
        fp = sum(1 for a, b in zip(y, p) if a != c and b == c)
        fn = sum(1 for a, b in zip(y, p) if a == c and b != c)
        pr = tp / (tp + fp) if tp + fp else 0.0; rc = tp / (tp + fn) if tp + fn else 0.0
        f1s.append(2 * pr * rc / (pr + rc) if pr + rc else 0.0)
    return sum(f1s) / len(f1s)


def score(rows):
    y = [r["label5"] for r in rows]
    out = {}
    for who, key in (("agent", "agent_label"), ("detector_only", "detector_pred")):
        p = [r[key] for r in rows]
        dec = [i for i, x in enumerate(p) if x != "abstain"]
        ben = [i for i, t in enumerate(y) if t == "benign"]
        out[who] = {
            "n": len(rows), "accuracy": sum(a == b for a, b in zip(y, p)) / len(y),
            "macro_f1": f1_macro(y, p, CLASSES),
            "coverage": len(dec) / len(p), "abstention_rate": 1 - len(dec) / len(p),
            "selective_accuracy": (sum(y[i] == p[i] for i in dec) / len(dec)) if dec else None,
            "binary_accuracy": sum((a == "benign") == (b == "benign") for a, b in zip(y, p) if b != "abstain") / max(len(dec), 1),
            "fpr": sum(p[i] not in ("benign", "abstain") for i in ben) / len(ben) if ben else None,
            "benign_abstained": sum(p[i] == "abstain" for i in ben),
            "missed_attacks": sum(1 for a, b in zip(y, p) if a != "benign" and b == "benign"),
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True); ap.add_argument("--cases", default=str(ROOT / "configs/eval_cases.json"))
    ap.add_argument("--repeat", type=int, default=1); ap.add_argument("--label", default="standard")
    ap.add_argument("--fail-tool", action="append", default=[]); ap.add_argument("--limit", type=int)
    ap.add_argument("--no-warmup", action="store_true")
    a = ap.parse_args()
    cfg = json.load(open(a.config)); cfg["fail_tools"] = a.fail_tool
    cases = json.load(open(a.cases))["cases"][: a.limit]
    # truth: evaluation labels file; development case lists (configs/dev_cases.json) carry their own labels
    truth = {r["case_id"]: r for r in json.load(open(ROOT / "results/evaluation/eval_labels_SCORING_ONLY.json"))}
    truth.update({c["case_id"]: c for c in json.load(open(a.cases))["cases"] if "label5" in c})
    tag = cfg["name"] + ("" if a.label == "standard" else f"__{a.label}") + (f"__fail-{'-'.join(a.fail_tool)}" if a.fail_tool else "")
    base = ROOT / "results" / "evaluation" / tag; base.mkdir(parents=True, exist_ok=True)
    t_setup = time.time(); tb = Toolbox(cfg); setup_s = round(time.time() - t_setup, 2)
    env = {"platform": platform.platform(), "processor": platform.processor(), "python": platform.python_version(),
           "cpu_count": os.cpu_count(), "config": cfg, "toolbox_setup_seconds": setup_s}
    already = sum(1 for r in range(1, a.repeat + 1) if (base / f"run{r}" / "rows.jsonl").exists())
    if not a.no_warmup and not already:
        print("warm-up investigation (not scored) ...")
        Investigation(dict(cfg, fail_tools=[]), cases[0]["case_id"], toolbox=tb, label="warmup",
                      out_root=base / "warmup").run()
    for rep in range(1, a.repeat + 1):
        rdir = base / f"run{rep}"; rdir.mkdir(parents=True, exist_ok=True)
        rows_f = rdir / "rows.jsonl"
        # resume: cases already finished in this run are loaded, not repeated
        rows = [json.loads(l) for l in open(rows_f, encoding="utf-8")] if rows_f.exists() else []
        done = {r["case_id"] for r in rows}
        if done:
            print(f"resuming run{rep}: {len(done)} of {len(cases)} cases already done")
        tracker = None
        if len(done) < len(cases):
            (rdir / "codecarbon").mkdir(parents=True, exist_ok=True)
            tracker = energy_tracker(tag, rdir / "codecarbon")
            try:
                if tracker:
                    tracker.start()
            except Exception as e:  # noqa: BLE001
                print(f"   (energy tracker could not start: {e})"); tracker = None
        for k, c in enumerate(cases, 1):
            cid = c["case_id"]
            if cid in done:
                continue
            mem = MemSampler(); mem.start()
            task_on = energy_task_start(tracker, cid)
            t0 = time.time()
            try:
                out = Investigation(cfg, cid, toolbox=tb, label=a.label, out_root=rdir / "investigations").run()
            except Exception as e:  # noqa: BLE001 - one crashed case must not stop an unattended run
                import traceback
                mem.stop_flag = True; mem.join()
                if task_on:
                    energy_task_stop(tracker)
                (rdir / "crashes").mkdir(exist_ok=True)
                (rdir / "crashes" / f"{cid}.txt").write_text(traceback.format_exc(), encoding="utf-8")
                print(f"[{rep}:{k:02d}/{len(cases)}] {cid} CRASHED ({type(e).__name__}: {e}); traceback in crashes/; continuing")
                continue                                   # not recorded: a restart retries it
            lat = time.time() - t0
            reason = out.get("incomplete_reason") or ""
            if out["status"] != "complete" and "LLM unavailable" in reason and "timed out" not in reason:
                # the model server is unreachable (infrastructure, not agent behaviour): do not record a fake
                # abstention; wait and retry, then stop so that a restart resumes from this case
                mem.stop_flag = True; mem.join()
                if task_on:
                    energy_task_stop(tracker)
                infra_failures = getattr(main, "_infra", 0) + 1; main._infra = infra_failures
                print(f"[{rep}:{k:02d}/{len(cases)}] {cid} model server unreachable ({reason}); not recorded")
                if infra_failures >= 3:
                    raise SystemExit("Model server unreachable 3 times: stopping. Start Ollama and run the same command "
                                     "again; finished cases are kept and the run resumes here.")
                time.sleep(60)
                continue
            energy_kwh = energy_task_stop(tracker) if task_on else None
            mem.stop_flag = True; mem.join()
            d = rdir / "investigations" / out["investigation_id"]
            v = validate(d); render(d)
            asm = out["assessment"]
            agent_label = ("abstain" if out["status"] != "complete" or asm.get("decision") == "insufficient_evidence"
                           else "benign" if asm.get("decision") == "benign" else asm.get("suspected_class"))
            t = truth[cid]
            row = {"case_id": cid, "group": c.get("group", c.get("situation", "")), "label5": t["label5"], "attack_type": t["attack_type"],
                   "detector_pred": t["detector_pred"], "agent_label": agent_label, "decision": asm.get("decision"),
                   "suspected_class": asm.get("suspected_class"), "status": out["status"],
                   "investigation_id": out["investigation_id"], "valid": v["valid"],
                   "required_tools_ok": v["checks"]["required_tools"]["pass"],
                   "refs_cited": v["checks"]["evidence_references"]["cited"],
                   "refs_resolved": v["checks"]["evidence_references"]["resolved"],
                   "claims": v["checks"]["claims"]["n_claims"], "unsupported_claims": v["checks"]["claims"]["unsupported"],
                   "latency_s": round(lat, 2), "tool_seconds": out["usage"]["tool_seconds"],
                   "llm_calls": out["usage"]["llm_calls"], "tool_calls": out["usage"]["tool_calls"],
                   "prompt_tokens": out["usage"]["prompt_tokens"], "completion_tokens": out["usage"]["completion_tokens"],
                   "peak_mem_mb": round(mem.peak, 1), "energy_kwh": energy_kwh}
            rows.append(row)
            with open(rows_f, "a", encoding="utf-8") as fh:      # saved after every case
                fh.write(json.dumps(row, default=str) + "\n")
            print(f"[{rep}:{k:02d}/{len(cases)}] {cid} truth={t['label5']:10s} det={t['detector_pred']:10s} "
                  f"agent={agent_label:10s} {out['status']:10s} valid={v['valid']} {lat:6.1f}s "
                  f"tok={row['prompt_tokens']}+{row['completion_tokens']}")
        if tracker:
            try:
                tracker.stop()
            except Exception:  # noqa: BLE001
                pass
        s = score(rows)
        n_ref = sum(r["refs_cited"] for r in rows); n_cl = sum(r["claims"] for r in rows)
        vals = lambda k: [r[k] for r in rows if r.get(k) is not None]
        mean = lambda k: statistics.mean(vals(k)) if vals(k) else None
        sd = lambda k: statistics.stdev(vals(k)) if len(vals(k)) > 1 else None
        s["evidence"] = {"all_required_tools_completed": sum(r["required_tools_ok"] for r in rows) / len(rows),
                         "incomplete_rate": sum(r["status"] != "complete" for r in rows) / len(rows),
                         "reference_resolution_rate": (sum(r["refs_resolved"] for r in rows) / n_ref) if n_ref else None,
                         "unsupported_claim_rate": (sum(r["unsupported_claims"] for r in rows) / n_cl) if n_cl else None,
                         "valid_investigations": sum(r["valid"] for r in rows) / len(rows)}
        s["resources_per_investigation"] = {k: {"mean": mean(k), "sd": sd(k), "n": len(vals(k))}
                                            for k in ("latency_s", "tool_seconds", "llm_calls", "tool_calls",
                                                      "prompt_tokens", "completion_tokens", "peak_mem_mb", "energy_kwh")}
        json.dump({"tag": tag, "repeat": rep, "environment": env, "summary": s, "rows": rows},
                  open(rdir / "summary.json", "w"), indent=1, default=str)
        print(json.dumps(s, indent=1, default=str))


if __name__ == "__main__":
    main()
