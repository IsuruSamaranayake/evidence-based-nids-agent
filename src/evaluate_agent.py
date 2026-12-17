"""
Part 4 evaluation: run the agent on the fixed held-out case set and measure decision quality, evidence quality
and resource use.

  python src/evaluate_agent.py --config configs/agent_qwen3_4b.json --repeat 1
  python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --repeat 1
  python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --fail-tool explain_prediction --label diagnostic
  python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --paired-config configs/agent_qwen3_1.7b_verbose.json --run 2 --max-cases 6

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
# the CodeCarbon deprecation notice is raised from this file and would print its absolute path (with the user name)
warnings.filterwarnings("ignore", category=FutureWarning, message=".*save_to_.*")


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


def gpu_info():
    """GPU name and driver version (nvidia-smi), for the environment record. None if unavailable."""
    try:
        import subprocess
        r = subprocess.run(["nvidia-smi", "--query-gpu=name,driver_version,memory.total", "--format=csv,noheader"],
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def power_state():
    """Charger and battery state (psutil). None values when the machine reports no battery."""
    try:
        import psutil
        b = psutil.sensors_battery()
        return (None, None) if b is None else (bool(b.power_plugged), round(b.percent, 1))
    except Exception:  # noqa: BLE001
        return None, None


def first_llm_call_s(inv_dir):
    """Wall time of the first model call. Its input is the same in every case and in both configurations
    (system prompt + case request, ~1,201 tokens), so it works as a per-case probe of machine speed."""
    try:
        for line in open(Path(inv_dir) / "trace.jsonl", encoding="utf-8"):
            if line.strip():
                e = json.loads(line)
                if e.get("event") == "llm_call":
                    return round(e.get("wall_ms", 0) / 1000, 2)
    except OSError:
        pass
    return None


def warm_model(cfg):
    """Load the model into memory with one tiny request (not scored), so that model loading time is not
    charged to the first measured investigation of a session."""
    if cfg.get("backend", "ollama") != "ollama":
        return
    from agent.llm import OllamaChat
    llm = OllamaChat(dict(cfg, max_tokens_per_call=8))
    try:
        r = llm.chat([{"role": "user", "content": "Reply with the word OK."}], tools=None)
        print(f"model loaded (load {r['load_ms'] / 1000:.1f} s, call {r['wall_ms'] / 1000:.1f} s)")
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"Model server not reachable ({e}). Start Ollama and run the same command again.")


class Arm:
    """One configuration being evaluated: its config, toolbox, result folder and the rows recorded so far."""

    def __init__(self, cfg_path, a, run_no):
        self.cfg = json.load(open(cfg_path)); self.cfg["fail_tools"] = a.fail_tool
        self.tag = (self.cfg["name"] + ("" if a.label == "standard" else f"__{a.label}")
                    + (f"__fail-{'-'.join(a.fail_tool)}" if a.fail_tool else ""))
        self.base = ROOT / "results" / "evaluation" / self.tag; self.base.mkdir(parents=True, exist_ok=True)
        t0 = time.time(); self.tb = Toolbox(self.cfg); setup_s = round(time.time() - t0, 2)
        self.env = {"platform": platform.platform(), "processor": platform.processor(),
                    "python": platform.python_version(), "cpu_count": os.cpu_count(), "config": self.cfg,
                    "config_file": Path(cfg_path).as_posix(), "toolbox_setup_seconds": setup_s,
                    "gpu": gpu_info()}
        self.rep = run_no
        self.rdir = self.base / f"run{run_no}"; self.rdir.mkdir(parents=True, exist_ok=True)
        self.rows_f = self.rdir / "rows.jsonl"
        self.rows = [json.loads(l) for l in open(self.rows_f, encoding="utf-8")] if self.rows_f.exists() else []
        self.done = {r["case_id"] for r in self.rows}
        self.tracker = None

    def start_tracker(self):
        (self.rdir / "codecarbon").mkdir(parents=True, exist_ok=True)
        self.tracker = energy_tracker(self.tag, self.rdir / "codecarbon")
        try:
            if self.tracker:
                self.tracker.start()
        except Exception as e:  # noqa: BLE001
            print(f"   (energy tracker could not start: {e})"); self.tracker = None

    def stop_tracker(self):
        if self.tracker:
            try:
                self.tracker.stop()
            except Exception:  # noqa: BLE001
                pass

    def write_summary(self):
        if not self.rows:
            return
        rows = self.rows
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
                                                      "prompt_tokens", "completion_tokens", "peak_mem_mb",
                                                      "energy_kwh", "first_llm_call_s")}
        json.dump({"tag": self.tag, "repeat": self.rep, "environment": self.env, "summary": s, "rows": rows},
                  open(self.rdir / "summary.json", "w"), indent=1, default=str)
        return s


def run_case(arm, c, k, n, truth, label, order=None):
    """Run and record one investigation. Returns the row, or None if the case was not recorded (crash or
    unreachable model server); an unrecorded case is retried when the same command is run again."""
    cid = c["case_id"]
    plugged, batt = power_state()
    if plugged is False:
        raise SystemExit(f"Charger not connected (battery {batt}%). Running on battery slows the laptop down and "
                         "would distort the measurements. Plug in the charger and run the same command again; "
                         "finished cases are kept.")
    mem = MemSampler(); mem.start()
    task_on = energy_task_start(arm.tracker, f"{arm.tag}:{cid}")
    t0 = time.time()
    tagline = f"[{arm.rep}:{k:02d}/{n}] {cid} {arm.cfg['name']:24s}"
    try:
        out = Investigation(arm.cfg, cid, toolbox=arm.tb, label=label, out_root=arm.rdir / "investigations").run()
    except Exception as e:  # noqa: BLE001 - one crashed case must not stop an unattended run
        import traceback
        mem.stop_flag = True; mem.join()
        if task_on:
            energy_task_stop(arm.tracker)
        (arm.rdir / "crashes").mkdir(exist_ok=True)
        (arm.rdir / "crashes" / f"{cid}.txt").write_text(traceback.format_exc(), encoding="utf-8")
        print(f"{tagline} CRASHED ({type(e).__name__}: {e}); traceback in crashes/; continuing")
        return None                                         # not recorded: a restart retries it
    lat = time.time() - t0
    reason = out.get("incomplete_reason") or ""
    if out["status"] != "complete" and "LLM unavailable" in reason and "timed out" not in reason:
        # the model server is unreachable (infrastructure, not agent behaviour): do not record a fake
        # abstention; wait and retry, then stop so that a restart resumes from this case
        mem.stop_flag = True; mem.join()
        if task_on:
            energy_task_stop(arm.tracker)
        main._infra = getattr(main, "_infra", 0) + 1
        print(f"{tagline} model server unreachable ({reason}); not recorded")
        if main._infra >= 3:
            raise SystemExit("Model server unreachable 3 times: stopping. Start Ollama and run the same command "
                             "again; finished cases are kept and the run resumes here.")
        time.sleep(60)
        return None
    energy_kwh = energy_task_stop(arm.tracker) if task_on else None
    mem.stop_flag = True; mem.join()
    d = arm.rdir / "investigations" / out["investigation_id"]
    v = validate(d); render(d)
    asm = out["assessment"]
    agent_label = ("abstain" if out["status"] != "complete" or asm.get("decision") == "insufficient_evidence"
                   else "benign" if asm.get("decision") == "benign" else asm.get("suspected_class"))
    t = truth[cid]
    row = {"case_id": cid, "group": c.get("group", c.get("situation", "")), "label5": t["label5"],
           "attack_type": t["attack_type"], "detector_pred": t["detector_pred"], "agent_label": agent_label,
           "decision": asm.get("decision"), "suspected_class": asm.get("suspected_class"), "status": out["status"],
           "incomplete_reason": out.get("incomplete_reason"),
           "investigation_id": out["investigation_id"], "valid": v["valid"],
           "required_tools_ok": v["checks"]["required_tools"]["pass"],
           "refs_cited": v["checks"]["evidence_references"]["cited"],
           "refs_resolved": v["checks"]["evidence_references"]["resolved"],
           "claims": v["checks"]["claims"]["n_claims"], "unsupported_claims": v["checks"]["claims"]["unsupported"],
           "latency_s": round(lat, 2), "tool_seconds": out["usage"]["tool_seconds"],
           "llm_calls": out["usage"]["llm_calls"], "tool_calls": out["usage"]["tool_calls"],
           "prompt_tokens": out["usage"]["prompt_tokens"], "completion_tokens": out["usage"]["completion_tokens"],
           "peak_mem_mb": round(mem.peak, 1), "energy_kwh": energy_kwh,
           "first_llm_call_s": first_llm_call_s(d), "power_plugged": plugged, "battery_percent": batt,
           "order_in_pair": order, "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    arm.rows.append(row); arm.done.add(cid)
    with open(arm.rows_f, "a", encoding="utf-8") as fh:      # saved after every case
        fh.write(json.dumps(row, default=str) + "\n")
    print(f"{tagline} truth={t['label5']:10s} det={t['detector_pred']:10s} agent={agent_label:10s} "
          f"{out['status']:10s} valid={v['valid']} {lat:6.1f}s tok={row['prompt_tokens']}+{row['completion_tokens']} "
          f"probe={row['first_llm_call_s']}s power={'AC' if plugged else plugged}")
    return row


def main():
    try:
        sys.stdout.reconfigure(line_buffering=True)          # progress lines appear at once, also when piped
    except AttributeError:
        pass
    if sys.platform == "win32":                               # keep Windows from idle-sleeping while this process
        try:                                                  # runs (ES_CONTINUOUS | ES_SYSTEM_REQUIRED); released
            import ctypes                                     # automatically when the process ends
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)
        except Exception:  # noqa: BLE001
            pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True); ap.add_argument("--cases", default=str(ROOT / "configs/eval_cases.json"))
    ap.add_argument("--repeat", type=int, default=1); ap.add_argument("--label", default="standard")
    ap.add_argument("--fail-tool", action="append", default=[]); ap.add_argument("--limit", type=int)
    ap.add_argument("--no-warmup", action="store_true")
    ap.add_argument("--paired-config", help="second configuration, run on the same cases in alternating order "
                    "(ABBA: case 1 A,B; case 2 B,A; case 3 B,A; case 4 A,B; ...) so that drift in machine speed "
                    "affects both configurations equally")
    ap.add_argument("--run", type=int, help="record into run<N> only (instead of runs 1..repeat)")
    ap.add_argument("--max-cases", type=int, help="stop after this many new cases (paired mode: new case pairs) "
                    "in this session; run the same command again to continue")
    a = ap.parse_args()
    cases = json.load(open(a.cases))["cases"][: a.limit]
    # truth: evaluation labels file; development case lists (configs/dev_cases.json) carry their own labels
    truth = {r["case_id"]: r for r in json.load(open(ROOT / "results/evaluation/eval_labels_SCORING_ONLY.json"))}
    truth.update({c["case_id"]: c for c in json.load(open(a.cases))["cases"] if "label5" in c})
    runs = [a.run] if a.run else list(range(1, a.repeat + 1))
    session_new = 0

    if a.paired_config:
        if len(runs) != 1:
            raise SystemExit("--paired-config needs --run N")
        A, B = Arm(a.config, a, runs[0]), Arm(a.paired_config, a, runs[0])
        todo = [c for c in cases if c["case_id"] not in A.done or c["case_id"] not in B.done]
        print(f"paired run{runs[0]}: {A.tag} vs {B.tag}; {len(cases) - len(todo)} of {len(cases)} pairs done")
        if todo:
            if not a.no_warmup:
                warm_model(A.cfg)
            A.start_tracker(); B.start_tracker()
            try:
                for k, c in enumerate(cases, 1):
                    if c not in todo:
                        continue
                    if a.max_cases and session_new >= a.max_cases:
                        print(f"session limit reached ({a.max_cases} pairs); run the same command again to continue")
                        break
                    seq = [A, B] if (k - 1) % 4 in (0, 3) else [B, A]
                    for pos, arm in enumerate(seq):
                        if c["case_id"] not in arm.done:
                            run_case(arm, c, k, len(cases), truth, a.label, order=pos + 1)
                    session_new += 1
                    A.write_summary(); B.write_summary()
            finally:
                A.stop_tracker(); B.stop_tracker()
        for arm in (A, B):
            s = arm.write_summary()
            if s and len(arm.done) == len(cases):
                print(f"== {arm.tag} run{arm.rep} complete ({len(cases)} cases)")
                print(json.dumps(s, indent=1, default=str))
        return

    arm = None
    for rep in runs:
        arm = Arm(a.config, a, rep)
        if rep == runs[0]:
            already = sum(1 for r in runs if (arm.base / f"run{r}" / "rows.jsonl").exists())
            if not a.no_warmup:
                if not already:
                    print("warm-up investigation (not scored) ...")
                    Investigation(dict(arm.cfg, fail_tools=[]), cases[0]["case_id"], toolbox=arm.tb, label="warmup",
                                  out_root=arm.base / "warmup").run()
                else:
                    warm_model(arm.cfg)
        if arm.done:
            print(f"resuming run{rep}: {len(arm.done)} of {len(cases)} cases already done")
        if len(arm.done) < len(cases):
            arm.start_tracker()
        try:
            for k, c in enumerate(cases, 1):
                if c["case_id"] in arm.done:
                    continue
                if a.max_cases and session_new >= a.max_cases:
                    print(f"session limit reached ({a.max_cases} cases); run the same command again to continue")
                    break
                run_case(arm, c, k, len(cases), truth, a.label)
                session_new += 1
                arm.write_summary()
        finally:
            arm.stop_tracker()
        s = arm.write_summary()
        if s:
            print(json.dumps(s, indent=1, default=str))
        if a.max_cases and session_new >= a.max_cases:
            break


if __name__ == "__main__":
    main()
