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
                    "config_file": str(cfg_path), "toolbox_setup_seconds": setup_s}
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
