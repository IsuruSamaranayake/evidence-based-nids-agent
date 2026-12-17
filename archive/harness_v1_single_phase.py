"""
Agent harness: registers and executes tools, keeps the investigation state, enforces budgets, and writes the
execution trace as calls happen.

Loop (ReAct-style tool use, Yao et al. 2023): the LLM sees the case ID and the tool descriptions, chooses a
tool and its arguments, receives the tool's evidence, and repeats until it calls `submit_assessment` or a
budget is exhausted. The harness, not the LLM, executes tools, assigns call IDs and evidence IDs, and records
results. The final assessment is only accepted when every required tool has succeeded and every cited
evidence ID exists; otherwise the LLM is told what is missing (bounded number of corrections) or the
investigation is closed as incomplete.

Outputs per investigation (results/investigations/<investigation_id>/):
  trace.jsonl         one event per line, written as it happens (LLM calls, tool calls, checks, end)
  calls/<call_id>.json  full result of every tool call
  evidence.json       every evidence item by evidence ID
  assessment.json     machine-readable final assessment
  report.md           readable incident report
  validation.json     result of the evidence validator
"""
import datetime as dt
import json
import time
import traceback
import uuid
from pathlib import Path

from .llm import LLMError, OllamaChat, OpenAICompatChat, ScriptedPolicy
from .tools import EVIDENCE_TOOLS, SCHEMAS, Toolbox, ToolError

ROOT = Path(__file__).resolve().parents[2]

SUBMIT_SCHEMA = {"type": "function", "function": {
    "name": "submit_assessment",
    "description": "Submit the final structured assessment. Call exactly once, after gathering evidence. "
                   "Every statement must cite evidence IDs returned by tools.",
    "parameters": {"type": "object", "properties": {
        "case_id": {"type": "string"},
        "decision": {"type": "string", "enum": ["benign", "attack", "insufficient_evidence"]},
        "suspected_class": {"type": "string", "enum": ["none", "bruteforce", "flood", "probe", "web"]},
        "severity": {"type": "string", "enum": ["none", "low", "medium", "high"]},
        "key_findings": {"type": "array", "description": "Observed behaviour and model evidence.",
                         "items": {"type": "object", "properties": {
                             "statement": {"type": "string"},
                             "evidence_ids": {"type": "array", "items": {"type": "string"}}},
                             "required": ["statement", "evidence_ids"]}},
        "security_interpretation": {"type": "array", "description": "Link to attack mechanisms; cite passage evidence IDs.",
                                    "items": {"type": "object", "properties": {
                                        "statement": {"type": "string"},
                                        "evidence_ids": {"type": "array", "items": {"type": "string"}}},
                                        "required": ["statement", "evidence_ids"]}},
        "alternative_explanations": {"type": "array", "items": {"type": "string"}},
        "uncertainty": {"type": "string", "description": "Conflicting evidence, missing context, and how certain the "
                                                         "assessment is (distinct from the classifier score)."},
        "limitations": {"type": "array", "items": {"type": "string"}},
        "recommended_response": {"type": "string"}},
        "required": ["case_id", "decision", "suspected_class", "severity", "key_findings",
                     "security_interpretation", "alternative_explanations", "uncertainty", "limitations",
                     "recommended_response"]}}}

SYSTEM_PROMPT = """You are a network security analyst agent. You investigate ONE network flow (a Zeek connection record from a 5G O-RAN testbed) and decide whether it is benign, an attack, or whether the evidence is insufficient.

You can only learn about the case through tools. Every tool result contains evidence items with evidence IDs such as E02.prediction. Every statement in your assessment must cite the evidence IDs that support it.

Procedure:
1. Call inspect_traffic and run_intrusion_detector for the case.
2. Call explain_prediction for the predicted class.
3. Call retrieve_security_knowledge with a query that describes the observed behaviour and the suspected mechanism (for example the service, connection state and attack name).
4. Check consistency. Does the observed behaviour (service, destination port, connection state, packet and byte counts compared with the benign reference) match the mechanism in the retrieved knowledge? Do the supporting features of the explanation make sense for that mechanism? Is the detector margin clear?
5. If evidence is weak or conflicting (top score below 0.6, small margin between the top two classes, behaviour inside the benign range, or knowledge that does not fit the observed service or port), make an additional call: explain the second-highest class, or retrieve knowledge for the alternative. If the conflict remains, decide insufficient_evidence and recommend human review.
6. Finish with exactly one submit_assessment call.

Rules:
- Cite only evidence IDs you received. Copy numbers exactly as returned.
- A SHAP contribution describes model behaviour, not the real-world cause of the traffic.
- The classifier score is not the certainty of your assessment; state your own uncertainty separately.
- A general description of an attack does not prove that this case is an attack.
- suspected_class is "none" when the decision is benign."""


class Investigation:
    def __init__(self, cfg, case_id, inv_id=None, out_root=None, toolbox=None, label="standard"):
        self.cfg, self.case_id, self.label = cfg, case_id, label
        self.inv_id = inv_id or f"INV-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}"
        self.dir = Path(out_root or ROOT / "results" / "investigations") / self.inv_id
        (self.dir / "calls").mkdir(parents=True, exist_ok=True)
        self.tb = toolbox or Toolbox(cfg)
        self.llm = {"scripted": ScriptedPolicy, "openai": OpenAICompatChat}.get(cfg.get("backend"), OllamaChat)(cfg)
        self.lim = cfg["limits"]
        self.evidence, self.calls, self.n_tool, self.n_llm = {}, [], 0, 0
        self.tokens = {"prompt": 0, "completion": 0}
        self.t0 = None
        self.trace_f = open(self.dir / "trace.jsonl", "w", encoding="utf-8")

    # ---------------------------------------------------------------- tracing
    def log(self, event, **kw):
        rec = {"investigation_id": self.inv_id, "event": event,
               "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
               "elapsed_s": round(time.time() - self.t0, 3) if self.t0 else 0.0, **kw}
        self.trace_f.write(json.dumps(rec, default=str) + "\n"); self.trace_f.flush()

    # ---------------------------------------------------------------- tools
    def exec_tool(self, name, args):
        self.n_tool += 1
        call_id = f"{self.inv_id}-T{self.n_tool:02d}"
        prefix = f"E{self.n_tool:02d}"
        t = time.time(); status, err, summary, ev = "ok", None, None, []
        try:
            if name not in EVIDENCE_TOOLS:
                raise ToolError(f"unknown tool {name!r}")
            if name in self.cfg.get("fail_tools", []):
                raise ToolError("tool unavailable (diagnostic run: tool disabled by configuration)")
            if not isinstance(args, dict) or "_unparsed" in args:
                raise ToolError(f"arguments must be a JSON object, got {args!r}")
            allowed = set(next(s for s in SCHEMAS if s["function"]["name"] == name)["function"]["parameters"]["properties"])
            extra = set(args) - allowed
            if extra:
                raise ToolError(f"unexpected argument(s) {sorted(extra)}; allowed {sorted(allowed)}")
            summary, ev = getattr(self.tb, name)(**args)
        except ToolError as e:
            status, err = ("invalid_input" if "unknown" in str(e) or "argument" in str(e) or "must be" in str(e)
                           else "error"), str(e)
        except TypeError as e:
            status, err = "invalid_input", f"bad arguments: {e}"
        except Exception as e:  # noqa: BLE001 - a crashing tool must not crash the investigation
            status, err = "error", f"{type(e).__name__}: {e}"
            (self.dir / "calls" / f"{call_id}.traceback.txt").write_text(traceback.format_exc())
        dur = round((time.time() - t) * 1000, 1)
        items = []
        for e in ev:
            eid = f"{prefix}.{e['key']}"
            item = {"evidence_id": eid, "call_id": call_id, "tool": name, "kind": e["kind"], "content": e["content"]}
            self.evidence[eid] = item; items.append(item)
        result = {"call_id": call_id, "tool": name, "arguments": args, "status": status, "error": err,
                  "summary": summary, "evidence": items, "duration_ms": dur, "cached": False}
        path = self.dir / "calls" / f"{call_id}.json"
        path.write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
        self.calls.append(result)
        self.log("tool_call", call_id=call_id, tool=name, arguments=args, status=status, error=err,
                 duration_ms=dur, evidence_ids=[i["evidence_id"] for i in items],
                 result_file=str(path.relative_to(self.dir)), cached=False)
        return result

    def tool_message(self, result):
        """What the LLM sees: status, summary and evidence items (compact)."""
        if result["status"] != "ok":
            body = {"call_id": result["call_id"], "status": result["status"], "error": result["error"]}
        else:
            body = {"call_id": result["call_id"], "status": "ok", "summary": result["summary"],
                    "evidence": [{"evidence_id": e["evidence_id"], **e["content"]} for e in result["evidence"]]}
        return {"role": "tool", "tool_name": result["tool"], "content": json.dumps(body, default=str)}

    def required_status(self):
        req = self.cfg.get("required_tools", EVIDENCE_TOOLS)
        ok = {c["tool"] for c in self.calls if c["status"] == "ok"}
        return {t: (t in ok) for t in req}

    # ---------------------------------------------------------------- submit checks
    def check_submission(self, a):
        problems = []
        miss = [t for t, ok in self.required_status().items() if not ok]
        failed = {c["tool"] for c in self.calls if c["status"] != "ok"}
        if a.get("case_id") != self.case_id:
            problems.append(f"case_id must be {self.case_id}")
        for sect in ("key_findings", "security_interpretation"):
            items = a.get(sect)
            if not isinstance(items, list) or not items:
                problems.append(f"{sect} must be a non-empty list of {{statement, evidence_ids}}")
                continue
            for it in items:
                ids = it.get("evidence_ids") if isinstance(it, dict) else None
                if not ids:
                    problems.append(f"{sect}: every statement needs evidence_ids")
                for i in ids or []:
                    if i not in self.evidence:
                        problems.append(f"{sect}: evidence ID {i} does not exist")
        if isinstance(a.get("security_interpretation"), list) and not any(
                self.evidence.get(i, {}).get("kind") == "passage"
                for it in a["security_interpretation"] if isinstance(it, dict) for i in it.get("evidence_ids") or []):
            if "retrieve_security_knowledge" not in failed:
                problems.append("security_interpretation must cite at least one retrieved passage evidence ID")
        if miss:
            unavailable = [t for t in miss if t in failed]
            if len(unavailable) < len(miss):
                problems.append(f"required tools not yet called successfully: {[t for t in miss if t not in failed]}")
            elif a.get("decision") != "insufficient_evidence":
                problems.append(f"required evidence unavailable from {unavailable}: decision must be "
                                f"insufficient_evidence or the tool must be retried")
        if a.get("decision") == "benign" and a.get("suspected_class") not in (None, "none"):
            problems.append("suspected_class must be 'none' when decision is benign")
        return problems

    # ---------------------------------------------------------------- main loop
    def run(self):
        self.t0 = time.time()
        meta = self.llm.info()
        self.log("investigation_start", case_id=self.case_id, label=self.label, config=self.cfg["name"],
                 llm=meta, limits=self.lim, required_tools=self.cfg.get("required_tools", EVIDENCE_TOOLS),
                 show_addresses=self.cfg.get("show_addresses", False), fail_tools=self.cfg.get("fail_tools", []))
        tools = SCHEMAS + [SUBMIT_SCHEMA]
        msgs = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Investigate CASE: {self.case_id}\nObjective: decide whether this flow "
                 "is benign, an attack (and which class), or insufficient evidence, with a justification that cites "
                 "evidence IDs."}]
        assessment, status, reason, corrections = None, "incomplete", None, 0
        while True:
            el = time.time() - self.t0
            if el > self.lim["max_seconds"]:
                reason = f"time budget exhausted ({el:.0f} s > {self.lim['max_seconds']} s)"; break
            if self.n_llm >= self.lim["max_llm_calls"]:
                reason = f"LLM call budget exhausted ({self.n_llm})"; break
            if self.tokens["prompt"] + self.tokens["completion"] >= self.lim["max_total_tokens"]:
                reason = f"token budget exhausted ({self.tokens['prompt'] + self.tokens['completion']})"; break
            self.n_llm += 1
            try:
                r = self.llm.chat(msgs, tools)
            except LLMError as e:
                self.log("llm_call", n=self.n_llm, status="error", error=str(e))
                reason = f"LLM unavailable: {e}"; break
            self.tokens["prompt"] += r["prompt_tokens"]; self.tokens["completion"] += r["completion_tokens"]
            self.log("llm_call", n=self.n_llm, status="ok", model=r["model"], prompt_tokens=r["prompt_tokens"],
                     completion_tokens=r["completion_tokens"], wall_ms=r["wall_ms"], server_ms=r["server_total_ms"],
                     tool_calls=[c["name"] for c in r["tool_calls"]], content=r["content"][:2000])
            msgs.append({"role": "assistant", "content": r["content"],
                         **({"tool_calls": r["raw_message"].get("tool_calls")} if r["tool_calls"] else {})})
            if not r["tool_calls"]:
                msgs.append({"role": "user", "content": "Use the tools. When the evidence is complete, call "
                             "submit_assessment (do not answer in plain text)."})
                continue
            submitted = False
            for c in r["tool_calls"]:
                if c["name"] == "submit_assessment":
                    probs = self.check_submission(c["arguments"])
                    self.log("submission_check", attempt=corrections + 1, problems=probs)
                    if not probs:
                        assessment, status, submitted = c["arguments"], "complete", True
                        break
                    corrections += 1
                    if corrections > self.lim.get("max_corrections", 2):
                        reason = "assessment rejected after maximum corrections: " + "; ".join(probs)
                        submitted = True; break
                    msgs.append({"role": "tool", "tool_name": "submit_assessment", "content": json.dumps(
                        {"status": "rejected", "problems": probs, "required_tools": self.required_status()})})
                    continue
                if self.n_tool >= self.lim["max_tool_calls"]:
                    msgs.append({"role": "tool", "tool_name": c["name"], "content": json.dumps(
                        {"status": "rejected", "error": "tool-call budget exhausted; submit_assessment now"})})
                    self.log("budget", detail="tool call refused: budget exhausted", tool=c["name"])
                    continue
                msgs.append(self.tool_message(self.exec_tool(c["name"], c["arguments"])))
            if submitted:
                break
        if assessment is not None:
            missing = [t for t, ok in self.required_status().items() if not ok]
            if missing:
                status = "incomplete"
                reason = f"required evidence unavailable: {missing}"
        else:
            assessment = {"case_id": self.case_id, "decision": "insufficient_evidence", "suspected_class": "none",
                          "severity": "none", "key_findings": [], "security_interpretation": [],
                          "alternative_explanations": [], "uncertainty": f"Investigation incomplete: {reason}",
                          "limitations": [f"Closed by the harness: {reason}"],
                          "recommended_response": "Human review: the agent could not complete the investigation.",
                          "closed_by_harness": True}
        total_s = round(time.time() - self.t0, 2)
        out = {"investigation_id": self.inv_id, "case_id": self.case_id, "label": self.label,
               "config": self.cfg["name"], "status": status, "incomplete_reason": reason if status != "complete" else None,
               "assessment": assessment, "required_tools": self.required_status(),
               "usage": {"llm_calls": self.n_llm, "tool_calls": self.n_tool, "prompt_tokens": self.tokens["prompt"],
                         "completion_tokens": self.tokens["completion"], "seconds": total_s,
                         "tool_seconds": round(sum(c["duration_ms"] for c in self.calls) / 1000, 3)},
               "llm": meta}
        (self.dir / "evidence.json").write_text(json.dumps(self.evidence, indent=1, default=str), encoding="utf-8")
        (self.dir / "assessment.json").write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
        self.log("investigation_end", status=status, reason=reason, decision=assessment.get("decision"),
                 suspected_class=assessment.get("suspected_class"), usage=out["usage"])
        self.trace_f.close()
        return out
