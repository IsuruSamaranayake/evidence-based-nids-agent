"""
Agent harness: registers and executes tools, keeps the investigation state, enforces budgets, and writes the
execution trace as calls happen.

Two phases:
  1. Evidence gathering (ReAct-style tool use, Yao et al. 2023). The LLM sees the case ID and the tool
     descriptions, chooses tools and arguments, and receives each tool's evidence, until it replies without a tool
     call (or a budget is reached). If a required tool has not succeeded, the harness asks for it (bounded nudges).
  2. Assessment writing. The harness gives the LLM an index of every evidence ID it has received and asks for the
     final assessment as JSON under a schema enforced by the model server (constrained decoding). The harness checks
     the assessment (required tools completed, every cited ID exists, passage cited for the security interpretation)
     and returns problems for a bounded number of corrections; otherwise the investigation closes as incomplete.

The harness, not the LLM, executes tools, assigns call IDs and evidence IDs, and records results. Every LLM call
(including its raw output), tool call, submission attempt and check is written to trace.jsonl when it happens.

Outputs per investigation (results/investigations/<investigation_id>/):
  trace.jsonl, calls/<call_id>.json, evidence.json, assessment.json, report.md, validation.json
"""
import datetime as dt
import json
import re
import time
import traceback
import uuid
from pathlib import Path

from .llm import LLMError, OllamaChat, OpenAICompatChat, ScriptedPolicy
from .tools import EVIDENCE_TOOLS, SCHEMAS, Toolbox, ToolError

ROOT = Path(__file__).resolve().parents[2]

_CLAIM = {"type": "object", "properties": {
    "statement": {"type": "string", "maxLength": 300},
    "evidence_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 4}},
    "required": ["statement", "evidence_ids"]}
ASSESSMENT_SCHEMA = {"type": "object", "properties": {
    "decision": {"type": "string", "enum": ["benign", "attack", "insufficient_evidence"]},
    "suspected_class": {"type": "string", "enum": ["none", "bruteforce", "flood", "probe", "web"]},
    "severity": {"type": "string", "enum": ["none", "low", "medium", "high"]},
    "key_findings": {"type": "array", "items": _CLAIM, "minItems": 2, "maxItems": 4},
    "security_interpretation": {"type": "array", "items": {"type": "object", "properties": {
        "statement": {"type": "string", "maxLength": 300},
        "passage_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 2},
        "evidence_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 3}},
        "required": ["statement", "passage_ids", "evidence_ids"]}, "minItems": 1, "maxItems": 2},
    "alternative_explanations": {"type": "array", "items": {"type": "string", "maxLength": 300}, "minItems": 1, "maxItems": 2},
    "uncertainty": {"type": "string"},
    "limitations": {"type": "array", "items": {"type": "string", "maxLength": 300}, "minItems": 1, "maxItems": 2},
    "recommended_response": {"type": "string"}},
    "required": ["decision", "suspected_class", "severity", "key_findings", "security_interpretation",
                 "alternative_explanations", "uncertainty", "limitations", "recommended_response"]}

SYSTEM_PROMPT = """You are a network security analyst agent. You investigate ONE network flow (a Zeek connection record from a 5G O-RAN testbed) and decide whether it is benign, an attack, or whether the evidence is insufficient.

You learn about the case only through tools. Each tool result lists evidence items with evidence IDs such as E02.prediction.

Procedure:
1. Call inspect_traffic and run_intrusion_detector for the case.
2. Call explain_prediction for the predicted class.
3. Call retrieve_security_knowledge with topic set to the class the detector predicts, and once more with topic connection_state to get the meaning of this case's connection state. If the evidence points to another class, you may look that class up as well.
4. Test the detector's prediction against the evidence instead of repeating it. Use the class profiles (how often each class shows the observed protocol, service, connection state and port in the training data) and the benign reference. Ask: does the mechanism of the predicted attack (as described in the retrieved knowledge) require something that was NOT observed, for example a reply from the server, an authentication service, or many packets? Does the observed behaviour (service, port, connection state, packet and byte counts compared with the benign reference) fit the mechanism described in the retrieved knowledge? Do the supporting features of the explanation make sense for it? Is the detector margin clear?
5. If evidence is weak or conflicting (top score below 0.6, small margin between the top two classes, behaviour inside the benign range, or knowledge that does not fit the observed service or port), make an additional call: explain the second-highest class, or retrieve knowledge for the alternative.
6. When the evidence is sufficient, reply in plain text (no tool call) with a summary of at most 120 words: what supports and what contradicts each possible decision. You will then be asked to write the final assessment.

Rules:
- While gathering evidence, respond with tool calls only: do not write plans or explanations before or between tool calls (they cost time). You may request several tools in one reply. Write text only for the final summary in step 6.
- A SHAP contribution describes model behaviour, not the real-world cause of the traffic.
- The classifier score is not the certainty of your assessment.
- A general description of an attack does not prove that this case is an attack.
- If the evidence remains conflicting, the right decision is insufficient_evidence with human review."""

WRITE_PROMPT = """Evidence gathering is finished. Write the final assessment of case {case} as JSON.

Rules:
- Every statement must cite full evidence IDs exactly as written at the start of each line of the EVIDENCE INDEX
  below (for example E02.prediction or E04.ZEEK-CONN-STATE-S0#p1), never a shortened form such as E04.
- Copy numbers exactly as they appear in the evidence. Do not invent values.
- Keep each statement to one sentence.
- key_findings: 2 to 4 statements about the observed traffic and the detector/explanation evidence.
- security_interpretation: 1 or 2 statements linking the behaviour to an attack mechanism or to normal use; put the
  knowledge passage IDs that support it in passage_ids (at least one) and any other evidence IDs in evidence_ids.
- decision: benign, attack or insufficient_evidence. suspected_class is "none" when the decision is benign.
- uncertainty: say what conflicts or is missing and how certain YOUR assessment is (not the classifier score).
- If required evidence is listed as UNAVAILABLE below, the decision must be insufficient_evidence.

EVIDENCE INDEX:
{index}"""


# ---- no-detector variant (Deviation 7, tool-free baseline): same task, same evidence tools EXCEPT the detector and
# its SHAP explanation. Written to parallel SYSTEM_PROMPT step by step; used only when the config sets
# "prompt_variant": "no_detector". The standard prompts above are unchanged.
SYSTEM_PROMPT_NO_DETECTOR = """You are a network security analyst agent. You investigate ONE network flow (a Zeek connection record from a 5G O-RAN testbed) and decide whether it is benign, an attack, or whether the evidence is insufficient.

No trained intrusion detector is available in this investigation. You decide from the traffic evidence and the security knowledge alone.

You learn about the case only through tools. Each tool result lists evidence items with evidence IDs such as E01.record.

Procedure:
1. Call inspect_traffic for the case.
2. From the observed behaviour and the class profiles (how often each class shows the observed protocol, service, connection state and port in the training data), decide which class is most likely (benign, bruteforce, flood, probe or web) and which is the main alternative.
3. Call retrieve_security_knowledge with topic set to the most likely attack class (if you think the flow is an attack), and once more with topic connection_state to get the meaning of this case's connection state. If the evidence points to another class, you may look that class up as well.
4. Test your hypothesis against the evidence instead of assuming it. Use the class profiles and the benign reference. Ask: does the mechanism of the suspected attack (as described in the retrieved knowledge) require something that was NOT observed, for example a reply from the server, an authentication service, or many packets? Does the observed behaviour (service, port, connection state, packet and byte counts compared with the benign reference) fit the mechanism described in the retrieved knowledge?
5. If evidence is weak or conflicting (class profiles that do not clearly favour one class, behaviour inside the benign range, or knowledge that does not fit the observed service or port), make an additional call: retrieve knowledge for the alternative.
6. When the evidence is sufficient, reply in plain text (no tool call) with a summary of at most 120 words: what supports and what contradicts each possible decision. You will then be asked to write the final assessment.

Rules:
- While gathering evidence, respond with tool calls only: do not write plans or explanations before or between tool calls (they cost time). You may request several tools in one reply. Write text only for the final summary in step 6.
- A class profile describes how common a value is in the training data, not proof of the class of this flow.
- A general description of an attack does not prove that this case is an attack.
- If the evidence remains conflicting, the right decision is insufficient_evidence with human review."""

WRITE_PROMPT_NO_DETECTOR = WRITE_PROMPT.replace(
    "- key_findings: 2 to 4 statements about the observed traffic and the detector/explanation evidence.",
    "- key_findings: 2 to 4 statements about the observed traffic and the class-profile evidence.").replace(
    "(for example E02.prediction or E04.ZEEK-CONN-STATE-S0#p1)", "(for example E01.record or E02.ZEEK-CONN-STATE-S0#p1)")
assert "detector" not in WRITE_PROMPT_NO_DETECTOR and "prediction" not in WRITE_PROMPT_NO_DETECTOR
assert WRITE_PROMPT_NO_DETECTOR != WRITE_PROMPT


def variant_schemas(variant, enabled):
    """Tool schemas offered to the model. Standard variant: SCHEMAS unchanged (same objects, same order)."""
    out = [sc for sc in SCHEMAS if sc["function"]["name"] in enabled]
    if variant == "no_detector":
        out = json.loads(json.dumps(out))
        for sc in out:
            if sc["function"]["name"] == "retrieve_security_knowledge":
                sc["function"]["description"] = sc["function"]["description"].replace(
                    "(normally the class the detector predicts, or an alternative)",
                    "(normally the class the evidence suggests, or an alternative)")
                assert "detector" not in sc["function"]["description"]
    return out


def feedback_lines(claims):
    """v12: plain-language reasons for each unsupported claim, taken from the frozen validator's per-claim result."""
    out = []
    for c in claims:
        if c["supported"]:
            continue
        why = []
        if c["unresolved_ids"]:
            why.append(f"cites evidence IDs that do not exist: {c['unresolved_ids']}")
        if c["unmatched_numbers"]:
            why.append(f"the number(s) {c['unmatched_numbers']} do not appear in the evidence it cites: copy numbers exactly "
                       "from the cited evidence, or cite the evidence item that contains them")
        for e in c["shap_sign_errors"]:
            why.append(f"SHAP direction is wrong ({e})")
        if c["unsupported_technique_ids"]:
            why.append(f"technique IDs {c['unsupported_technique_ids']} are not in any cited passage")
        if c["missing_passage_citation"]:
            why.append("a security_interpretation statement must cite at least one knowledge passage")
        for e in c["magnitude_errors"]:
            why.append(f"magnitude word does not match the evidence ({e})")
        for e in c["class_mismatch"]:
            why.append(f"{e}: cite a passage about that class, or do not name the class")
        out.append(f"- {c['section']}[{c['index']}]: \"{c['statement'][:200]}\" -> " + "; ".join(why or ["unsupported"]))
    return out


def _fmt(v):
    return json.dumps(v) if isinstance(v, str) else str(v)


def render_evidence(e):
    """One compact line per evidence item (what the LLM sees). Numbers are the stored values, unchanged."""
    c, k, eid = e["content"], e["kind"], e["evidence_id"]
    if k == "observation" and "feature" in c and "observed" in c:
        return (f"{eid}: {c['feature']} = {c['observed']} ({c['meaning']}); benign median {c['benign_median']}, "
                f"benign 5-95% range [{c['benign_p05']}, {c['benign_p95']}], benign percentile "
                f"{c['benign_percentile_of_observed']}: {c['position']}")
    if k == "observation" and "record_id" in c:
        return f"{eid}: " + ", ".join(f"{a}={_fmt(b)}" for a, b in c.items())
    if k == "observation" and "set" in c:
        return f"{eid}: history flags set: {', '.join(c['set']) or 'none'} ({c['note']})"
    if k == "benign_comparison":
        return f"{eid}: {c['field']}={_fmt(c['observed'])} occurs in a share of {c['share_of_benign_reference_flows']} of benign reference flows"
    if k == "class_profile":
        shares = ", ".join(f"{a} {b}" for a, b in c["share_of_training_flows_by_class"].items())
        extra = ("; most common ports by class: " + "; ".join(f"{a} {b}" for a, b in c["most_common_ports_by_class"].items())
                 if "most_common_ports_by_class" in c else "")
        return f"{eid}: {c['field']}={_fmt(c['observed'])} occurs in this share of training flows of each class: {shares}{extra}"
    if k == "prediction" and "predicted_class" in c:
        return (f"{eid}: detector {c['model_id']} predicts {c['predicted_class']} with score {c['predicted_score']} "
                f"({c['output_scale']})")
    if k == "prediction":
        return f"{eid}: score for class {c['class']} = {c['score']}"
    if k == "explanation" and "base_value" in c:
        return (f"{eid}: SHAP for class {c['explained_class']}: base value {c['base_value']}, model score "
                f"{c['model_score']} ({c['output_scale']}). {c['note']}")
    if k == "explanation":
        return (f"{eid}: feature {c['feature']} (value {c['value']}) {c['direction']} class {c['explained_class']}, "
                f"contribution {c['contribution']}")
    if k == "passage":
        return f"{eid}: [{c['passage_id']}] {c['title']} ({c['source']}): {c['text']}"
    return f"{eid}: {json.dumps(c, default=str)}"


def assessment_schema(allowed_ids, passage_ids=None):
    """ASSESSMENT_SCHEMA with evidence_ids restricted to the IDs in the evidence index (constrained decoding).
    An invalid ID then cannot be generated; whether the cited evidence SUPPORTS the statement is still checked."""
    sch = json.loads(json.dumps(ASSESSMENT_SCHEMA))
    other = [i for i in allowed_ids if i not in set(passage_ids or [])]
    sch["properties"]["key_findings"]["items"]["properties"]["evidence_ids"]["items"] = {"type": "string", "enum": list(allowed_ids)}
    si = sch["properties"]["security_interpretation"]["items"]["properties"]
    si["evidence_ids"]["items"] = {"type": "string", "enum": other or list(allowed_ids)}
    if passage_ids:
        si["passage_ids"]["items"] = {"type": "string", "enum": list(passage_ids)}
    return sch


def index_line(e):
    """Short one-line description for the evidence index of the writing phase."""
    line = render_evidence(e)
    n = {"passage": 320, "class_profile": 460}.get(e["kind"], 260)
    return line if len(line) <= n else line[:n - 3] + "..."


class Investigation:
    def __init__(self, cfg, case_id, inv_id=None, out_root=None, toolbox=None, label="standard"):
        self.cfg, self.case_id, self.label = cfg, case_id, label
        self.inv_id = inv_id or f"INV-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}"
        self.dir = Path(out_root or ROOT / "results" / "investigations") / self.inv_id
        (self.dir / "calls").mkdir(parents=True, exist_ok=True)
        self.tb = toolbox or Toolbox(cfg)
        self.llm = {"scripted": ScriptedPolicy, "openai": OpenAICompatChat}.get(cfg.get("backend"), OllamaChat)(cfg)
        self.lim = cfg["limits"]
        self.variant = cfg.get("prompt_variant", "standard")
        if self.variant not in ("standard", "no_detector"):
            raise ValueError(f"unknown prompt_variant {self.variant!r}")
        self.enabled = list(cfg.get("tools_enabled") or EVIDENCE_TOOLS)
        unknown = [t for t in self.enabled if t not in EVIDENCE_TOOLS]
        if unknown:
            raise ValueError(f"tools_enabled names unknown tools {unknown}")
        self.schemas = variant_schemas(self.variant, self.enabled)
        self.fb_rounds = int(cfg.get("validator_feedback_rounds", 0))      # v12: validator in the loop (0 = v11)
        self.evidence, self.calls, self.n_tool, self.n_llm, self.seen_calls = {}, [], 0, 0, {}
        self.tokens = {"prompt": 0, "completion": 0}
        self.t0 = None
        self.trace_f = open(self.dir / "trace.jsonl", "w", encoding="utf-8")

    # ---------------------------------------------------------------- tracing
    def log(self, event, **kw):
        rec = {"investigation_id": self.inv_id, "event": event,
               "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
               "elapsed_s": round(time.time() - self.t0, 3) if self.t0 else 0.0, **kw}
        self.trace_f.write(json.dumps(rec, default=str) + "\n"); self.trace_f.flush()

    def provenance(self):
        """Fingerprints that tie this investigation to the exact code, configuration and data it used."""
        import hashlib
        h = hashlib.sha256()
        for f in sorted((ROOT / "src" / "agent").glob("*.py")):
            h.update(f.name.encode()); h.update(f.read_bytes())
        cfg = {k: v for k, v in self.cfg.items() if not k.startswith("_")}
        fp = lambda p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()[:16] if (ROOT / p).exists() else None
        return {"agent_code_sha256": h.hexdigest()[:16],
                "config_sha256": hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()[:16],
                "detector_model_sha256": fp(self.cfg["detector_model"]),
                "knowledge_sha256": fp(self.cfg.get("knowledge", "knowledge/passages.jsonl")),
                "features_sha256": fp("data/processed/features.parquet")}

    def budget_reason(self):
        el = time.time() - self.t0
        if el > self.lim["max_seconds"]:
            return f"time budget exhausted ({el:.0f} s > {self.lim['max_seconds']} s)"
        if self.n_llm >= self.lim["max_llm_calls"]:
            return f"LLM call budget exhausted ({self.n_llm})"
        if self.tokens["prompt"] + self.tokens["completion"] >= self.lim["max_total_tokens"]:
            return f"token budget exhausted ({self.tokens['prompt'] + self.tokens['completion']})"
        return None

    def call_llm(self, msgs, tools, phase, fmt=None):
        self.n_llm += 1
        r = self.llm.chat(msgs, tools, fmt=fmt) if fmt is not None else self.llm.chat(msgs, tools)
        self.tokens["prompt"] += r["prompt_tokens"]; self.tokens["completion"] += r["completion_tokens"]
        self.log("llm_call", n=self.n_llm, phase=phase, status="ok", model=r["model"],
                 prompt_tokens=r["prompt_tokens"], completion_tokens=r["completion_tokens"], wall_ms=r["wall_ms"],
                 server_ms=r["server_total_ms"], tool_calls=r["tool_calls"], content=r["content"][:4000],
                 thinking=(r.get("thinking") or "")[:2000])
        return r

    # ---------------------------------------------------------------- tools
    def exec_tool(self, name, args):
        self.n_tool += 1
        call_id = f"{self.inv_id}-T{self.n_tool:02d}"
        prefix = f"E{self.n_tool:02d}"
        t = time.time(); status, err, summary, ev = "ok", None, None, []
        try:
            if name not in self.enabled:
                raise ToolError(f"unknown tool {name!r}" + (" (not available in this configuration)"
                                                            if name in EVIDENCE_TOOLS else ""))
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
            status, err = ("invalid_input" if any(w in str(e) for w in ("unknown", "argument", "must be"))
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
                 result_file=path.relative_to(self.dir).as_posix(), cached=False)
        return result

    def tool_message(self, result):
        """What the LLM sees: one compact line per evidence item (full results are in calls/<call_id>.json)."""
        if self.cfg.get("message_format") == "json":
            # verbose baseline: the full result as JSON (summary + every evidence item with all its fields)
            body = ({"call_id": result["call_id"], "status": result["status"], "error": result["error"]}
                    if result["status"] != "ok" else
                    {"call_id": result["call_id"], "status": "ok", "summary": result["summary"],
                     "evidence": [{"evidence_id": e["evidence_id"], **e["content"]} for e in result["evidence"]]})
            return {"role": "tool", "tool_name": result["tool"], "content": json.dumps(body, default=str)}
        head = f"[{result['call_id']}] {result['tool']}: {result['status']}"
        if result["status"] != "ok":
            text = head + f"\nERROR: {result['error']}"
        else:
            text = head + "\n" + "\n".join(render_evidence(e) for e in result["evidence"])
        return {"role": "tool", "tool_name": result["tool"], "content": text}

    def required_status(self):
        req = self.cfg.get("required_tools", EVIDENCE_TOOLS)
        ok = {c["tool"] for c in self.calls if c["status"] == "ok"}
        return {t: (t in ok) for t in req}

    def failed_twice(self, tool):
        return sum(1 for c in self.calls if c["tool"] == tool and c["status"] != "ok") >= 2

    # ---------------------------------------------------------------- assessment checks
    @staticmethod
    def normalise(a):
        """Repair harmless format slips (logged): IDs written inside the statement, a single ID string, etc."""
        notes = []
        for sect in ("key_findings", "security_interpretation"):
            items = a.get(sect) or []
            fixed = []
            for it in items:
                if isinstance(it, str):
                    ids = re.findall(r"E\d{2}\.[A-Za-z0-9_.#\-]+", it)
                    fixed.append({"statement": it, "evidence_ids": ids}); notes.append(f"{sect}: string item converted")
                    continue
                ids = it.get("evidence_ids")
                if isinstance(ids, str):
                    ids = re.findall(r"E\d{2}\.[A-Za-z0-9_.#\-]+", ids) or [ids]; notes.append(f"{sect}: id string split")
                ids = [i.strip().strip("[]") for i in (ids or [])]
                pids = [i for i in (it.get("passage_ids") or []) if isinstance(i, str)]
                ids = pids + [i for i in ids if i not in pids]
                fixed.append({"statement": it.get("statement", ""), "evidence_ids": ids})
            a[sect] = fixed
        if a.get("decision") == "benign" and a.get("suspected_class") in (None, ""):
            a["suspected_class"] = "none"
        return a, notes

    def check_submission(self, a):
        problems = []
        miss = [t for t, ok in self.required_status().items() if not ok]
        for sect in ("key_findings", "security_interpretation"):
            items = a.get(sect)
            if not isinstance(items, list) or not items:
                problems.append(f"{sect} must be a non-empty list of statements with evidence_ids"); continue
            for it in items:
                if not it.get("evidence_ids"):
                    problems.append(f"{sect}: statement without evidence_ids: {it.get('statement', '')[:60]!r}")
                for i in it.get("evidence_ids") or []:
                    if i not in self.evidence:
                        problems.append(f"{sect}: evidence ID {i!r} is not in the evidence index")
        if "retrieve_security_knowledge" not in miss and isinstance(a.get("security_interpretation"), list) and not any(
                self.evidence.get(i, {}).get("kind") == "passage"
                for it in a["security_interpretation"] for i in it.get("evidence_ids") or []):
            problems.append("security_interpretation must cite at least one passage evidence ID (E..ATTACK-/CAPEC-/ZEEK-/OWASP...)")
        if miss and a.get("decision") != "insufficient_evidence":
            problems.append(f"required evidence missing from {miss}: decision must be insufficient_evidence")
        if a.get("decision") == "benign" and a.get("suspected_class") not in (None, "none"):
            problems.append("suspected_class must be 'none' when decision is benign")
        if a.get("decision") == "attack" and a.get("suspected_class") in (None, "none"):
            problems.append("suspected_class must name the attack class when decision is attack")
        return problems


    # ---------------------------------------------------------------- v12: validator in the loop
    def draft_claims(self, assessment, tag):
        """Run the FROZEN validator (validate.py, unchanged) on a draft. The draft is written to drafts/<tag>/ only."""
        from .validate import validate
        d = self.dir / "drafts" / tag
        d.mkdir(parents=True, exist_ok=True)
        self.trace_f.flush()
        (d / "trace.jsonl").write_text((self.dir / "trace.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
        (d / "evidence.json").write_text(json.dumps(self.evidence, default=str), encoding="utf-8")
        (d / "assessment.json").write_text(json.dumps({"investigation_id": self.inv_id, "case_id": self.case_id,
                                                       "status": "complete", "assessment": assessment}, default=str),
                                           encoding="utf-8")
        return validate(d)["claims"]

    def validator_feedback(self, accepted, wmsgs, allowed, shown):
        """At most fb_rounds rounds: tell the agent which claims the validator finds unsupported and why; accept a
        rewrite only if it passes the structural check AND keeps decision, suspected_class and severity unchanged.
        Otherwise the last accepted draft stays. Returns the final assessment."""
        keep = ("decision", "suspected_class", "severity")
        msgs = list(wmsgs)
        for rnd in range(1, self.fb_rounds + 1):
            if time.time() - self.t0 > self.lim["max_seconds"] * 1.5:
                self.log("validator_feedback", round=rnd, skipped="time budget"); break
            claims = self.draft_claims(accepted, f"round{rnd}")
            lines = feedback_lines(claims)
            self.log("validator_feedback", round=rnd, claims=len(claims), unsupported=len(lines), feedback=lines)
            if not lines:
                break
            fixed = {k: accepted.get(k) for k in keep}
            msgs = msgs + [{"role": "assistant", "content": json.dumps({k: v for k, v in accepted.items() if k != "case_id"})},
                           {"role": "user", "content": "An automatic evidence check found statements that the cited evidence "
                            "does not support:\n" + "\n".join(lines) + "\n\nWrite the full JSON again. For each listed statement: "
                            "correct it, cite the evidence that supports it, or remove it (keep at least 2 key_findings and 1 "
                            "security_interpretation). Do not change other statements unless needed. Keep decision, "
                            f"suspected_class and severity exactly as they are: {json.dumps(fixed)}."}]
            try:
                r = self.call_llm(msgs, [], "validator_feedback", fmt=assessment_schema(
                    allowed, [e["evidence_id"] for e in shown if e["kind"] == "passage"]) if allowed else ASSESSMENT_SCHEMA)
            except LLMError as e:
                self.log("validator_feedback_result", round=rnd, accepted=False, reason=f"LLM unavailable: {e}"); break
            try:
                cand = json.loads(r["content"])
            except json.JSONDecodeError as e:
                self.log("validator_feedback_result", round=rnd, accepted=False, reason=f"not valid JSON: {e}"); continue
            cand, notes = self.normalise(cand)
            probs = self.check_submission(cand)
            changed = [k for k in keep if cand.get(k) != fixed[k]]
            if changed:
                probs = probs + [f"changed {changed} (not allowed in a correction round)"]
            self.log("validator_feedback_result", round=rnd, accepted=not probs, problems=probs, submitted=cand)
            if not probs:
                accepted = dict(cand, case_id=self.case_id)
        return accepted

    # ---------------------------------------------------------------- main loop
    def run(self):
        self.t0 = time.time()
        meta = self.llm.info()
        self.log("investigation_start", case_id=self.case_id, label=self.label, config=self.cfg["name"],
                 llm=meta, limits=self.lim, required_tools=self.cfg.get("required_tools", EVIDENCE_TOOLS),
                 show_addresses=self.cfg.get("show_addresses", False), fail_tools=self.cfg.get("fail_tools", []),
                 harness_version="2-phase-v12" if self.fb_rounds else "2-phase-v11", prompt_variant=self.variant,
                 tools_enabled=self.enabled, validator_feedback_rounds=self.fb_rounds,
                 provenance=self.provenance())
        msgs = [{"role": "system", "content": SYSTEM_PROMPT if self.variant == "standard" else SYSTEM_PROMPT_NO_DETECTOR},
                {"role": "user", "content": f"Investigate CASE: {self.case_id}\nDecide whether this flow is benign, an "
                 "attack (and which class), or whether the evidence is insufficient."}]
        assessment, status, reason, nudges, topic_nudged = None, "incomplete", None, 0, False

        # ---- phase 1: evidence gathering
        self.log("phase", name="evidence_gathering")
        while True:
            reason = self.budget_reason()
            if reason:
                break
            try:
                # offer only tools that are still allowed (per-tool limit not reached): a tool the model cannot
                # use any more is removed from its menu instead of being refused call after call
                caps = self.lim.get("max_calls_per_tool", {})
                avail = [sc for sc in self.schemas if sum(1 for x in self.calls if x["tool"] == sc["function"]["name"])
                         < caps.get(sc["function"]["name"], 10 ** 6)] if self.n_tool < self.lim["max_tool_calls"] else []
                if len(avail) < len(self.schemas):
                    self.log("tools_offered", tools=[sc["function"]["name"] for sc in avail])
                r = self.call_llm(msgs, avail, "evidence")
                if self.n_llm == 1 and self.cfg.get("backend", "ollama") == "ollama":
                    from .llm import ollama_placement
                    self.log("runtime_placement", **ollama_placement(self.cfg.get("endpoint", "http://localhost:11434"),
                                                                     self.cfg["model"]))
            except LLMError as e:
                self.log("llm_call", n=self.n_llm, phase="evidence", status="error", error=str(e))
                reason = f"LLM unavailable: {e}"; break
            msgs.append({"role": "assistant", "content": r["content"],
                         **({"tool_calls": r["raw_message"].get("tool_calls")} if r["tool_calls"] else {})})
            if r["tool_calls"]:
                detector_seen = any(x["tool"] == "run_intrusion_detector" and x["status"] == "ok" for x in self.calls)
                for c in r["tool_calls"]:
                    if (c["name"] == "explain_prediction" and isinstance(c["arguments"], dict)
                            and c["arguments"].get("target_class") and not detector_seen):
                        # The model cannot know the predicted class before it has seen the detector result, so a
                        # target class chosen in the same turn is a guess: explain the predicted class instead (logged).
                        self.log("argument_overridden", tool="explain_prediction", removed={"target_class":
                                 c["arguments"]["target_class"]}, reason="detector result not yet seen by the model")
                        c = {"name": c["name"], "arguments": {k: v for k, v in c["arguments"].items() if k != "target_class"}}
                    key = (c["name"], json.dumps(c["arguments"], sort_keys=True, default=str))
                    prev = self.seen_calls.get(key)
                    if prev:
                        self.log("duplicate_call", tool=c["name"], arguments=c["arguments"], same_as=prev)
                        msgs.append({"role": "tool", "tool_name": c["name"], "content":
                                     f"NOT EXECUTED: identical to earlier call {prev}; its evidence is above. Do not "
                                     "repeat a call. Use different arguments, another tool, or finish with your summary."})
                        continue
                    if c["name"] == "retrieve_security_knowledge" and isinstance(c["arguments"], dict):
                        # reserve the last retrieval for the predicted class if it has not been looked up yet
                        det = next((x for x in self.calls if x["tool"] == "run_intrusion_detector" and x["status"] == "ok"), None)
                        pred = det["summary"]["predicted_class"] if det else None
                        done_topics = {x["arguments"].get("topic") for x in self.calls if x["tool"] == "retrieve_security_knowledge"
                                       and x["status"] == "ok" and isinstance(x["arguments"], dict)}
                        rcap = self.lim.get("max_calls_per_tool", {}).get("retrieve_security_knowledge", 99)
                        n_ret = sum(1 for x in self.calls if x["tool"] == "retrieve_security_knowledge")
                        if (pred and pred != "benign" and pred not in done_topics and c["arguments"].get("topic") != pred
                                and n_ret + 1 >= rcap):
                            self.log("reserved_retrieval", requested=c["arguments"].get("topic"), required=pred)
                            msgs.append({"role": "tool", "tool_name": c["name"], "content":
                                         f"REFUSED: only one knowledge search is left and the class the detector predicts "
                                         f"({pred}) has not been looked up. Call retrieve_security_knowledge with "
                                         f"case_id {self.case_id} and topic {pred}."})
                            continue
                    cap = self.lim.get("max_calls_per_tool", {}).get(c["name"])
                    if cap is not None and sum(1 for x in self.calls if x["tool"] == c["name"]) >= cap:
                        self.log("budget", detail=f"per-tool limit {cap} reached", tool=c["name"])
                        msgs.append({"role": "tool", "tool_name": c["name"], "content":
                                     f"REFUSED: {c['name']} may be called at most {cap} times per investigation. "
                                     "Finish with your summary or use another tool."})
                        continue
                    if isinstance(c["arguments"], dict) and "case_id" in c["arguments"] and c["arguments"]["case_id"] != self.case_id:
                        self.log("scope_violation", tool=c["name"], arguments=c["arguments"], expected=self.case_id)
                        msgs.append({"role": "tool", "tool_name": c["name"], "content":
                                     f"REFUSED: this investigation is about case_id {self.case_id} only; "
                                     f"you passed {c['arguments']['case_id']!r}."})
                        continue
                    if self.n_tool >= self.lim["max_tool_calls"]:
                        msgs.append({"role": "tool", "tool_name": c["name"],
                                     "content": "REFUSED: tool-call budget exhausted; finish with a plain-text summary."})
                        self.log("budget", detail="tool call refused: budget exhausted", tool=c["name"])
                        continue
                    res = self.exec_tool(c["name"], c["arguments"])
                    if res["status"] == "ok":
                        self.seen_calls[key] = res["call_id"]
                    msgs.append(self.tool_message(res))
                continue
            # no tool call: the model considers the evidence complete
            missing = [t for t, ok in self.required_status().items() if not ok and not self.failed_twice(t)]
            if missing and nudges < self.lim.get("max_nudges", 2) and self.n_tool < self.lim["max_tool_calls"]:
                nudges += 1
                self.log("nudge", missing=missing, n=nudges)
                msgs.append({"role": "user", "content": f"Before finishing, call these required tools for case "
                             f"{self.case_id}: {', '.join(missing)}."})
                continue
            # knowledge about the predicted class: if the detector predicts an attack class and no successful
            # retrieval used that topic, remind the agent once (only if its retrieval limit still allows a call)
            det = next((x for x in self.calls if x["tool"] == "run_intrusion_detector" and x["status"] == "ok"), None)
            pred = det["summary"]["predicted_class"] if det else None
            topics = {x["arguments"].get("topic") for x in self.calls
                      if x["tool"] == "retrieve_security_knowledge" and x["status"] == "ok" and isinstance(x["arguments"], dict)}
            n_ret = sum(1 for x in self.calls if x["tool"] == "retrieve_security_knowledge")
            cap = self.lim.get("max_calls_per_tool", {}).get("retrieve_security_knowledge", 99)
            if (pred and pred != "benign" and pred not in topics and not topic_nudged and n_ret < cap
                    and self.n_tool < self.lim["max_tool_calls"]):
                topic_nudged = True
                self.log("nudge", missing=[f"retrieve_security_knowledge(topic={pred})"], n="topic")
                msgs.append({"role": "user", "content": f"Before finishing, call retrieve_security_knowledge with "
                             f"case_id {self.case_id} and topic {pred} (the class the detector predicts), so that your "
                             "assessment can be checked against knowledge about that attack."})
                continue
            reason = None
            break

        # ---- phase 2: assessment writing (schema-constrained)
        if not (reason and reason.startswith("LLM unavailable")):
            self.log("phase", name="assessment_writing", entered_because=reason or "evidence complete")
            shown, seen_passages = [], set()
            for e in self.evidence.values():
                if e["kind"] == "passage":
                    pid = e["content"]["passage_id"]
                    if pid in seen_passages:
                        continue
                    seen_passages.add(pid)
                shown.append(e)
            allowed = [e["evidence_id"] for e in shown]
            index = "\n".join(index_line(e) for e in shown) or "(no evidence was collected)"
            # only required tools that NEVER succeeded are reported as unavailable evidence; a call that failed and
            # was later repeated successfully (e.g. a mistyped argument) is not missing evidence
            unavailable = [t for t, ok in self.required_status().items() if not ok]
            prompt = (WRITE_PROMPT if self.variant == "standard" else WRITE_PROMPT_NO_DETECTOR).format(case=self.case_id, index=index)
            if unavailable:
                last_err = {c["tool"]: c["error"] for c in self.calls if c["status"] != "ok"}
                prompt += "\n\nUNAVAILABLE REQUIRED EVIDENCE (the tool never succeeded):\n" + "\n".join(
                    f"- {t}: {last_err.get(t, 'not called')}" for t in unavailable)
            # Fresh, short context for writing: the agent's own phase-1 summary + the evidence index (instead of
            # re-sending the whole tool conversation), which keeps the prompt small for small models.
            summary = next((m["content"] for m in reversed(msgs) if m["role"] == "assistant" and m.get("content")), "")
            wmsgs = [{"role": "system", "content": "You are a network security analyst writing the final, evidence-"
                      "cited assessment of an investigation. Output only JSON that follows the given schema."},
                     {"role": "user", "content": prompt + ("\n\nYOUR EVIDENCE SUMMARY FROM THE INVESTIGATION:\n"
                                                         + summary[:3000] if summary else "")}]
            for attempt in range(1, self.lim.get("max_corrections", 2) + 2):
                if time.time() - self.t0 > self.lim["max_seconds"] * 1.5:
                    reason = "time budget exhausted during assessment writing"; break
                try:
                    r = self.call_llm(wmsgs, [], "assessment", fmt=assessment_schema(allowed, [e["evidence_id"] for e in shown if e["kind"] == "passage"]) if allowed else ASSESSMENT_SCHEMA)
                except LLMError as e:
                    reason = f"LLM unavailable: {e}"; break
                try:
                    cand = json.loads(r["content"])
                except json.JSONDecodeError as e:
                    probs, cand = [f"output is not valid JSON: {e}"], None
                else:
                    cand, notes = self.normalise(cand)
                    if notes:
                        self.log("normalisation", notes=notes)
                    probs = self.check_submission(cand)
                self.log("submission_check", attempt=attempt, problems=probs, submitted=cand)
                if not probs:
                    assessment = dict(cand, case_id=self.case_id); status = "complete"; reason = None
                    break
                wmsgs = wmsgs + [{"role": "assistant", "content": r["content"]},
                                 {"role": "user", "content": "The assessment was rejected. Fix these problems and write "
                                  "the full JSON again:\n- " + "\n- ".join(probs)}]
            else:
                reason = "assessment rejected after maximum corrections"
            if assessment is not None and self.fb_rounds:
                assessment = self.validator_feedback(assessment, wmsgs, allowed, shown)

        if assessment is not None:
            missing = [t for t, ok in self.required_status().items() if not ok]
            if missing:
                status, reason = "incomplete", f"required evidence unavailable: {missing}"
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
