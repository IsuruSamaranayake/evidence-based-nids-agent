"""
Detector-anchored agent (v13, added 16 Dec 2026; plan: notes/part4_anchored_plan.md).

Motivation (from earlier, already-reported results): on typical traffic (set D) every agent configuration LOWERED the
detector's accuracy (0.79-0.84 vs 0.97) by changing or abstaining on correct detector decisions, and fixed none of the
detector's errors. v13 keeps the frozen harness (harness.py, unchanged) and adds one decision rule chosen on the
VALIDATION split, never on test data:

  On the validation split the detector was correct for 96.5% of flows whose margin between the two highest class
  scores is >= 0.3, and for 48.7% below it; among wrong low-margin flows the second class was right in 71%.
  Therefore:
  - margin >= 0.3: the decision must follow the detector's class. The agent still gathers and tests the evidence,
    writes the cited assessment, and reports a disagreement in `detector_check` ("conflicting") with a human-review
    recommendation, instead of overriding the label.
  - margin <  0.3: the agent chooses between the detector's top two classes using the evidence, or decides
    insufficient_evidence.
  - If required evidence is missing, insufficient_evidence stays mandatory (frozen harness rule).

The rule is enforced in the structured-output schema (allowed decision / class values) and in the submission check
(allowed (decision, class) pairs). Every investigation logs an `anchor` trace event with the detector's top two
classes, the margin and the allowed outcomes, so the constraint is visible in the trace.

Only active when the configuration contains "anchor_margin". The frozen Investigation class is subclassed; its file is
not modified.
"""
import copy

from . import harness as H

ANCHOR_RULE = """
- Decision rule (detector anchoring): the detector is the validated decision-maker. On held-out validation data it was correct for 96.5% of flows whose margin between its two highest class scores is at least {tau}, and for only 49% below that. If the margin is at least {tau}, your decision must follow the detector's class: your task is to test it against the evidence, explain it with cited evidence, and report any conflict for human review (you do not override it). If the margin is below {tau}, choose between the detector's two highest classes using the evidence, or decide insufficient_evidence."""

WRITE_RULE = """

DECISION RULE FOR THIS CASE (detector anchoring, margin threshold {tau} chosen on validation data):
detector top class {c1} (score {s1}), second class {c2} (score {s2}), margin {m}.
Allowed (decision, suspected_class) pairs: {pairs}.
- detector_check: "conflicting" if the cited evidence contradicts the detector's top class (then recommend human
  review in recommended_response), otherwise "consistent"."""


def _pair(label):
    return ("benign", "none") if label == "benign" else ("attack", label)


class AnchoredInvestigation(H.Investigation):
    VERSION = "2-phase-v11+anchored-v13"

    def __init__(self, cfg, *a, **k):
        super().__init__(cfg, *a, **k)
        self.tau = float(cfg["anchor_margin"])
        self._anchor_logged = False

    # ---- detector view from the evidence store (first successful detector call)
    def detector_view(self):
        pred = next((e for e in self.evidence.values()
                     if e["kind"] == "prediction" and e["evidence_id"].endswith(".prediction")), None)
        if pred is None:
            return None
        prefix = pred["evidence_id"].split(".")[0] + ".score_"
        scores = {e["content"]["class"]: float(e["content"]["score"]) for e in self.evidence.values()
                  if e["evidence_id"].startswith(prefix)}
        if len(scores) < 2:
            return None
        (c1, s1), (c2, s2) = sorted(scores.items(), key=lambda kv: -kv[1])[:2]
        return {"top1": c1, "score1": s1, "top2": c2, "score2": s2, "margin": round(s1 - s2, 4)}

    def allowed_pairs(self):
        v = self.detector_view()
        if v is None:
            return None, None
        pairs = [_pair(v["top1"])]
        if v["margin"] < self.tau:
            pairs += [_pair(v["top2"]), ("insufficient_evidence", "none")]
        if any(not ok for ok in self.required_status().values()) and ("insufficient_evidence", "none") not in pairs:
            pairs.append(("insufficient_evidence", "none"))      # frozen rule: missing evidence -> insufficient
        return v, pairs

    # ---- prompts and schema: applied at LLM-call time, original messages are not modified
    def call_llm(self, msgs, tools, phase, fmt=None):
        if msgs and msgs[0].get("role") == "system" and msgs[0].get("content") == H.SYSTEM_PROMPT:
            msgs = [dict(msgs[0], content=H.SYSTEM_PROMPT + ANCHOR_RULE.format(tau=self.tau))] + list(msgs[1:])
        if phase == "assessment":
            v, pairs = self.allowed_pairs()
            if v is not None:
                if not self._anchor_logged:
                    self.log("anchor", version=self.VERSION, tau=self.tau, **v,
                             allowed=[list(p) for p in pairs])
                    self._anchor_logged = True
                text = WRITE_RULE.format(tau=self.tau, c1=v["top1"], s1=v["score1"], c2=v["top2"], s2=v["score2"],
                                         m=v["margin"], pairs=", ".join(f"({d}, {c})" for d, c in pairs))
                msgs = list(msgs)
                first_user = next(i for i, m in enumerate(msgs) if m["role"] == "user")
                msgs[first_user] = dict(msgs[first_user], content=msgs[first_user]["content"] + text)
                fmt = copy.deepcopy(fmt if fmt is not None else H.ASSESSMENT_SCHEMA)
                fmt["properties"]["decision"]["enum"] = sorted({d for d, _ in pairs})
                fmt["properties"]["suspected_class"]["enum"] = sorted({c for _, c in pairs})
                fmt["properties"]["detector_check"] = {"type": "string", "enum": ["consistent", "conflicting"]}
                fmt["required"] = list(fmt["required"]) + ["detector_check"]
        return super().call_llm(msgs, tools, phase, fmt)

    def check_submission(self, a):
        problems = super().check_submission(a)
        v, pairs = self.allowed_pairs()
        if v is not None:
            if (a.get("decision"), a.get("suspected_class")) not in pairs:
                problems.append("decision rule (detector anchoring): (decision, suspected_class) must be one of "
                                + ", ".join(f"({d}, {c})" for d, c in pairs))
            if a.get("detector_check") not in ("consistent", "conflicting"):
                problems.append("detector_check must be 'consistent' or 'conflicting'")
        return problems


def make_investigation(cfg, *a, **k):
    """Dispatcher used by evaluate_agent_anchored.py: anchored only when the config asks for it."""
    cls = AnchoredInvestigation if cfg.get("anchor_margin") is not None else H.Investigation
    return cls(cfg, *a, **k)
