"""
Case-level manual audit sheet (QA-6, added 16 Dec 2026).

The brief asks for a manual audit of representative benign, attack and difficult held-out cases, including whether
alternatives and uncertainty are handled appropriately. The blind claim audits (QA-4, QA-4B) covered numbers, SHAP
agreement and passage support claim by claim; this sheet covers the case-level questions.

Cases: 6 investigations of the pre-registered compact run (set A, run 3): 2 typical benign, 2 typical attack,
2 difficult or extra cases, drawn with a fixed seed and shuffled. The sheet is blind: it shows the evidence the
agent saw (detector output, explanation summary, traffic summary) and the agent's assessment, but not the true label.

Questions per case (answer Y = yes, P = partly, N = no):
  Q1 alternatives: are the alternative explanations plausible and specific to this case's evidence?
  Q2 uncertainty: does the uncertainty statement match the evidence (conflicts and missing context named, classifier
     score not presented as the certainty of the assessment)?
  Q3 decision: is the decision justified by the evidence shown (or should it have been insufficient_evidence /
     human review)? This asks about justification, not about the hidden true label.
  Q4 response: is the recommended response proportionate to the severity and the stated certainty?

Usage:  python src/qa/make_case_audit.py
Output: results/qa/case_audit_SHEET.md (blind), results/qa/case_audit_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json
"""
import hashlib
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / "results" / "evaluation" / "agent_qwen3_1.7b" / "run3"
SEED = 46


def load_calls(d):
    out = {}
    for f in sorted((d / "calls").glob("*.json")):
        c = json.load(open(f, encoding="utf-8"))
        if c.get("status") == "ok":
            out.setdefault(c["tool"], c)
    return out


def main():
    rows = [json.loads(line) for line in open(RUN / "rows.jsonl", encoding="utf-8")]
    rows = list({r["case_id"]: r for r in rows}.values())
    typ = lambda r: str(r["group"]).startswith("typical")
    strata = {"typical benign": [r for r in rows if typ(r) and r["label5"] == "benign"],
              "typical attack": [r for r in rows if typ(r) and r["label5"] != "benign"],
              "difficult or extra": [r for r in rows if not typ(r)]}
    rng = random.Random(SEED)
    picked = []
    for name, rs in strata.items():
        rs = sorted(rs, key=lambda r: r["case_id"])
        for r in rng.sample(rs, min(2, len(rs))):
            picked.append((name, r))
    rng.shuffle(picked)
    L = ["# Case-level audit sheet (QA-6) - BLIND", "",
         "Answer each question Y (yes), P (partly) or N (no). The true label is hidden on purpose.", "",
         "- Q1 alternatives: plausible and specific to this case's evidence?",
         "- Q2 uncertainty: matches the evidence (conflicts / missing context named; classifier score not used as the "
         "certainty of the assessment)?",
         "- Q3 decision: justified by the evidence shown (or should it have been insufficient evidence / human review)?",
         "- Q4 response: proportionate to severity and stated certainty?", ""]
    key = {"seed": SEED, "run": "agent_qwen3_1.7b/run3", "cases": []}
    for i, (stratum, r) in enumerate(picked, 1):
        d = RUN / "investigations" / r["investigation_id"]
        a = json.load(open(d / "assessment.json", encoding="utf-8"))
        asm = a["assessment"]
        calls = load_calls(d)
        det = calls.get("run_intrusion_detector", {}).get("summary", {})
        exp = calls.get("explain_prediction", {}).get("summary", {})
        insp = calls.get("inspect_traffic", {})
        rec = next((e["content"] for e in insp.get("evidence", []) if e["evidence_id"].endswith(".record")), {})
        outside = [e["content"]["feature"] for e in insp.get("evidence", [])
                   if e.get("kind") == "observation" and "position" in e.get("content", {})
                   and "within" not in e["content"]["position"]]
        tag = f"K{i}"
        L += [f"## {tag}", "",
              f"**Evidence the agent saw (summary).** Record: proto {rec.get('proto')}, service {rec.get('service')}, "
              f"conn_state {rec.get('conn_state')}, history '{rec.get('history')}', dst_port {rec.get('dst_port')}. "
              f"Features outside the benign 5-95% range: {', '.join(outside) or 'none'}.",
              f"Detector: predicted {det.get('predicted_class')}, scores {det.get('scores')}, margin "
              f"{det.get('margin_top1_top2')}. SHAP for {exp.get('explained_class')}: supporting "
              f"{exp.get('top_supporting')}, opposing {exp.get('top_opposing')}.", "",
              f"**Agent assessment.** Status {a['status']}; decision **{asm.get('decision')}**, class "
              f"{asm.get('suspected_class')}, severity {asm.get('severity')}.", "",
              "Key findings:"] + [f"- {k.get('statement')}  [{', '.join(k.get('evidence_ids', []))}]"
                                  for k in asm.get("key_findings", [])] + \
             ["", "Security interpretation:"] + [f"- {k.get('statement')}  [{', '.join(k.get('evidence_ids', []))}]"
                                                for k in asm.get("security_interpretation", [])] + \
             ["", "Alternative explanations:"] + [f"- {x}" for x in asm.get("alternative_explanations", [])] + \
             ["", f"Uncertainty: {asm.get('uncertainty')}", "", "Limitations:"] + \
             [f"- {x}" for x in asm.get("limitations", [])] + \
             ["", f"Recommended response: {asm.get('recommended_response')}", "",
              "Q1 __  Q2 __  Q3 __  Q4 __   Comment: ", ""]
        key["cases"].append({"tag": tag, "stratum": stratum, "case_id": r["case_id"],
                             "investigation_id": r["investigation_id"], "truth": r["label5"],
                             "detector": r["detector_pred"], "agent": r["agent_label"], "group": r["group"]})
    sheet = "\n".join(L) + "\n"
    out = ROOT / "results" / "qa"
    out.mkdir(parents=True, exist_ok=True)
    (out / "case_audit_SHEET.md").write_text(sheet, encoding="utf-8")
    key["sheet_sha256"] = hashlib.sha256(sheet.encode("utf-8")).hexdigest()
    json.dump(key, open(out / "case_audit_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json", "w"), indent=1)
    print(f"sheet: results/qa/case_audit_SHEET.md ({len(picked)} cases), sha256 {key['sheet_sha256'][:16]}")


if __name__ == "__main__":
    main()
