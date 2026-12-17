"""
Evidence validator. Re-reads an investigation folder (trace, call results, evidence, assessment) and checks
traceability and the factual support of every claim. It does not trust the agent: required-tool completion is
read from the harness trace, not from the assessment.

Claim = one statement in key_findings or security_interpretation. A claim is SUPPORTED when all hold:
  R  it cites >= 1 evidence ID and every cited ID resolves to a returned result;
  N  every number in the statement appears in the cited evidence (relative tolerance 1%, or, for a number written
     with decimals, equal after rounding to those decimals; percentages may match fractions x100);
  S  for cited SHAP evidence, a statement that says a feature "supports"/"opposes" (or equivalent) matches
     the sign of that feature's contribution;
  K  every MITRE technique / CAPEC ID mentioned in the statement belongs to a cited passage, and
     security_interpretation statements cite at least one passage;
  M  magnitude words agree with the cited observations: a statement that calls a cited feature high/large/excessive
     (or low/small) is unsupported if that feature's evidence says it lies within the benign 5-95% range
     (or is on the other side of it);
  C  class match: if the statement names exactly one attack class, at least one cited passage relates to that
     class (passage metadata `related_class` in knowledge/passages.jsonl); class-neutral Zeek definitions alone
     do not support a claim about an attack class.
Unsupported-claim rate = unsupported claims / all claims. Free-text fields (alternatives, limitations,
uncertainty, response) are not counted as claims but numbers in them are checked and reported.
Structural checks cannot show that a claim is a correct interpretation; that needs the manual audit.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HIGH = re.compile(r"\b(high|higher|large|larger|excessive|significant(?:ly)?|unusual(?:ly)?|abnormal(?:ly)?|elevated|many|massive|heavy|extreme)\b", re.I)
LOW = re.compile(r"\b(low|lower|small|smaller|few|little|minimal)\b", re.I)
CLASS_WORDS = {"bruteforce": r"brute[- ]?forc|password guess|credential", "flood": r"\bflood|denial[- ]of[- ]service|\bdos\b|\bddos\b|exhaustion",
               "probe": r"\bscan|\bprobe|reconnaissance|fingerprint|service discovery", "web": r"sql inject|cross[- ]site|\bxss\b|web (?:application )?attack"}
_PASSAGE_CLASS = None


def passage_class(pid):
    global _PASSAGE_CLASS
    if _PASSAGE_CLASS is None:
        f = ROOT / "knowledge" / "passages.jsonl"
        _PASSAGE_CLASS = {json.loads(l)["passage_id"]: json.loads(l)["related_class"] for l in open(f, encoding="utf-8")} if f.exists() else {}
    return _PASSAGE_CLASS.get(pid)

NUM = re.compile(r"(?<![A-Za-z0-9_.#-])-?\d+(?:,\d{3})*(?:\.\d+)?(?:e-?\d+)?%?")
EID = re.compile(r"E\d{2}\.[A-Za-z0-9_.#\-]+")
TECH = re.compile(r"\b(T\d{4}(?:\.\d{3})?|CAPEC-\d+)\b")
SUP = re.compile(r"\b(support|supports|supporting|increase[sd]?|push(?:es)? (?:the score )?up|toward)\b", re.I)
OPP = re.compile(r"\b(oppose[sd]?|opposing|against|decrease[sd]?|reduce[sd]?|lower(?:s|ed)?|push(?:es)? (?:the score )?down)\b", re.I)


def numbers_in(obj):
    out = []
    if isinstance(obj, dict):
        for v in obj.values():
            out += numbers_in(v)
    elif isinstance(obj, list):
        for v in obj:
            out += numbers_in(v)
    elif isinstance(obj, bool):
        pass
    elif isinstance(obj, (int, float)):
        out.append(float(obj))
    elif isinstance(obj, str):
        out += [float(m.replace(",", "").rstrip("%")) for m in NUM.findall(obj)]
    return out


def matches(tok, pool):
    pct = tok.endswith("%")
    s = tok.replace(",", "").rstrip("%")
    try:
        v = float(s)
    except ValueError:
        return True
    dec = len(s.split(".")[1]) if "." in s and "e" not in s.lower() else 0
    cands = [v] + ([v / 100] if pct else [])
    for p in pool:
        for c in cands:
            # rounding is accepted only to the decimals actually written (>= 1); a whole number must match within
            # 1% (otherwise "1" would match 0.6048 and small integers would almost always find a match)
            if c == p or (p != 0 and abs(c - p) / abs(p) <= 0.01) or (dec >= 1 and round(p, dec) == c) or \
                    (pct and round(p * 100, dec) == v):
                return True
    return False


def statement_numbers(text):
    clean = EID.sub(" ", text)
    clean = TECH.sub(" ", clean)
    clean = re.sub(r"\bC\d{6}\b", " ", clean)                   # case IDs
    clean = re.sub(r"\b\d+-(?:way|tuple|class|phase|step|layer|bit|byte)s?\b", " ", clean, flags=re.I)  # "3-way handshake" etc.
    clean = re.sub(r"\b(?:5|95)(?:th)?[- ](?:95|5)?%? ?(?:range|percentile)", " ", clean)  # reference-range wording
    return [t for t in NUM.findall(clean)]


def validate(inv_dir):
    d = Path(inv_dir)
    A = json.load(open(d / "assessment.json"))
    ev = json.load(open(d / "evidence.json"))
    trace = [json.loads(l) for l in open(d / "trace.jsonl")]
    tool_events = [t for t in trace if t["event"] == "tool_call"]
    res = {"investigation_id": A["investigation_id"], "case_id": A["case_id"], "status": A["status"], "checks": {}}

    # 1. trace integrity: every logged call has its result file and the evidence it reports
    # result_file may have been written on Windows (backslashes); normalise so traces validate on any OS
    missing_files = [t["call_id"] for t in tool_events if not (d / t["result_file"].replace("\\", "/")).exists()]
    ev_from_trace = {e for t in tool_events for e in t["evidence_ids"]}
    res["checks"]["trace_integrity"] = {
        "pass": not missing_files and ev_from_trace == set(ev),
        "tool_calls_logged": len(tool_events), "missing_result_files": missing_files,
        "evidence_not_in_trace": sorted(set(ev) - ev_from_trace)[:10]}

    # 2. required tools (from the trace)
    req = next(t for t in trace if t["event"] == "investigation_start")["required_tools"]
    ok_tools = {t["tool"] for t in tool_events if t["status"] == "ok"}
    res["checks"]["required_tools"] = {"pass": all(r in ok_tools for r in req),
                                       "completed": {r: r in ok_tools for r in req},
                                       "failed_calls": [{"call_id": t["call_id"], "tool": t["tool"], "status": t["status"]}
                                                        for t in tool_events if t["status"] != "ok"]}

    # 3-6. claims
    a = A["assessment"]; claims = []
    for sect in ("key_findings", "security_interpretation"):
        for i, c in enumerate(a.get(sect) or []):
            if not isinstance(c, dict):
                c = {"statement": str(c), "evidence_ids": []}
            st, ids = c.get("statement", ""), c.get("evidence_ids") or []
            resolved = [x for x in ids if x in ev]
            cited = [ev[x] for x in resolved]
            pool = numbers_in([x["content"] for x in cited])
            nums = statement_numbers(st)
            bad_nums = [n for n in nums if not matches(n, pool)]
            # SHAP sign agreement
            sign_err = []
            for x in cited:
                if x["kind"] == "explanation" and "direction" in x["content"]:
                    feat = x["content"]["feature"]
                    base = re.sub(r"_[^_]+$", "", feat) if feat.count("_") > 1 else feat
                    if feat in st or base in st:
                        says_sup, says_opp = bool(SUP.search(st)), bool(OPP.search(st))
                        if says_sup != says_opp:
                            said = "supports" if says_sup else "opposes"
                            if said != x["content"]["direction"]:
                                sign_err.append(f"{feat}: statement says {said}, SHAP {x['content']['direction']}")
            # knowledge
            passage_docs = {x["content"]["passage_id"].split("#")[0] for x in cited if x["kind"] == "passage"}
            techs = set(TECH.findall(st))
            tech_err = [t for t in techs if not any(t in p for p in passage_docs)]
            need_passage = sect == "security_interpretation" and not passage_docs
            # M: magnitude words vs the cited observation's position relative to the benign range
            mag_err = []
            for x in cited:
                cc = x["content"]
                if x["kind"] == "observation" and "position" in cc and "feature" in cc:
                    words = re.findall(r"[a-z_]+", st.lower())
                    names = {cc["feature"], cc["feature"].replace("_", " "), cc.get("meaning", "").split(" (")[0]}
                    mentioned = any(n and n.lower() in st.lower() for n in names) or \
                        any(w in st.lower() for w in cc.get("meaning", "").lower().split() if w in ("packets", "bytes", "duration", "rate"))
                    if not mentioned:
                        continue
                    within, above, below = "within" in cc["position"], "above" in cc["position"], "below" in cc["position"]
                    if HIGH.search(st) and not LOW.search(st) and (within or below):
                        mag_err.append(f"{cc['feature']}: called high/large but evidence says '{cc['position']}'")
                    elif LOW.search(st) and not HIGH.search(st) and (within or above):
                        mag_err.append(f"{cc['feature']}: called low/small but evidence says '{cc['position']}'")
            # C: class named in the statement vs the classes of the cited passages
            named = [c for c, pat in CLASS_WORDS.items() if re.search(pat, st, re.I)]
            p_classes = {passage_class(x["content"]["passage_id"]) for x in cited if x["kind"] == "passage"}
            class_err = []
            # a claim about attack class X needs a passage about X; class-neutral definitions (Zeek) are not enough
            if len(named) == 1 and p_classes and named[0] not in p_classes:
                class_err.append(f"statement is about {named[0]} but cited passages relate to {sorted(c for c in p_classes if c)}")
            checks = {"R_resolves": bool(ids) and len(resolved) == len(ids), "N_numbers": not bad_nums,
                      "S_shap_sign": not sign_err, "K_knowledge": not tech_err and not need_passage,
                      "M_magnitude": not mag_err, "C_class_match": not class_err}
            claims.append({"section": sect, "index": i, "statement": st, "evidence_ids": ids,
                           "unresolved_ids": [x for x in ids if x not in ev], "unmatched_numbers": bad_nums,
                           "shap_sign_errors": sign_err, "unsupported_technique_ids": tech_err,
                           "missing_passage_citation": need_passage, "magnitude_errors": mag_err,
                           "class_mismatch": class_err, "checks": checks,
                           "supported": all(checks.values())})
    n_ids = sum(len(c["evidence_ids"]) for c in claims)
    n_res = sum(len(c["evidence_ids"]) - len(c["unresolved_ids"]) for c in claims)
    n_uns = sum(not c["supported"] for c in claims)
    free = " ".join([a.get("uncertainty", "") or "", a.get("recommended_response", "") or ""] +
                    [str(x) for x in (a.get("alternative_explanations") or []) + (a.get("limitations") or [])])
    all_pool = numbers_in([x["content"] for x in ev.values()])
    res["checks"]["evidence_references"] = {"pass": n_ids > 0 and n_res == n_ids, "cited": n_ids, "resolved": n_res,
                                            "resolution_rate": round(n_res / n_ids, 4) if n_ids else None}
    res["checks"]["claims"] = {"pass": n_uns == 0 and len(claims) > 0, "n_claims": len(claims), "unsupported": n_uns,
                               "unsupported_claim_rate": round(n_uns / len(claims), 4) if claims else None}
    res["checks"]["free_text_numbers"] = {"unmatched_in_any_evidence": [n for n in statement_numbers(free)
                                                                         if not matches(n, all_pool)]}
    dec, cls = a.get("decision"), a.get("suspected_class")
    res["checks"]["decision_consistency"] = {"pass": (dec == "benign" and cls in (None, "none")) or
                                             (dec == "attack" and cls not in (None, "none")) or dec == "insufficient_evidence"}
    res["claims"] = claims
    res["valid"] = all(v.get("pass", True) for k, v in res["checks"].items() if k != "free_text_numbers") \
        and A["status"] == "complete"
    (d / "validation.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    return res


if __name__ == "__main__":
    r = validate(sys.argv[1])
    for k, v in r["checks"].items():
        print(f"{k:22s} {'PASS' if v.get('pass', True) else 'FAIL'}  " + json.dumps({x: y for x, y in v.items() if x != 'pass'})[:200])
    print("VALID" if r["valid"] else "NOT VALID")
