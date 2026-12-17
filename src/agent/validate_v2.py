"""
Validator v2: v1 (src/agent/validate.py, frozen, unchanged) plus five checks found by the QA-4 human audit.
Plan: notes/validator_v2_plan.md (written before building). Writes validation_v2.json next to validation.json;
never modifies v1 output. A claim is supported by v2 when it passes all v1 checks AND D, O, M2, Z, B.
  D   model claims need model evidence (prediction / explanation item cited)
  O   attack interpretations need a cited item about THIS connection that points to an attack
  M2  magnitude words checked against cited ranged observations, with synonym matching
  Z   a Zeek state given to this connection must be shown by an observation, not only a definition passage
  B   benign / not-benign statements must agree with the direction of cited class profiles
Usage: python src/agent/validate_v2.py <investigation_dir>   |   python src/agent/validate_v2.py --all <results_dir>
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate as v1  # noqa: E402

MODEL = re.compile(r"\b(detector|model|prediction|predict(?:s|ed)?|classifier|classified|score[sd]?|random forest|shap)\b", re.I)
ATTACKISH = re.compile(r"\b(attack|malicious|suspicious|intrusion|exploit|threat)\b", re.I)
NEG_ATTACK = re.compile(r"\bno (?:signs?|evidence|indication)s? of (?:an? )?(?:attack|malicious)|\bnot (?:an? )?(?:attack|malicious)", re.I)
BENIGN_POS = re.compile(r"\b(benign|normal (?:traffic|behaviou?r)|legitimate)\b", re.I)
NOT_BENIGN = re.compile(r"\bnot (?:typical |aligned with |consistent with )?(?:normal|benign)|inconsistent with benign|not aligned with benign", re.I)
VERY = re.compile(r"\b(very|extremely|unusually|anomalous(?:ly)?|unusual|abnormal)\b", re.I)
STATES = ["SF", "S0", "S1", "S2", "S3", "REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"]
STATE_RE = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(sorted(STATES, key=len, reverse=True)) + r")(?![A-Za-z0-9_])")
SYN = {"pkt": ["packet"], "pkts": ["packets"], "src": ["originator", "source", "sent by the originator"],
       "dst": ["responder", "destination", "sent by the responder"], "bytes": ["bytes"], "ratio": ["ratio"],
       "rate": ["rate"], "len": ["length", "events"], "hist": ["history", "historical"], "duration": ["duration"]}
ATTACK_CLASSES = ("bruteforce", "flood", "probe", "web")


def feature_mentioned(feat, meaning, st):
    s = st.lower()
    if feat.lower() in s or feat.replace("_", " ").lower() in s:
        return True
    if meaning and meaning.lower().split(" (")[0] in s:
        return True
    parts = feat.lower().split("_")
    hits = 0
    for p in parts:
        alts = [p] + SYN.get(p, [])
        hits += any(re.search(r"\b" + re.escape(a), s) for a in alts)
    return hits >= max(2, len(parts) - 1)


def named_classes(st):
    return [c for c, pat in v1.CLASS_WORDS.items() if re.search(pat, st, re.I)]


def check_claim(st, cited):
    kinds = [x["kind"] for x in cited]
    errs = {}
    # D
    model_ev = [x for x in cited if x["kind"] in ("prediction", "explanation")]
    if MODEL.search(st) and not model_ev:
        errs["D_model_evidence"] = "statement about the model/detector/SHAP but no prediction or explanation item cited"
    # O
    classes = [c for c in named_classes(st) if c in ATTACK_CLASSES]
    claims_attack = (classes or ATTACKISH.search(st)) and not NEG_ATTACK.search(st)
    if claims_attack:
        pts = False
        for x in cited:
            c = x["content"]
            if x["kind"] == "prediction" and (c.get("predicted_class") in ATTACK_CLASSES or c.get("class") in ATTACK_CLASSES):
                pts = True
            elif x["kind"] == "explanation" and c.get("explained_class") in ATTACK_CLASSES and c.get("direction", "supports") == "supports":
                pts = True
            elif x["kind"] == "observation" and "position" in c and "within" not in c["position"]:
                pts = True
            elif x["kind"] == "class_profile":
                sh = c.get("share_of_training_flows_by_class", {})
                if sh and max(sh.get(k, 0) for k in ATTACK_CLASSES) > sh.get("benign", 0):
                    pts = True
        if not pts:
            errs["O_connection_support"] = "attack interpretation without a cited item about this connection that points to an attack"
    # M2
    ranged = [x["content"] for x in cited if x["kind"] == "observation" and "position" in x["content"] and "feature" in x["content"]]
    high, low = v1.HIGH.search(st) or (VERY.search(st) and not v1.LOW.search(st)), v1.LOW.search(st)
    targets = [c for c in ranged if feature_mentioned(c["feature"], c.get("meaning", ""), st)]
    if not targets and len(ranged) == 1:
        targets = ranged
    m = []
    for c in targets:
        pos = c["position"]
        if high and not low and ("within" in pos or "below" in pos):
            m.append(f"{c['feature']}: called high/unusual but '{pos}'")
        elif low and not high and ("within" in pos or "above" in pos):
            m.append(f"{c['feature']}: called low/small but '{pos}'")
    if m:
        errs["M2_magnitude"] = m
    # Z
    stated = set(STATE_RE.findall(st))
    if stated:
        shown = set()
        for x in cited:
            c = x["content"]
            if x["kind"] in ("observation", "class_profile", "benign_comparison"):
                if c.get("conn_state"):
                    shown.add(c["conn_state"])
                if c.get("field") == "conn_state":
                    shown.add(str(c.get("observed")))
            if x["kind"] == "explanation" and str(c.get("feature", "")).startswith("conn_state_") and c.get("value") == 1:
                shown.add(c["feature"].split("conn_state_", 1)[1])
        missing = sorted(stated - shown)
        if missing:
            errs["Z_state_observed"] = f"state(s) {missing} not shown by any cited observation (definitions do not count)"
    # B
    profiles = [x["content"]["share_of_training_flows_by_class"] for x in cited
                if x["kind"] == "class_profile" and x["content"].get("share_of_training_flows_by_class")]
    if profiles:
        attack_higher = sum(max(p.get(k, 0) for k in ATTACK_CLASSES) > p.get("benign", 0) for p in profiles)
        if NOT_BENIGN.search(st):
            if attack_higher <= len(profiles) / 2:
                errs["B_profile_direction"] = "says not benign, but benign has the highest share in most cited class profiles"
        elif (BENIGN_POS.search(st) or NEG_ATTACK.search(st)) and not classes:
            if attack_higher > len(profiles) / 2:
                errs["B_profile_direction"] = "says benign/no attack, but an attack class has a higher share in most cited class profiles"
    return errs


def validate_v2(inv_dir):
    d = Path(inv_dir)
    r1 = json.loads((d / "validation.json").read_text(encoding="utf-8")) if (d / "validation.json").exists() else v1.validate(d)
    ev = json.load(open(d / "evidence.json", encoding="utf-8"))
    claims = []
    for c in r1["claims"]:
        cited = [ev[x] for x in c["evidence_ids"] if x in ev]
        e2 = check_claim(c["statement"], cited)
        claims.append({"section": c["section"], "index": c["index"], "statement": c["statement"],
                       "v1_supported": c["supported"], "v2_extra_failures": e2,
                       "supported": c["supported"] and not e2})
    n = len(claims); u = sum(not c["supported"] for c in claims)
    out = {"investigation_id": r1["investigation_id"], "case_id": r1["case_id"], "validator": "v2",
           "n_claims": n, "unsupported_v1": sum(not c["v1_supported"] for c in claims), "unsupported_v2": u,
           "unsupported_claim_rate_v2": round(u / n, 4) if n else None, "claims": claims}
    (d / "validation_v2.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


if __name__ == "__main__":
    if sys.argv[1] == "--all":
        dirs = sorted(p.parent for p in Path(sys.argv[2]).rglob("validation.json"))
        tot = [0, 0, 0]
        for p in dirs:
            try:
                o = validate_v2(p); tot[0] += o["n_claims"]; tot[1] += o["unsupported_v1"]; tot[2] += o["unsupported_v2"]
            except Exception as e:  # noqa: BLE001
                print("skip", p.name, e)
        print(f"{len(dirs)} investigations, {tot[0]} claims; unsupported v1 {tot[1]}, v2 {tot[2]}")
    else:
        print(json.dumps(validate_v2(sys.argv[1]), indent=1)[:3000])
