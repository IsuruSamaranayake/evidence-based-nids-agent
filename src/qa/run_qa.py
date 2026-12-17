"""
Quality assurance for the agent's tools, validator and information boundary (QA-1, QA-2).

Every check compares a tool's output with an INDEPENDENT recomputation from the stored data (not with the tool's
own code path), or tests a property that must hold (SHAP additivity, refusal of disallowed inputs).
This test code may read labels; the agent code may not (checked in B1/B2).

Usage: python src/qa/run_qa.py          -> results/qa/qa_report.md, results/qa/qa_results.json
Exit code 0 only if every check passes.
"""
import builtins
import json
import re
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
P = ROOT / "data" / "processed"
RESULTS = []


def check(cid, name, ok, detail=""):
    RESULTS.append({"id": cid, "name": name, "pass": bool(ok), "detail": str(detail)[:400]})
    print(f"  [{'PASS' if ok else 'FAIL'}] {cid} {name}" + (f"  ({detail})" if detail and not ok else ""))


def close(a, b, rel=1e-3, abs_=1e-6):
    return abs(float(a) - float(b)) <= max(abs_, rel * abs(float(b)))


def main():
    t0 = time.time()
    # ------------------------------------------------------------ B2 part 1: record every file the agent opens
    opened = []
    real_open, real_rp = builtins.open, pd.read_parquet

    def spy_open(f, *a, **k):
        opened.append(str(f)); return real_open(f, *a, **k)

    def spy_rp(f, *a, **k):
        opened.append(str(f)); return real_rp(f, *a, **k)
    builtins.open, pd.read_parquet = spy_open, spy_rp
    from agent.tools import Toolbox, ToolError  # noqa: E402
    from agent.harness import Investigation  # noqa: E402
    cfg = json.load(real_open(ROOT / "configs" / "agent_scripted.json"))
    tb = Toolbox(cfg)
    inv = Investigation(cfg, "C031164", out_root=ROOT / "results" / "qa" / "investigations", toolbox=tb, label="qa")
    out = inv.run()
    builtins.open, pd.read_parquet = real_open, real_rp
    agent_files = sorted(set(Path(f).name for f in opened if str(ROOT) in str(Path(f).resolve())))   # project files only

    # independent data (test code may read labels)
    X = pd.read_parquet(P / "features.parquet").set_index("case_id")
    C = pd.read_parquet(P / "context.parquet").set_index("case_id")
    Y = pd.read_parquet(P / "labels_SCORING_ONLY.parquet").set_index("case_id")
    ref = json.load(open(P / "benign_reference.json"))
    rng = np.random.default_rng(123)
    test_ids = X.index[X.split == "test"].to_numpy()
    sample = list(rng.choice(test_ids, 40, replace=False))

    print("\nQA-1 Tool correctness")
    # T1 inspect_traffic vs raw data
    tr = (X.split == "train").values
    ben_tr = X[tr & (Y.label5.values == "benign")]
    bad = []
    for cid in sample[:30]:
        summ, ev = tb.inspect_traffic(cid)
        e = {x["key"]: x["content"] for x in ev}
        r = X.loc[cid]
        rec = e["record"]
        if (rec["proto"], rec["service"], rec["conn_state"], int(rec["dst_port"])) != (r.proto, r.service, r.conn_state, int(r.dst_port)):
            bad.append((cid, "record"))
        for f, c in e.items():
            if "observed" in c and "benign_median" in c:
                v = float(r[f]); col = ben_tr[f].values
                pct = (col < v).mean() * 100 + (col == v).mean() * 50
                pos = ("below" if v < ref["numeric"][f]["p05"] else "above" if v > ref["numeric"][f]["p95"] else "within")
                if not close(c["observed"], v, 1e-3, 1e-9) or not close(c["benign_percentile_of_observed"], pct, 0, 0.051) \
                        or pos not in c["position"] or not close(c["benign_median"], ben_tr[f].median(), 1e-3, 1e-9):
                    bad.append((cid, f))
        for cat in ("proto", "service", "conn_state"):
            share = (ben_tr[cat] == r[cat]).mean()
            if not close(e[f"benign_share_{cat}"]["share_of_benign_reference_flows"], share, 0, 1e-4):
                bad.append((cid, f"benign_share_{cat}"))
            prof = e[f"class_profile_{cat}"]["share_of_training_flows_by_class"]
            for cl in prof:
                trc = X[tr & (Y.label5.values == cl)]
                if not close(prof[cl], (trc[cat] == r[cat]).mean(), 0, 1e-4):
                    bad.append((cid, f"class_profile_{cat}_{cl}"))
    check("T1", "inspect_traffic values, benign percentiles, positions, shares and class profiles match raw data (30 cases)",
          not bad, bad[:5])

    # T2 detector tool vs Part 1 stored predictions
    pred = pd.read_parquet(ROOT / "results/detector/5class_rf/predictions_test.parquet").set_index("case_id")
    mism, maxd = [], 0.0
    for cid in list(rng.choice(test_ids, 200, replace=False)):
        s, _ = tb.run_intrusion_detector(cid)
        if s["predicted_class"] != pred.loc[cid, "pred"]:
            mism.append(cid)
        for cl, sc in s["scores"].items():
            maxd = max(maxd, abs(sc - pred.loc[cid, f"score_{cl}"]))
    mid = json.load(open(ROOT / "results/detector/5class_rf/metrics.json"))["model_id"]
    check("T2", f"run_intrusion_detector = Part 1 predictions on 200 test cases (max score diff {maxd:.1e}), model ID {mid}",
          not mism and maxd <= 5.01e-5 and s["model_id"] == mid, mism[:5])

    # T3 SHAP additivity and consistency
    bad = []
    for cid in sample[:15]:
        s, ev = tb.explain_prediction(cid)
        head = ev[0]["content"]
        det, _ = tb.run_intrusion_detector(cid)
        if not close(head["base_value"] + head["sum_of_all_contributions"], head["model_score"], 0, 2e-3):
            bad.append((cid, "additivity"))
        if not close(head["model_score"], det["scores"][head["explained_class"]], 0, 2e-3):
            bad.append((cid, "score vs detector"))
        if head["explained_class"] != det["predicted_class"]:
            bad.append((cid, "default class"))
        contribs = [x["content"]["contribution"] for x in ev[1:]]
        if [abs(c) for c in contribs] != sorted([abs(c) for c in contribs], reverse=True):
            bad.append((cid, "order"))
        if any((x["content"]["direction"] == "supports") != (x["content"]["contribution"] > 0) for x in ev[1:]):
            bad.append((cid, "direction"))
    check("T3", "explain_prediction: base + contributions = score, score = detector score, default = predicted class, "
                "sorted by |contribution|, direction = sign (15 cases)", not bad, bad[:5])

    # T4 retrieval
    kb = {json.loads(l)["passage_id"]: json.loads(l) for l in open(ROOT / "knowledge/passages.jsonl", encoding="utf-8")}
    bad = []
    for state in sorted(X.loc[test_ids, "conn_state"].unique()):
        cid = X.index[(X.split == "test") & (X.conn_state == state)][0]
        s, ev = tb.retrieve_security_knowledge(topic="connection_state", case_id=cid)
        want = f"ZEEK-CONN-STATE-{state}#p1"
        if want in kb and ev[0]["content"]["passage_id"] != want:
            bad.append((state, ev[0]["content"]["passage_id"]))
    check("T4a", "topic=connection_state ranks the Zeek definition of the case's own state first (every state in test)",
          not bad, bad)
    bad = []
    for topic in ("bruteforce", "flood", "probe", "web"):
        for cid in sample[:5]:
            s, ev = tb.retrieve_security_knowledge(topic=topic, case_id=cid)
            if not any(kb[e["content"]["passage_id"]]["related_class"] == topic for e in ev):
                bad.append((topic, cid, [e["content"]["passage_id"] for e in ev]))
    check("T4b", "topic=<class> returns at least one passage about that class in the top 3 (4 classes x 5 cases)", not bad, bad[:3])
    bad = [e["content"]["passage_id"] for e in ev if not kb[e["content"]["passage_id"]]["text"].startswith(
        e["content"]["text"].rstrip(" .").rstrip("..."))]
    check("T4c", "returned passage text is verbatim from knowledge/passages.jsonl (prefix when clipped)", not bad, bad)

    # T5 evidence store and trace consistency (from the investigation run above)
    d = inv.dir
    evd = json.load(open(d / "evidence.json"))
    calls = {p.stem: json.load(open(p)) for p in (d / "calls").glob("*.json")}
    from_calls = {e["evidence_id"]: e for c in calls.values() for e in c["evidence"]}
    trace = [json.loads(l) for l in open(d / "trace.jsonl")]
    t_ids = [e for t in trace if t["event"] == "tool_call" for e in t["evidence_ids"]]
    check("T5", "evidence IDs unique; evidence.json = union of call files = IDs logged in the trace",
          len(t_ids) == len(set(t_ids)) and set(evd) == set(from_calls) == set(t_ids)
          and all(evd[k]["content"] == from_calls[k]["content"] for k in evd))

    # T6 refusals
    errs = []
    for fn, args in ((tb.inspect_traffic, {"case_id": "C999999x"}), (tb.run_intrusion_detector, {"case_id": "nope"}),
                     (tb.inspect_traffic, {"case_id": sample[0], "features": ["hist_resp_d", "no_such"]}),
                     (tb.retrieve_security_knowledge, {"topic": "malware"}),
                     (tb.retrieve_security_knowledge, {"query": " ".join(["word"] * 20)})):
        try:
            fn(**args); errs.append(args)
        except ToolError:
            pass
    train_case = X.index[X.split == "train"][0]
    try:
        tb.run_intrusion_detector(train_case); errs.append("train case accepted")
    except ToolError:
        pass
    check("T6", "invalid inputs are refused (unknown case, unknown feature, bad topic, over-long query, TRAINING case)",
          not errs, errs)

    # T7 validator self-test with synthetic claims
    from agent.validate import validate
    import shutil
    vdir = ROOT / "results" / "qa" / "validator_selftest" / time.strftime("%Y%m%dT%H%M%S")   # new folder per run
    shutil.copytree(d, vdir)
    A = json.load(open(vdir / "assessment.json"))
    ev2 = json.load(open(vdir / "evidence.json"))
    pid = next(k for k, v in ev2.items() if k.endswith(".prediction"))
    pv = ev2[pid]["content"]["predicted_class"]; ps = ev2[pid]["content"]["predicted_score"]
    shap_items = [(k, v["content"]) for k, v in ev2.items() if v["kind"] == "explanation" and "direction" in v["content"]]
    sk, sc = shap_items[0]
    wrong_dir = "opposes" if sc["direction"] == "supports" else "supports"
    obs = next((k, v["content"]) for k, v in ev2.items() if v["kind"] == "observation" and "position" in v["content"]
               and "within" in v["content"]["position"])
    pas = next(k for k, v in ev2.items() if v["kind"] == "passage")
    pas_cls = kb[ev2[pas]["content"]["passage_id"]]["related_class"]
    other_cls = next(c for c in ("bruteforce", "flood", "probe", "web") if c != pas_cls)
    word = {"bruteforce": "brute force", "flood": "flood", "probe": "port scan", "web": "SQL injection"}
    cases = [  # (statement, ids, expected supported)
        (f"The detector predicts {pv} with score {ps}.", [pid], True),
        (f"The detector predicts {pv} with score {round(ps * 0.5 + 0.01, 3)}.", [pid], False),
        (f"Feature {sc['feature']} {sc['direction']} class {sc['explained_class']}.", [sk], True),
        (f"Feature {sc['feature']} {wrong_dir} class {sc['explained_class']}.", [sk], False),
        (f"The {obs[1]['feature']} value is very high, far above normal traffic.", [obs[0]], False),
        (f"The {obs[1]['feature']} value is {obs[1]['observed']}, within the benign range.", [obs[0]], True),
        (f"This behaviour matches a {word[other_cls]} attack.", [pas], False if pas_cls != "all" else False),
        (f"The detector predicts {pv}.", ["E99.does_not_exist"], False),
        ("The flow is suspicious.", [], False),
    ]
    A["assessment"]["key_findings"] = [{"statement": s, "evidence_ids": i} for s, i, _ in cases]
    A["assessment"]["security_interpretation"] = []
    json.dump(A, open(vdir / "assessment.json", "w"))
    V = validate(vdir)
    got = [c["supported"] for c in V["claims"]]
    exp = [e for *_, e in cases]
    check("T7", f"validator verdicts on {len(cases)} synthetic claims (correct value, wrong value, SHAP sign right/wrong, "
                "magnitude contradiction, class mismatch, unknown ID, no ID)", got == exp,
          [(c[0][:60], g, e) for c, g, e in zip(cases, got, exp) if g != e])

    print("\nQA-2 Information boundary")
    # B1 static: agent source never references label files or label columns
    import ast
    hits = []
    for f in (ROOT / "src" / "agent").glob("*.py"):
        tree = ast.parse(open(f, encoding="utf-8").read())
        for node in ast.walk(tree):          # drop docstrings; comments are not in the AST
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and \
                    isinstance(node.body[0], ast.Expr) and isinstance(getattr(node.body[0], "value", None), ast.Constant):
                node.body = node.body[1:] or [ast.Pass()]
        code = ast.unparse(tree)
        for m in re.finditer(r"labels_SCORING_ONLY|label5|label6|attack_category|attack_type|traffic_type|eval_labels", code):
            hits.append(f"{f.name}: {m.group(0)}")
    check("B1", "agent source code never references label files or label columns", not hits, hits)
    # B2 dynamic: files opened during toolbox setup + a full investigation
    lab = [f for f in agent_files if "label" in f.lower()]
    check("B2", f"files opened by the agent during a full investigation contain no label file ({', '.join(agent_files)})",
          not lab, lab)
    # B3 agent-visible tool output: no labels, no addresses
    leak = []
    ip = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
    for cid in sample[:20]:
        txt = json.dumps([tb.inspect_traffic(cid)[1], tb.run_intrusion_detector(cid)[1], tb.explain_prediction(cid)[1]])
        lbl = Y.loc[cid, "attack_type"]
        observed = {str(X.loc[cid, "service"]), str(X.loc[cid, "proto"])}   # e.g. service "ftp" is a real Zeek field
        address_field = re.search(r'"(src_ip|dst_ip|src_port|uid)"\s*:', txt)
        label_leak = lbl != "benign" and lbl not in observed and f'"{lbl}"' in txt
        if ip.search(txt) or address_field or label_leak:
            leak.append((cid, bool(ip.search(txt)), bool(address_field), label_leak))
    check("B3", "tool outputs (20 cases) contain no IP address, no address/uid field, and no attack sub-type label "
                "(a label word that is also the observed service or protocol, e.g. ftp, is a real field, not a leak)",
          not leak, leak[:5])
    # B4 case IDs are opaque: label distribution independent of case-ID order (chi-square)
    from scipy.stats import chi2_contingency
    t = X[X.split == "test"].copy(); t["dec"] = pd.qcut(t.index.str[1:].astype(int), 10, labels=False)
    tab = pd.crosstab(t.dec, Y.loc[t.index, "label5"])
    p = chi2_contingency(tab)[1]
    check("B4", f"case IDs carry no class information (label vs case-ID decile, chi-square p = {p:.3f} > 0.01)", p > 0.01, p)
    # B5 investigation messages: the prompt sent to the model contains only the case ID
    start = next(json.loads(l) for l in open(d / "trace.jsonl"))
    check("B5", "the trace records addresses hidden for the investigation (show_addresses = false)",
          start.get("show_addresses") is False)

    n_pass = sum(r["pass"] for r in RESULTS)
    out_dir = ROOT / "results" / "qa"; out_dir.mkdir(parents=True, exist_ok=True)
    json.dump({"passed": n_pass, "total": len(RESULTS), "seconds": round(time.time() - t0, 1), "results": RESULTS},
              open(out_dir / "qa_results.json", "w"), indent=1)
    L = ["# QA report: tools, validator, information boundary", "",
         f"Generated by `src/qa/run_qa.py`. {n_pass}/{len(RESULTS)} checks passed ({time.time() - t0:.0f} s).", "",
         "| ID | Check | Result |", "|---|---|---|"]
    L += [f"| {r['id']} | {r['name']} | {'PASS' if r['pass'] else 'FAIL: ' + r['detail']} |" for r in RESULTS]
    (out_dir / "qa_report.md").write_text("\n".join(L), encoding="utf-8")
    print(f"\n{n_pass}/{len(RESULTS)} checks passed -> results/qa/qa_report.md")
    sys.exit(0 if n_pass == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
