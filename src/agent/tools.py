"""
The four investigation tools. Every tool executes real code on the selected case and returns evidence
items, each with an evidence ID that is unique within the investigation.

Information boundary (what the agent can see):
  - features.parquet and context.parquet only. labels_SCORING_ONLY.parquet is never opened here.
  - Case IDs are opaque (random permutation), so they reveal nothing about the class.
  - IP addresses, source port and Zeek uid are hidden unless the config sets show_addresses=true
    (used only for the address-visibility ablation). Benign traffic almost never involves the victim
    host, so visible addresses would offer the agent a shortcut instead of behavioural evidence.
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .knowledge import KnowledgeBase

ROOT = Path(__file__).resolve().parents[2]
CATEGORICAL = ["proto", "service", "conn_state"]
# Features shown by default ("compact" view); "full" shows every numeric model feature.
COMPACT = ["duration", "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes", "src_bytes", "dst_bytes",
           "bytes_per_src_pkt", "pkt_ratio_dst_src", "src_pkt_rate", "hist_len", "missed_bytes",
           "http_trans_depth", "is_GET_mthd", "http_status_error", "files_total_bytes"]
DESCRIPTIONS = {
    "duration": "connection duration (s)", "src_pkts": "packets sent by originator",
    "dst_pkts": "packets sent by responder", "src_ip_bytes": "IP bytes sent by originator",
    "dst_ip_bytes": "IP bytes sent by responder", "src_bytes": "payload bytes sent by originator",
    "dst_bytes": "payload bytes sent by responder", "bytes_per_src_pkt": "mean IP bytes per originator packet",
    "bytes_per_dst_pkt": "mean IP bytes per responder packet",
    "pkt_ratio_dst_src": "responder/originator packet ratio (dst_pkts/(src_pkts+1))",
    "byte_ratio_dst_src": "responder/originator byte ratio", "src_pkt_rate": "originator packets per second",
    "hist_len": "number of events in the Zeek history string", "missed_bytes": "bytes missed in capture gaps",
    "http_trans_depth": "HTTP transaction depth", "is_GET_mthd": "HTTP GET used (0/1)",
    "http_status_error": "HTTP error status returned (0/1)", "files_total_bytes": "bytes of transferred files",
    "is_file_transfered": "file transferred (0/1)", "dst_port": "destination (responder) port",
}

SCHEMAS = [
    {"type": "function", "function": {
        "name": "inspect_traffic",
        "description": "Retrieve the traffic record of a case and compare its observed values with the benign "
                       "reference (benign flows of the training split). Returns record ID, protocol, service, "
                       "connection state, history, destination port and numeric features with benign percentiles.",
        "parameters": {"type": "object", "properties": {
            "case_id": {"type": "string", "description": "Case ID, e.g. C012345"},
            "features": {"type": "array", "items": {"type": "string"},
                         "description": "Optional list of numeric features to report; default is a standard set."}},
            "required": ["case_id"]}}},
    {"type": "function", "function": {
        "name": "run_intrusion_detector",
        "description": "Run the trained intrusion detector (Random Forest, 5 classes: benign, bruteforce, flood, "
                       "probe, web) on the case. Returns the predicted class, the score for every class and the model ID.",
        "parameters": {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]}}},
    {"type": "function", "function": {
        "name": "explain_prediction",
        "description": "Compute a local SHAP explanation of the detector for one class on this case. Returns the "
                       "explained class, base value, the features that push the score up (support) or down "
                       "(oppose), their observed values and contributions on the probability scale.",
        "parameters": {"type": "object", "properties": {
            "case_id": {"type": "string"},
            "target_class": {"type": "string", "enum": ["benign", "bruteforce", "flood", "probe", "web"],
                             "description": "Leave out to explain the class the detector predicts (recommended). Give a class only to explain an alternative after seeing the detector's scores."},
            "top_k": {"type": "integer", "description": "Number of features to return (default 8)."}},
            "required": ["case_id"]}}},
    {"type": "function", "function": {
        "name": "retrieve_security_knowledge",
        "description": "Search the local security knowledge collection (MITRE ATT&CK, MITRE CAPEC, Zeek field "
                       "definitions, OWASP). Choose a topic: an attack class to look up (normally the class the "
                       "detector predicts, or an alternative), or connection_state for the meaning of this case's "
                       "Zeek connection state. The tool adds this case's observed service and connection state to the "
                       "search. Returns passages with passage ID, source title and URL.",
        "parameters": {"type": "object", "properties": {
            "case_id": {"type": "string"},
            "topic": {"type": "string", "enum": ["bruteforce", "flood", "probe", "web", "connection_state"]},
            "query": {"type": "string", "description": "Optional extra keywords (at most 12 words)."},
            "top_k": {"type": "integer", "description": "Number of passages (default 3, max 5)."}},
            "required": ["case_id", "topic"]}}},
]
EVIDENCE_TOOLS = [s["function"]["name"] for s in SCHEMAS]


class ToolError(Exception):
    pass


class Toolbox:
    def __init__(self, cfg):
        self.cfg = cfg
        proc = ROOT / "data" / "processed"
        self.X = pd.read_parquet(proc / "features.parquet").set_index("case_id")
        self.ctx = pd.read_parquet(proc / "context.parquet").set_index("case_id")
        self.allowed = set(self.X.index[self.X.split.isin(cfg.get("case_splits", ["test", "val"]))])
        det = joblib.load(ROOT / cfg["detector_model"])
        self.pipe, self.feat = det["pipeline"], det["features"]
        self.model_meta = json.load(open(ROOT / cfg["detector_metrics"]))
        self.ref = json.load(open(proc / "benign_reference.json"))
        self.benign_train = self._benign_train_rows()
        prof = proc / "class_profiles.json"
        self.profiles = json.load(open(prof)) if prof.exists() else None
        self.kb = KnowledgeBase(ROOT / cfg.get("knowledge", "knowledge/passages.jsonl"))
        self._explainer = None

    def _benign_train_rows(self):
        """Benign flows of the TRAINING split (fixed in Part 1), used for percentile ranks and category shares."""
        cache = ROOT / "data" / "processed" / "benign_reference_rows.parquet"
        if not cache.exists():
            raise ToolError("data/processed/benign_reference_rows.parquet missing: "
                            "run `python src/build_benign_reference_rows.py`")
        return pd.read_parquet(cache)

    def _frame(self, row):
        x = row[self.feat].to_frame().T
        return x.astype({c: "float64" for c in self.feat if c not in CATEGORICAL})

    def _check_case(self, case_id):
        if not isinstance(case_id, str) or case_id not in self.X.index:
            raise ToolError(f"unknown case_id {case_id!r}")
        if case_id not in self.allowed:
            raise ToolError(f"case {case_id} is not in an allowed split for investigation")
        return self.X.loc[case_id]

    # ------------------------------------------------------------------ tool 1
    def inspect_traffic(self, case_id, features=None):
        row = self._check_case(case_id)
        c = self.ctx.loc[case_id]
        # dst_port is an identifier of the service, not a magnitude: shown in the record, never compared by percentile
        allf = [f for f in self.feat if (f not in CATEGORICAL and not f.startswith("hist_") or f == "hist_len")
                and f != "dst_port"]
        if features:
            bad = [f for f in features if f not in allf]
            if bad:
                raise ToolError(f"unknown feature(s) {bad}; available: {allf}")
            feats = list(features)
        else:
            feats = allf if self.cfg.get("tool_output") == "full" else COMPACT
        ev = []
        record = {"record_id": case_id, "proto": row.proto, "service": row.service, "conn_state": row.conn_state,
                  "history": c.history if c.history not in ("nan", "None") else "", "dst_port": int(row.dst_port)}
        if self.cfg.get("show_addresses"):
            record.update(src_ip=c.src_ip, dst_ip=c.dst_ip, src_port=int(c.src_port))
        ev.append({"key": "record", "kind": "observation", "content": record})
        bt = self.benign_train
        for cat in CATEGORICAL:
            share = float((bt[cat] == row[cat]).mean())
            ev.append({"key": f"benign_share_{cat}", "kind": "benign_comparison",
                       "content": {"field": cat, "observed": row[cat], "share_of_benign_reference_flows": round(share, 4)}})
        for f in feats:
            v = float(row[f]); r = self.ref["numeric"][f]
            col = bt[f].values
            pct = float((col < v).mean() * 100 + (col == v).mean() * 50)  # mid-rank percentile among benign flows
            pos = ("below benign 5th percentile" if v < r["p05"] else
                   "above benign 95th percentile" if v > r["p95"] else "within benign 5-95% range")
            ev.append({"key": f, "kind": "observation", "content": {
                "feature": f, "meaning": DESCRIPTIONS.get(f, f), "observed": _r(v), "benign_median": _r(r["median"]),
                "benign_p05": _r(r["p05"]), "benign_p95": _r(r["p95"]), "benign_percentile_of_observed": round(pct, 1),
                "position": pos}})
        if self.profiles:   # training-class profiles: how often each class shows the observed values
            P = self.profiles
            for cat in CATEGORICAL:
                ev.append({"key": f"class_profile_{cat}", "kind": "class_profile", "content": {
                    "field": cat, "observed": row[cat], "share_of_training_flows_by_class":
                        {c: P["categorical"][c][cat].get(str(row[cat]), 0.0) for c in P["categorical"]}}})
            port = str(int(row.dst_port))
            ev.append({"key": "class_profile_dst_port", "kind": "class_profile", "content": {
                "field": "dst_port", "observed": int(row.dst_port), "share_of_training_flows_by_class":
                    {c: P["dst_port"][c]["share_by_port"].get(port, 0.0) for c in P["dst_port"]},
                "most_common_ports_by_class": {c: P["dst_port"][c]["top_ports"] for c in P["dst_port"]}}})
        flags = {f: int(row[f]) for f in self.feat if f.startswith("hist_") and f != "hist_len"}
        ev.append({"key": "history_flags", "kind": "observation",
                   "content": {"set": sorted(k for k, v in flags.items() if v), "note":
                               "orig_ = originator (upper case in history), resp_ = responder (lower case)"}})
        summary = {"record_id": case_id, "benign_reference": f"{self.ref['source']}, n={len(bt)}",
                   "n_outside_benign_5_95": sum(1 for e in ev if e["kind"] == "observation" and
                                                "position" in e["content"] and "within" not in e["content"]["position"])}
        return summary, ev

    # ------------------------------------------------------------------ tool 2
    def run_intrusion_detector(self, case_id):
        row = self._check_case(case_id)
        proba = self.pipe.predict_proba(self._frame(row))[0]
        classes = list(self.pipe.classes_)
        scores = {c: round(float(p), 4) for c, p in zip(classes, proba)}
        pred = classes[int(np.argmax(proba))]
        ev = [{"key": "prediction", "kind": "prediction", "content": {
                  "model_id": self.model_meta["model_id"], "predicted_class": pred, "predicted_score": scores[pred],
                  "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities "
                                  "(model confidence, not a calibrated probability of attack)"}}]
        for c in classes:
            ev.append({"key": f"score_{c}", "kind": "prediction", "content": {"class": c, "score": scores[c]}})
        top2 = sorted(scores.values(), reverse=True)[:2]
        summary = {"model_id": self.model_meta["model_id"], "predicted_class": pred, "scores": scores,
                   "margin_top1_top2": round(top2[0] - top2[1], 4)}
        return summary, ev

    # ------------------------------------------------------------------ tool 3
    def explain_prediction(self, case_id, target_class=None, top_k=8):
        import shap
        row = self._check_case(case_id)
        classes = list(self.pipe.classes_)
        x = self._frame(row)
        if target_class is None:
            target_class = classes[int(np.argmax(self.pipe.predict_proba(x)[0]))]
        if target_class not in classes:
            raise ToolError(f"target_class must be one of {classes}")
        top_k = max(1, min(int(top_k or 8), 15))
        pre, clf = self.pipe.named_steps["pre"], self.pipe.named_steps["clf"]
        xt = pre.transform(x)
        names = list(pre.get_feature_names_out())
        if self._explainer is None:
            self._explainer = shap.TreeExplainer(clf)
        sv = self._explainer.shap_values(xt, check_additivity=False)
        k = classes.index(target_class)
        vals = np.asarray(sv)[0, :, k] if np.asarray(sv).ndim == 3 else np.asarray(sv[k])[0]
        base = float(np.atleast_1d(self._explainer.expected_value)[k])
        score = float(clf.predict_proba(xt)[0][k])
        order = np.argsort(-np.abs(vals))[:top_k]
        ev = [{"key": "explanation", "kind": "explanation", "content": {
            "method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap " + shap.__version__,
            "explained_class": target_class, "output_scale": "probability (Random Forest predict_proba)",
            "base_value": round(base, 4), "model_score": round(score, 4),
            "sum_of_all_contributions": round(float(vals.sum()), 4),
            "note": "Attribution describes model behaviour, not the real-world cause of the traffic."}}]
        for i in order:
            nm = names[i]
            val = float(np.asarray(xt)[0, i])
            ev.append({"key": f"shap_{nm}", "kind": "explanation", "content": {
                "feature": nm, "value": _r(val), "contribution": round(float(vals[i]), 4),
                "direction": "supports" if vals[i] > 0 else "opposes", "explained_class": target_class}})
        summary = {"explained_class": target_class, "base_value": round(base, 4), "model_score": round(score, 4),
                   "top_supporting": [names[i] for i in order if vals[i] > 0][:3],
                   "top_opposing": [names[i] for i in order if vals[i] < 0][:3]}
        return summary, ev

    # ------------------------------------------------------------------ tool 4
    TOPIC_TERMS = {"bruteforce": "brute force password guessing credentials login",
                   "flood": "flood denial of service network endpoint exhaustion",
                   "probe": "network service discovery port scanning fingerprinting",
                   "web": "web application attack sql injection cross site scripting wordlist",
                   "connection_state": "Zeek conn_state connection state history"}

    def retrieve_security_knowledge(self, topic=None, case_id=None, query=None, top_k=3):
        """Search query = topic terms + this case's observed service / conn_state (+ optional keywords).
        Building the query in the tool makes retrieval reproducible and independent of the LLM's query writing;
        the LLM still decides WHAT to look up (the topic)."""
        if topic is None and not query:
            raise ToolError("give a topic (bruteforce, flood, probe, web, connection_state)")
        if topic is not None and topic not in self.TOPIC_TERMS:
            raise ToolError(f"topic must be one of {sorted(self.TOPIC_TERMS)}")
        if query is not None and (not isinstance(query, str) or len(query.split()) > 12):
            raise ToolError("query must be at most 12 keywords from this case (not instructions)")
        parts = [self.TOPIC_TERMS[topic]] if topic else []
        if case_id is not None:
            row = self._check_case(case_id)
            if topic == "connection_state":
                parts.append(f"{row.conn_state} conn_state {row.conn_state}")
            else:
                parts.append(f"{row.proto} {row.service if row.service != '-' else ''} {row.conn_state}")
        if query:
            parts.append(query)
        query = " ".join(p for p in parts if p).strip()
        top_k = max(1, min(int(top_k or self.cfg.get("knowledge_top_k", 3)), 5))
        hits = self.kb.search(query, top_k)
        ev = []
        for score, p in hits:
            text = p["text"] if self.cfg.get("tool_output") == "full" else _clip(p["text"], 70)
            ev.append({"key": p["passage_id"], "kind": "passage", "content": {
                "passage_id": p["passage_id"], "title": p["title"], "source": p["source"], "url": p["url"],
                "bm25": score, "text": text}})
        summary = {"topic": topic, "query_used": query, "n_results": len(hits)}
        return summary, ev


def _r(v):
    v = float(v)
    if v == int(v) and abs(v) < 1e12:
        return int(v)
    return float(f"{v:.4g}")


def _clip(text, n_words):
    w = text.split()
    return text if len(w) <= n_words else " ".join(w[:n_words]) + " ..."
