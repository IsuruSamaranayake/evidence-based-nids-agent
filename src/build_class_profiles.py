"""
Training-class profiles for the traffic-inspection tool.

For each class (benign, bruteforce, flood, probe, web) in the TRAINING split: the share of flows with each value of
proto, service, conn_state and destination port, plus medians of key numeric features. The agent uses these to test
whether the observed behaviour fits the class the detector predicts (e.g. how often bruteforce training flows show
conn_state S0 or go to the observed port). Training labels only, the same information the detector was trained on;
validation and test labels are not used.

Usage: python src/build_class_profiles.py  -> data/processed/class_profiles.json
"""
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "data" / "processed"
X = pd.read_parquet(P / "features.parquet")
Y = pd.read_parquet(P / "labels_SCORING_ONLY.parquet")
assert (X.case_id.values == Y.case_id.values).all()
tr = (X.split == "train").values
X, y = X[tr], Y.label5.values[tr]
out = {"source": "training split only", "n_per_class": {}, "categorical": {}, "dst_port": {}, "numeric_median": {}}
for c in sorted(set(y)):
    d = X[y == c]
    out["n_per_class"][c] = int(len(d))
    out["categorical"][c] = {f: d[f].value_counts(normalize=True).round(4).to_dict() for f in ("proto", "service", "conn_state")}
    out["dst_port"][c] = {"share_by_port": d.dst_port.astype(int).value_counts(normalize=True).round(4).to_dict(),
                          "top_ports": [int(p) for p in d.dst_port.astype(int).value_counts().head(5).index]}
    out["numeric_median"][c] = {f: float(d[f].median()) for f in ("duration", "src_pkts", "dst_pkts", "src_ip_bytes",
                                                                  "dst_ip_bytes", "hist_len", "src_pkt_rate")}
json.dump(out, open(P / "class_profiles.json", "w"), indent=1, default=str)
print({c: n for c, n in out["n_per_class"].items()}, "| conn_state S0 share:",
      {c: out["categorical"][c]["conn_state"].get("S0", 0) for c in out["categorical"]},
      "| bruteforce top ports:", out["dst_port"]["bruteforce"]["top_ports"])
