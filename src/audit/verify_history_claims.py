"""
Audit script: re-create the archived v1 and v2 data splits from the raw CSV and recompute the two
problems quoted in the SELECTION_REPORT preparation-history table.

v1 = feature-vector groups only, no connection merge.  v2 = groups of {feature vector} -- {uid}, no merge.
The rebuild is accepted only if its split class counts equal those in archive/<version>/prep_log.json.

Usage: python src/audit/verify_history_claims.py   -> results/audit_history_claims.json
"""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from prepare_data import NUMERIC, CATEGORICAL, CONTEXT, LABEL_COLS, engineer, SEED, MAX_PER_CLASS

usecols = NUMERIC + CATEGORICAL + ["history"] + CONTEXT + LABEL_COLS
df0 = pd.read_csv(ROOT / "data/raw/Network_Dataset.csv", usecols=usecols, low_memory=False,
                  dtype={c: "category" for c in CATEGORICAL + ["src_ip", "dst_ip", "attack_category",
                                                                "attack_type", "traffic_type", "history"]})
df0["service"] = df0["service"].astype(str).replace({"nan": "-"})
X0 = engineer(df0)
df0["fv_hash"] = pd.util.hash_pandas_object(X0, index=False).astype("uint64").values
keep = ~df0.duplicated(subset=["fv_hash", "attack_category"])
base = df0[keep].reset_index(drop=True)
rng = np.random.default_rng(SEED); idx = []
for cls, g in base.groupby("attack_category", observed=True):
    idx.extend(rng.choice(g.index.values, size=min(len(g), MAX_PER_CLASS), replace=False))
base = base.loc[np.sort(np.array(idx))].reset_index(drop=True)

out = {}
for ver in ("v1", "v2"):
    df = base.copy()
    if ver == "v1":
        df["group"] = df["fv_hash"]
    else:
        hv, hi = np.unique(df["fv_hash"].values, return_inverse=True)
        uv, ui = np.unique(df["uid"].astype(str).values, return_inverse=True)
        n = len(hv) + len(uv)
        _, comp = connected_components(coo_matrix((np.ones(len(df)), (hi, len(hv) + ui)), shape=(n, n)), directed=False)
        df["group"] = comp[hi]
    ug = df["group"].unique(); u = np.random.default_rng(SEED).random(len(ug))
    sp = pd.Series(np.where(u < .7, "train", np.where(u < .85, "val", "test")), index=ug)
    df["split"] = df["group"].map(sp).values
    tag = {"v1": "split_v1_fvhash_only", "v2": "split_v2_uid_groups"}[ver]
    arch = json.load(open(ROOT / "archive" / tag / "prep_log.json"))["split_class_counts"]
    mine = {s: df.loc[df.split == s, "attack_category"].astype(str).value_counts().to_dict() for s in ("train", "val", "test")}
    exact = all(arch[s] == mine[s] for s in mine)
    te = df[df.split == "test"]; tr_uids = set(df.loc[df.split == "train", "uid"].astype(str))
    r = {"rebuild_matches_archived_split_counts": exact, "test_rows": int(len(te))}
    if ver == "v1":
        shared = te["uid"].astype(str).isin(tr_uids)
        r.update(test_rows_whose_connection_also_in_train=int(shared.sum()),
                 fraction=float(shared.mean()),
                 of_which_benign=int((shared & (te.attack_category.astype(str) == "benign")).sum()))
    else:
        b = te[te.attack_category.astype(str) == "benign"]
        top = b["uid"].astype(str).value_counts()
        r.update(benign_test_rows=int(len(b)), largest_connection_rows=int(top.iloc[0]),
                 largest_connection_share=float(top.iloc[0] / len(b)))
    out[ver] = r; print(ver, r)
json.dump(out, open(ROOT / "results" / "audit_history_claims.json", "w"), indent=1)
