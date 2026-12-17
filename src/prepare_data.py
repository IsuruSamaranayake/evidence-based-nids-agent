"""
Leakage-aware data preparation for NetsLab-5GORAN-IDD (Network_Dataset.csv, Zeek conn-log flows).

Design decisions (documented in results/eda/EDA_REPORT.md and results/detector/SELECTION_REPORT.md):
  0. One row per Zeek connection (uid): rows of the same connection created by the http x files log
     cross-join are merged (HTTP flags: max; file bytes: summed once per file).
  1. Identifier / address columns (uid, src_ip, dst_ip, src_port) are NOT model features.
     Almost all attack flows target 192.168.0.10, so IPs would let a model learn the
     victim address instead of attack behaviour (shortcut learning).
  2. Label-derived columns (attack_category, attack_type, traffic_type) are removed from
     everything the detector and the agent can see. They are kept only in a separate
     labels file used for scoring.
  3. Exact duplicate (feature vector, label) rows are removed. There is no timestamp, so a
     temporal split is impossible. Instead rows are grouped so that (a) identical feature vectors
     (even with conflicting labels) and (b) rows of the same Zeek connection (same uid; the CSV joins
     conn.log with http/files logs, so one connection can span several rows) always land in the
     same split. Each group is assigned to exactly one split.
  4. Each class is capped at MAX_PER_CLASS unique flows (seeded random sample) so training
     fits in ~3 GB RAM. The 5-class and 6-class experiments use the SAME rows; only the
     label mapping differs (dos + ddos -> flood).
  5. Preprocessing statistics and the benign reference are fitted on TRAIN rows only.

Usage:  python src/prepare_data.py --csv data/raw/Network_Dataset.csv --out data/processed
"""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

SEED = 42
MAX_PER_CLASS = 40_000
SPLIT = {"train": 0.70, "val": 0.15, "test": 0.15}

NUMERIC = ["duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "src_ip_bytes",
           "dst_pkts", "dst_ip_bytes", "http_trans_depth", "files_total_bytes",
           "is_GET_mthd", "http_status_error", "is_file_transfered", "dst_port"]
CATEGORICAL = ["proto", "service", "conn_state"]
# Zeek 'history' string: upper case = originator, lower case = responder.
HISTORY_FLAGS = list("ShADadFfRrTtWw^")
CONTEXT = ["uid", "src_ip", "src_port", "dst_ip"]          # kept for inspection, never a feature
LABEL_COLS = ["attack_category", "attack_type", "traffic_type"]

MAP6 = {"benign": "benign", "dos": "dos", "ddos": "ddos", "probe": "probe",
        "web": "web", "bruteforce": "bruteforce"}
MAP5 = {**MAP6, "dos": "flood", "ddos": "flood"}


def engineer(df: pd.DataFrame) -> pd.DataFrame:
    """Return the model feature frame (numeric only, before one-hot)."""
    X = df[NUMERIC].astype("float64").copy()
    hist = df["history"].astype(str).replace({"nan": ""})
    for f in HISTORY_FLAGS:
        name = "hist_" + ("orig_" if f.isupper() or f == "^" else "resp_") + {"^": "flip"}.get(f, f)
        X[name] = hist.str.contains(f, regex=False).astype("int8")
    X["hist_len"] = hist.str.len()
    # Ratios / rates describe behaviour independently of absolute volume.
    eps = 1e-6
    X["bytes_per_src_pkt"] = X["src_ip_bytes"] / (X["src_pkts"] + eps)
    X["bytes_per_dst_pkt"] = X["dst_ip_bytes"] / (X["dst_pkts"] + eps)
    X["pkt_ratio_dst_src"] = X["dst_pkts"] / (X["src_pkts"] + 1)
    X["byte_ratio_dst_src"] = X["dst_ip_bytes"] / (X["src_ip_bytes"] + 1)
    X["src_pkt_rate"] = X["src_pkts"] / (X["duration"] + 1e-3)
    for c in CATEGORICAL:
        X[c] = df[c].astype(str).replace({"nan": "-"})
    return X


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-per-class", type=int, default=MAX_PER_CLASS)
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)
    log = {"source_file": Path(a.csv).name, "seed": SEED}

    usecols = NUMERIC + CATEGORICAL + ["history"] + CONTEXT + LABEL_COLS
    df = pd.read_csv(a.csv, usecols=usecols, low_memory=False,
                     dtype={c: "category" for c in CATEGORICAL + ["src_ip", "dst_ip", "attack_category",
                                                                   "attack_type", "traffic_type", "history"]})
    log["rows_raw"] = int(len(df))
    log["class_counts_raw"] = df["attack_category"].value_counts().to_dict()
    log["missing_or_dash"] = {c: int((df[c].astype(str).isin(["-", "", "nan"])).sum()) for c in CATEGORICAL + ["history"]}

    # One row per connection. The CSV joins Zeek conn.log with http.log/files.log, so a single connection
    # (uid) can appear as many rows (up to 32,400) that differ only in HTTP/file fields. Counting each
    # connection once avoids one long session dominating a split. Labels never differ within a uid.
    dup_mask = df["uid"].duplicated(keep=False)
    log["rows_in_multi_row_connections"] = int(dup_mask.sum())
    log["multi_row_connections"] = int(df.loc[dup_mask, "uid"].nunique())
    log["max_rows_per_connection"] = int(df["uid"].value_counts().max())
    if dup_mask.any():
        multi = df[dup_mask]
        # The extra rows are an exact cross-join of http.log transactions x files.log entries
        # (e.g. 180 x 180 = 32,400 rows). Summing files_total_bytes over all rows would count every file
        # once per HTTP transaction, so the file total is taken from the rows of ONE transaction
        # (the smallest http_trans_depth), i.e. once per file.
        mind = multi.groupby("uid", observed=True)["http_trans_depth"].transform("min")
        one_tx = multi[multi["http_trans_depth"] == mind]
        files_once = one_tx.groupby("uid", observed=True, sort=False)["files_total_bytes"].sum()
        per_depth = multi.groupby(["uid", "http_trans_depth"], observed=True).size()
        n_depth = multi.groupby("uid", observed=True)["http_trans_depth"].nunique()
        rows_per_uid = multi.groupby("uid", observed=True).size()
        log["multi_row_connections_consistent_with_cross_join"] = int(
            (rows_per_uid == n_depth * per_depth.groupby(level=0).first()).sum())
        naive = multi.groupby("uid", observed=True, sort=False)["files_total_bytes"].sum()
        once = files_once.reindex(naive.index)
        ratio = (naive[once > 0] / once[once > 0])
        log["files_bytes_overcount_if_summed_all_rows"] = {
            "connections_affected": int((ratio > 1).sum()),
            "median_factor": float(ratio[ratio > 1].median()), "max_factor": float(ratio.max())}
        agg = multi.groupby("uid", observed=True, sort=False).agg(
            http_trans_depth=("http_trans_depth", "max"),
            is_GET_mthd=("is_GET_mthd", "max"), http_status_error=("http_status_error", "max"),
            is_file_transfered=("is_file_transfered", "max"))
        agg["files_total_bytes"] = files_once.reindex(agg.index).values
        first = multi.drop_duplicates("uid", keep="first").set_index("uid")
        for c in agg.columns:
            first[c] = agg.loc[first.index, c].values
        df = pd.concat([df[~dup_mask], first.reset_index()[df.columns]], ignore_index=True)
    log["rows_after_connection_merge"] = int(len(df))
    log["class_counts_after_connection_merge"] = df["attack_category"].value_counts().to_dict()

    # Clean: service '-' means "unknown" in Zeek -> keep as its own category; missing history -> "".
    df["service"] = df["service"].astype(str).replace({"nan": "-"})

    X = engineer(df)
    feat_cols = list(X.columns)
    # Hash of the full feature vector (used for dedup and group split).
    key = pd.util.hash_pandas_object(X, index=False).astype("uint64")
    df["fv_hash"] = key.values

    # 1) remove exact (features, label) duplicates
    before = df["attack_category"].value_counts()
    keep = ~df.duplicated(subset=["fv_hash", "attack_category"])
    df, X = df[keep].reset_index(drop=True), X[keep].reset_index(drop=True)
    after = df["attack_category"].value_counts()
    log["class_counts_after_dedup"] = after.to_dict()
    log["dedup_removed_fraction"] = {k: round(1 - after[k] / before[k], 4) for k in before.index}
    conflict = df.groupby("fv_hash")["attack_category"].nunique()
    log["feature_vectors_with_conflicting_labels"] = int((conflict > 1).sum())
    log["rows_in_conflicting_vectors"] = int(df["fv_hash"].isin(conflict[conflict > 1].index).sum())

    # 2) cap each class (seeded) for memory
    idx = []
    for cls, g in df.groupby("attack_category", observed=True):
        n = min(len(g), a.max_per_class)
        idx.extend(rng.choice(g.index.values, size=n, replace=False))
    idx = np.sort(np.array(idx))
    df, X = df.loc[idx].reset_index(drop=True), X.loc[idx].reset_index(drop=True)
    log["class_counts_sampled"] = df["attack_category"].value_counts().to_dict()

    # 3) group split. Two kinds of rows must stay together in one split:
    #    (a) rows with an identical feature vector (exact duplicates, possibly with conflicting labels);
    #    (b) rows of the same Zeek connection (same uid). The CSV joins conn.log with http.log/files.log,
    #        so one connection can appear as several rows that differ only in HTTP/file fields.
    #    Groups = connected components of the bipartite graph {feature-vector hash} -- {uid}.
    from scipy.sparse import coo_matrix
    from scipy.sparse.csgraph import connected_components
    hv, hi = np.unique(df["fv_hash"].values, return_inverse=True)
    uv, ui = np.unique(df["uid"].astype(str).values, return_inverse=True)
    n = len(hv) + len(uv)
    A = coo_matrix((np.ones(len(df)), (hi, len(hv) + ui)), shape=(n, n))
    _, comp = connected_components(A, directed=False)
    df["group"] = comp[hi]
    log["n_split_groups"] = int(df["group"].nunique())
    log["largest_group_rows"] = int(df["group"].value_counts().max())
    ug = df["group"].unique()
    u = np.random.default_rng(SEED).random(len(ug))
    split_of = pd.Series(np.where(u < SPLIT["train"], "train",
                         np.where(u < SPLIT["train"] + SPLIT["val"], "val", "test")), index=ug)
    df["split"] = df["group"].map(split_of).values
    for col, nm in (("uid", "uid"),):
        s_tr = set(df.loc[df.split == "train", col]); s_te = set(df.loc[df.split == "test", col])
        s_va = set(df.loc[df.split == "val", col])
        log["leakage_check_shared_uids"] = {"train_test": len(s_tr & s_te), "train_val": len(s_tr & s_va),
                                            "val_test": len(s_va & s_te)}
    tr_h = set(df.loc[df.split == "train", "fv_hash"]); te_h = set(df.loc[df.split == "test", "fv_hash"])
    va_h = set(df.loc[df.split == "val", "fv_hash"])
    log["leakage_check_shared_vectors"] = {"train_test": len(tr_h & te_h), "train_val": len(tr_h & va_h),
                                           "val_test": len(va_h & te_h)}
    log["split_class_counts"] = {s: df.loc[df.split == s, "attack_category"].value_counts().to_dict()
                                 for s in SPLIT}

    # 4) case ids: opaque, shuffled, reveal nothing about class
    perm = np.random.default_rng(SEED + 1).permutation(len(df))
    df["case_id"] = [f"C{p:06d}" for p in perm]
    X.insert(0, "case_id", df["case_id"].values)

    # 5) save: features (no labels), context (no labels), labels (scoring only)
    feats = X.copy(); feats["split"] = df["split"].values
    feats.to_parquet(out / "features.parquet", index=False)
    ctx = df[["case_id", "split"] + CONTEXT + ["history"]].copy()
    for c in ["src_ip", "dst_ip", "history"]:
        ctx[c] = ctx[c].astype(str)
    ctx.to_parquet(out / "context.parquet", index=False)
    labels = pd.DataFrame({"case_id": df["case_id"], "split": df["split"],
                           "label6": df["attack_category"].astype(str).map(MAP6),
                           "label5": df["attack_category"].astype(str).map(MAP5),
                           "attack_type": df["attack_type"].astype(str)})
    labels.to_parquet(out / "labels_SCORING_ONLY.parquet", index=False)

    # 6) benign reference statistics from TRAIN benign rows only (numeric features)
    num_cols = [c for c in feat_cols if c not in CATEGORICAL]
    ben = X.loc[(df.split == "train") & (df.attack_category.astype(str) == "benign"), num_cols]
    ref = {c: {"n": int(ben[c].notna().sum()), "mean": float(ben[c].mean()), "median": float(ben[c].median()),
               "p05": float(ben[c].quantile(.05)), "p25": float(ben[c].quantile(.25)),
               "p75": float(ben[c].quantile(.75)), "p95": float(ben[c].quantile(.95)),
               "p99": float(ben[c].quantile(.99)), "std": float(ben[c].std())} for c in num_cols}
    cat_ref = {c: X.loc[(df.split == "train") & (df.attack_category.astype(str) == "benign"), c]
               .value_counts(normalize=True).head(15).round(4).to_dict() for c in CATEGORICAL}
    json.dump({"source": "train split, benign flows only", "numeric": ref, "categorical_top_freq": cat_ref},
              open(out / "benign_reference.json", "w"), indent=1)

    log["feature_columns"] = feat_cols
    h = hashlib.sha256()
    with open(a.csv, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    log["sha256_source_csv"] = h.hexdigest()
    json.dump(log, open(out / "prep_log.json", "w"), indent=1, default=str)
    print(json.dumps({k: v for k, v in log.items() if k != "feature_columns"}, indent=1, default=str))


if __name__ == "__main__":
    main()
