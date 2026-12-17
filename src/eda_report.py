"""
Exploratory data analysis for Part 1: class distribution and available network features.

Outputs (results/eda/):
  fig0_class_distribution.png   flows per class: raw -> after duplicate removal -> sampled
  fig0b_feature_profiles.png    per-class distribution of four key flow features (train split)
  EDA_REPORT.md                 class and sub-type counts, missing values, data dictionary,
                                per-class feature medians, categorical profiles
  eda_stats.json                every number used above

Usage: python src/eda_report.py --csv data/raw/Network_Dataset.csv
"""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROC, OUT = ROOT / "data" / "processed", ROOT / "results" / "eda"
BLUE, ORANGE, AQUA, INK, INK2, GRID = "#257de0", "#f47230", "#00b894", "#191919", "#666666", "#e7e7e7"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": "#c2c2c2", "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.6, "axes.axisbelow": True})
ORDER6 = ["benign", "dos", "ddos", "probe", "web", "bruteforce"]
C5 = ["benign", "bruteforce", "flood", "probe", "web"]

# Data dictionary: every column of Network_Dataset.csv and how this project uses it.
DICT = [
    ("uid", "Zeek connection identifier", "string", "Not a feature (identifier); kept as context"),
    ("src_ip", "Originator IP address", "string", "Not a feature (shortcut risk); context and label-noise analysis only"),
    ("src_port", "Originator port (mostly ephemeral)", "int", "Not a feature (ephemeral, tool artefact)"),
    ("dst_ip", "Responder IP address", "string", "Not a feature (shortcut risk); context and label-noise analysis only"),
    ("dst_port", "Responder port (service)", "int", "Feature (ablation shows no shortcut)"),
    ("proto", "Transport protocol (tcp/udp/icmp)", "category", "Feature (one-hot)"),
    ("service", "Application protocol detected by Zeek ('-' = none)", "category", "Feature (one-hot; '-' kept as a category)"),
    ("duration", "Connection duration (s)", "float", "Feature"),
    ("src_bytes", "Payload bytes sent by originator", "float", "Feature"),
    ("dst_bytes", "Payload bytes sent by responder", "float", "Feature"),
    ("conn_state", "Zeek connection state (e.g. S0, REJ, SF, RSTO)", "category", "Feature (one-hot)"),
    ("missed_bytes", "Bytes missed by the capture (gaps)", "int", "Feature"),
    ("history", "Zeek state history string (S,h,A,D,F,R,...)", "string", "Engineered into 15 flags + length"),
    ("src_pkts", "Packets sent by originator", "int", "Feature"),
    ("src_ip_bytes", "IP-level bytes sent by originator", "int", "Feature"),
    ("dst_pkts", "Packets sent by responder", "int", "Feature"),
    ("dst_ip_bytes", "IP-level bytes sent by responder", "int", "Feature"),
    ("ip_proto", "IP protocol number", "int", "Dropped (duplicates proto)"),
    ("http_trans_depth", "HTTP pipelined transaction depth", "int", "Feature"),
    ("files_total_bytes", "Bytes of files transferred (Zeek files.log)", "float", "Feature"),
    ("is_GET_mthd", "HTTP GET method used (0/1)", "int", "Feature"),
    ("http_status_error", "HTTP error status returned (0/1)", "int", "Feature"),
    ("is_file_transfered", "A file was transferred (0/1)", "int", "Feature"),
    ("attack_category", "Class label", "category", "Label (scoring only, never visible to detector or agent)"),
    ("attack_type", "Attack sub-type label", "category", "Label-derived (scoring only)"),
    ("traffic_type", "0 = benign, 1 = attack", "int", "Label-derived (scoring only)"),
]
ENGINEERED = [
    ("hist_orig_* / hist_resp_* (15)", "Presence of each Zeek history letter; upper case = originator, lower case = responder"),
    ("hist_len", "Length of the history string (number of recorded state events)"),
    ("bytes_per_src_pkt, bytes_per_dst_pkt", "Average IP bytes per packet in each direction"),
    ("pkt_ratio_dst_src, byte_ratio_dst_src", "Responder/originator packet and byte ratios (one-sided floods have low ratios)"),
    ("src_pkt_rate", "Originator packets per second, src_pkts / (duration + 0.001)"),
]
KEY = ["duration", "src_pkts", "src_ip_bytes", "dst_pkts", "pkt_ratio_dst_src", "hist_len"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(ROOT / "data" / "raw" / "Network_Dataset.csv"))
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    prep = json.load(open(PROC / "prep_log.json"))

    raw = pd.read_csv(a.csv, usecols=["attack_category", "attack_type", "service", "history"],
                      dtype="category")
    sub_raw = raw.groupby(["attack_category", "attack_type"], observed=True).size()
    n_raw = len(raw)
    missing = {"service": (int((raw.service.astype(str) == "-").sum()),
                           "'-' = no application protocol identified. Kept as its own category, because 'no protocol "
                           "identified' is itself informative for scans and floods."),
               "history": (int((raw.history.astype(str) == "-").sum() + raw.history.isna().sum()),
                           "'-' = no state history recorded. All history flags are 0 for these rows.")}
    del raw

    X = pd.read_parquet(PROC / "features.parquet")
    Y = pd.read_parquet(PROC / "labels_SCORING_ONLY.parquet")
    tr = (X.split == "train").values
    Xt, yt = X[tr], Y.label5[tr].values

    # ---- figure 0: class distribution across preparation stages
    stages = [("Raw rows", prep["class_counts_raw"], "#b6d5f8"),
              ("One row per connection", prep["class_counts_after_connection_merge"], "#6aabf1"),
              ("After duplicate removal", prep["class_counts_after_dedup"], "#2370cd"),
              ("Sampled (cap 40,000)", prep["class_counts_sampled"], "#0e3d7e")]
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    y = np.arange(len(ORDER6))[::-1] * 1.25; h = 0.24
    for k, (nm, cnt, col) in enumerate(stages):
        v = [cnt.get(c, 0) for c in ORDER6]
        ax.barh(y + (1.5 - k) * (h + 0.02), v, h, color=col, label=nm)
        for yy, vv in zip(y + (1.5 - k) * (h + 0.02), v):
            ax.text(vv + 4000, yy, f"{vv:,}", va="center", fontsize=6.5, color=INK)
    ax.set_yticks(y, ORDER6); ax.set_xlabel("Flows"); ax.set_xlim(0, 760000)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{int(v/1000)}k"))
    ax.legend(frameon=False, fontsize=7.5, loc="lower right")
    ax.set_title("Flows per class at each preparation stage (Network_Dataset.csv)", loc="left", fontsize=10, color=INK)
    fig.text(0.01, -0.03, "In the 5-class scheme, dos and ddos are merged into 'flood'. Train/val/test = 70/15/15 of the sampled flows.",
             fontsize=7.5, color=INK2)
    fig.tight_layout(); fig.savefig(OUT / "fig0_class_distribution.png", dpi=200, bbox_inches="tight"); plt.close(fig)

    # ---- figure 0b: per-class feature profiles (train split, log scale), small multiples
    feats = ["duration", "src_pkts", "src_ip_bytes", "pkt_ratio_dst_src"]
    titles = ["Duration (s)", "Originator packets", "Originator IP bytes", "Resp./orig. packet ratio"]
    fig, axs = plt.subplots(1, 4, figsize=(8.0, 2.8), sharey=True)
    for ax, f, ttl in zip(axs, feats, titles):
        data = [np.log10(Xt.loc[yt == c, f].clip(lower=0) + 1e-3) for c in C5]
        bp = ax.boxplot(data, vert=False, tick_labels=C5, showfliers=False, widths=0.55, patch_artist=True,
                        medianprops={"color": INK, "lw": 1.5}, whiskerprops={"color": INK2},
                        capprops={"color": INK2}, boxprops={"color": BLUE, "facecolor": "#cce3fd"})
        ax.set_title(ttl, fontsize=8, color=INK, loc="left"); ax.set_xlabel("log10(value + 0.001)", fontsize=7.5)
        ax.invert_yaxis()
    fig.suptitle("Per-class distribution of key flow features (train split; boxes = middle 50%, line = median, whiskers 1.5 IQR, outliers hidden)",
                 x=0.01, ha="left", fontsize=9.5, color=INK)
    fig.tight_layout(); fig.savefig(OUT / "fig0b_feature_profiles.png", dpi=200, bbox_inches="tight"); plt.close(fig)

    # ---- tables
    med = pd.DataFrame({c: Xt.loc[yt == c, KEY].median() for c in C5}).T
    cat = {col: pd.crosstab(yt, Xt[col], normalize="index").apply(lambda r: r.nlargest(3).round(3).to_dict(), axis=1).to_dict()
           for col in ["proto", "service", "conn_state"]}
    stats = {"rows_raw": n_raw, "class_counts_raw": prep["class_counts_raw"],
             "class_counts_after_dedup": prep["class_counts_after_dedup"],
             "class_counts_sampled": prep["class_counts_sampled"],
             "subtype_counts_raw": {f"{a}/{b}": int(v) for (a, b), v in sub_raw.items()},
             "missing_values_raw": {k: v for k, (v, _) in missing.items()}, "train_medians": med.round(4).to_dict(orient="index"),
             "train_top_categories": cat, "n_features_model_input": len(prep["feature_columns"])}
    json.dump(stats, open(OUT / "eda_stats.json", "w"), indent=1, default=str)

    L = ["# Exploratory data analysis (Part 1)\n",
         "Generated by `src/eda_report.py`; all numbers are in `eda_stats.json`.\n",
         "## Class distribution\n",
         "| Class | Raw rows | Share of raw | One row per connection | After duplicate removal | Sampled |",
         "|---|---|---|---|---|---|"]
    for c in ORDER6:
        r = prep["class_counts_raw"][c]
        L.append(f"| {c} | {r:,} | {r/n_raw:.1%} | {prep['class_counts_after_connection_merge'][c]:,} | "
                 f"{prep['class_counts_after_dedup'][c]:,} | {prep['class_counts_sampled'][c]:,} |")
    L += ["", f"{prep['multi_row_connections']:,} connections appear as several rows (the CSV joins conn.log with "
          f"http/files logs; up to {prep['max_rows_per_connection']:,} rows for one connection). They are merged to one row per "
          "connection, which mostly affects benign (long HTTP sessions).\n",
          "The raw data is imbalanced (dos is 22x bruteforce). Duplicate removal and the per-class cap reduce the "
          "imbalance to at most 1.75x across the six original classes (3.5x in the 5-class scheme, where flood "
          "combines dos and ddos); the remaining imbalance is handled with balanced class weights. "
          "Figure: `fig0_class_distribution.png`.\n", "## Attack sub-types (raw)\n",
          "| Category / sub-type | Raw flows |", "|---|---|"]
    for k, v in stats["subtype_counts_raw"].items():
        L.append(f"| {k} | {v:,} |")
    L += ["", "Note: some sub-type counts are round or repeated (portscan_tcp exactly 100,000; dir_bruteforce 28,566, "
          "equal to the bruteforce total), which suggests the dataset authors subsampled some captures. The rows are "
          "distinct (no shared connection IDs).\n",
          "Note: http_flood is labelled `web` in the CSV, although the dataset page lists HTTP floods under DoS/DDoS. "
          "sql_injection (1,763) and xss (3,661) are rare.\n", "## Missing values (raw)\n"]
    for k, (v, why) in missing.items():
        L.append(f"- {k}: {v:,} rows ({v/n_raw:.1%}). {why}")
    L += ["- No missing values in the numeric columns.\n", "## Data dictionary\n",
          "| Column | Meaning | Type | Use in this project |", "|---|---|---|---|"]
    L += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in DICT]
    L += ["", "Engineered features (computed per flow, no fitting, so no leakage):\n", "| Feature | Meaning |", "|---|---|"]
    L += [f"| {a} | {b} |" for a, b in ENGINEERED]
    L += ["", f"Model input: {len(prep['feature_columns'])} columns before one-hot encoding (14 numeric + 16 history-derived "
          "+ 5 ratios/rates + 3 categorical).\n", "## Per-class medians of key features (train split)\n", "These describe the deduplicated, sampled training data, not raw traffic. Duplicate removal collapses the many identical short flood flows, so for example the flood median duration here (seconds) is far above the raw-data median (well under a millisecond).\n",
          "| Class | " + " | ".join(KEY) + " |", "|---|" + "---|" * len(KEY)]
    for c in C5:
        L.append(f"| {c} | " + " | ".join(f"{med.loc[c, k]:.3g}" for k in KEY) + " |")
    L += ["", "## Most frequent categorical values per class (train split, share of class)\n"]
    for col in ["proto", "service", "conn_state"]:
        L.append(f"**{col}**\n")
        for c in C5:
            L.append(f"- {c}: " + ", ".join(f"{k} {v:.0%}" for k, v in cat[col][c].items()))
        L.append("")
    L += ["Figure: `fig0b_feature_profiles.png`. These are descriptive statistics; they show how classes differ in the "
          "data, not why the model decides."]
    (OUT / "EDA_REPORT.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L[:60]))


if __name__ == "__main__":
    main()
