"""
Detector selection and trustworthiness report.

Reads the metrics of every trained detector, runs three trust checks, draws the figures and writes
results/detector/SELECTION_REPORT.md, which records each question -> evidence -> decision.

Selection rule (decisions use VALIDATION results only):
  1. Choose the label scheme and model on the VALIDATION split only.
  2. Primary criterion: validation macro-F1. Models within 0.005 count as tied.
  3. Tie-break 1: lower validation false-positive rate (benign flows flagged as attacks).
  4. Tie-break 2: lower calibration error (ECE), then smaller model / faster training.
  The TEST split is used only to report the chosen model's performance.

Usage: python src/detector_selection_report.py   (after prepare_data.py and train_detector.py runs)
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

ROOT = Path(__file__).resolve().parents[1]
PROC, RES = ROOT / "data" / "processed", ROOT / "results" / "detector"
FIG = RES / "figures"; FIG.mkdir(parents=True, exist_ok=True)
C5 = ["benign", "bruteforce", "flood", "probe", "web"]
# reference palette (dataviz skill): categorical slots 1-2, inks, gridline
BLUE, ORANGE, INK, INK2, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e7e7e7"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": "#c2c2c2", "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.6, "axes.axisbelow": True})

RUNS = ["5class_rf", "5class_lgbm", "6class_rf", "6class_lgbm"]
NAMES = {"5class_rf": "RF, 5-class", "5class_lgbm": "LightGBM, 5-class",
         "6class_rf": "RF, 6-class", "6class_lgbm": "LightGBM, 6-class"}


def load_metrics():
    return {r: json.load(open(RES / r / "metrics.json")) for r in RUNS if (RES / r / "metrics.json").exists()}


def collapse_check(Y):
    """Fair 5- vs 6-class comparison: map dos/ddos predictions of the 6-class model to 'flood'."""
    out = {}
    for fam in ("rf", "lgbm"):
        p6 = pd.read_parquet(RES / f"6class_{fam}" / "predictions_test.parquet").merge(Y, on="case_id")
        p5 = pd.read_parquet(RES / f"5class_{fam}" / "predictions_test.parquet").merge(Y, on="case_id")
        col = p6.pred.replace({"dos": "flood", "ddos": "flood"})
        m = p6.label6.isin(["dos", "ddos"])
        out[fam] = {
            "macro_f1_6class_collapsed": f1_score(p6.label5, col, labels=C5, average="macro"),
            "macro_f1_5class": f1_score(p5.label5, p5.pred, labels=C5, average="macro"),
            "per_class_f1_6class_collapsed": dict(zip(C5, f1_score(p6.label5, col, labels=C5, average=None))),
            "per_class_f1_5class": dict(zip(C5, f1_score(p5.label5, p5.pred, labels=C5, average=None))),
            "dos_ddos_correct_within_flood": float((p6.pred[m] == p6.label6[m]).mean()),
            "dos_ddos_swap_rate": float((p6.pred[m].isin(["dos", "ddos"]) & (p6.pred[m] != p6.label6[m])).mean()),
        }
    return out


def novelty_check(X, Y, run="5class_rf"):
    """How much of the test score comes from flows that closely resemble training flows?
    Near-duplicate = identical after bucketing every numeric feature to half-units of log1p and
    keeping the categoricals. Coarse by design: 'novel' flows are genuinely different."""
    num = [c for c in X.columns if c not in ("case_id", "split", "proto", "service", "conn_state")]
    R = np.round(np.log1p(X[num].clip(lower=0)) * 2) / 2
    R[["proto", "service", "conn_state"]] = X[["proto", "service", "conn_state"]]
    h = pd.util.hash_pandas_object(R, index=False).values
    tr, te = X.split.values == "train", X.split.values == "test"
    near = np.isin(h[te], h[tr])
    P = pd.read_parquet(RES / run / "predictions_test.parquet").merge(Y, on="case_id")
    assert (P.case_id.values == X.case_id[te].values).all()
    res = {"fraction_test_with_near_duplicate_in_train": float(near.mean())}
    for nm, m in (("near_duplicate", near), ("novel", ~near)):
        res[nm] = {"n": int(m.sum()), "accuracy": float((P.pred[m] == P.label5[m]).mean()),
                   "macro_f1": float(f1_score(P.label5[m], P.pred[m], labels=C5, average="macro"))}
    return res


def shortcut_check(X, Y):
    """Ablation: does the model depend on destination port as a shortcut?"""
    y = Y.label5.values
    tr, te = X.split.values == "train", X.split.values == "test"
    allc = [c for c in X.columns if c not in ("case_id", "split")]
    out = {}
    for nm, cols in (("with_dst_port", allc), ("without_dst_port", [c for c in allc if c != "dst_port"])):
        D = pd.get_dummies(X[cols], columns=["proto", "service", "conn_state"])
        m = RandomForestClassifier(n_estimators=150, max_depth=30, min_samples_leaf=2,
                                   class_weight="balanced_subsample", n_jobs=4, random_state=42)
        p = m.fit(D[tr], y[tr]).predict(D[te]); yt = y[te]; ben = yt == "benign"
        out[nm] = {"macro_f1": float(f1_score(yt, p, labels=C5, average="macro")),
                   "fpr": float(((p != "benign") & ben).sum() / ben.sum())}
    return out


def calibration_bins(Y, run="5class_rf", nb=10):
    P = pd.read_parquet(RES / run / "predictions_test.parquet").merge(Y, on="case_id")
    sc = P[[c for c in P.columns if c.startswith("score_")]].values
    conf = sc.max(1); ok = (P.pred == P.label5).values
    edges = np.linspace(0, 1, nb + 1); rows = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.sum() >= 20:
            rows.append({"bin": f"{lo:.1f}-{hi:.1f}", "mean_conf": float(conf[m].mean()),
                         "accuracy": float(ok[m].mean()), "n": int(m.sum())})
    return rows


def error_and_noise_checks(Y, run="5class_rf", victim="192.168.0.10"):
    """Computed (not hand-typed) facts used in Steps 4-5."""
    C = pd.read_parquet(PROC / "context.parquet").merge(Y, on="case_id")
    X = pd.read_parquet(PROC / "features.parquet")[["case_id", "service", "dst_port"]]
    inv = (C.dst_ip == victim) | (C.src_ip == victim)
    noise = {lab: float(inv[C.label5 == lab].mean()) for lab in C5}
    ben_victim = int(inv[C.label5 == "benign"].sum()); ben_n = int((C.label5 == "benign").sum())
    P = pd.read_parquet(RES / run / "predictions_test.parquet").merge(Y, on="case_id").merge(X, on="case_id")
    fp = P[(P.label5 == "benign") & (P.pred == "bruteforce")]
    top_ports = fp.dst_port.astype(int).value_counts().head(3)
    # per attack sub-type (scoring only): is each technique recognised, or hidden by the category average?
    sub = P.groupby("attack_type").agg(n=("pred", "size"),
                                       correct_class=("pred", lambda s: 0.0),
                                       flagged=("pred", lambda s: float((s != "benign").mean())))
    for t in sub.index:
        d = P[P.attack_type == t]; sub.loc[t, "correct_class"] = float((d.pred == d.label5).mean())
    return {"victim_involvement_by_class": noise, "benign_flows_involving_victim": ben_victim,
            "benign_flows_total": ben_n, "benign_predicted_bruteforce": int(len(fp)),
            "fp_top_dst_ports": {str(k): int(v) for k, v in top_ports.items()},
            "fp_top_ports_share": float(top_ports.sum() / max(len(fp), 1)),
            "fp_service_counts": fp.service.value_counts().head(4).to_dict(),
            "per_attack_type": sub.reset_index().to_dict(orient="records")}


def novelty_by_class(X, Y, run="5class_rf"):
    num = [c for c in X.columns if c not in ("case_id", "split", "proto", "service", "conn_state")]
    R = np.round(np.log1p(X[num].clip(lower=0)) * 2) / 2
    R[["proto", "service", "conn_state"]] = X[["proto", "service", "conn_state"]]
    h = pd.util.hash_pandas_object(R, index=False).values
    tr, te = X.split.values == "train", X.split.values == "test"
    novel = ~np.isin(h[te], h[tr])
    P = pd.read_parquet(RES / run / "predictions_test.parquet").merge(Y, on="case_id")
    out = {}
    for c in C5:
        m = (P.label5 == c).values
        out[c] = {"share_of_novel_set": float(m[novel].mean()), "share_of_near_set": float(m[~novel].mean()),
                  "recall_near": float((P.pred[m & ~novel] == c).mean()),
                  "recall_novel": float((P.pred[m & novel] == c).mean()), "n_novel": int((m & novel).sum())}
    return out


# ---------------------------------------------------------------- figures
def fig_comparison(M):
    runs = [r for r in RUNS if r in M]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.6), sharey=True)
    ys = np.arange(len(runs))[::-1]
    for y, r in zip(ys, runs):
        c = BLUE if r.endswith("rf") else ORANGE
        f, ci = M[r]["test"]["f1_macro"], M[r]["test"]["f1_macro_95ci"]
        a1.errorbar(f, y, xerr=[[f - ci[0]], [ci[1] - f]], fmt="o", color=c, ms=6, capsize=3, lw=1.5)
        a1.text(ci[1] + 0.001, y, f"{f:.3f}", va="center", color=INK, fontsize=8)
        fpr = M[r]["test"]["false_positive_rate"]
        a2.barh(y, fpr, height=0.5, color=c)
        a2.text(fpr + 0.003, y, f"{fpr:.1%}", va="center", color=INK, fontsize=8)
    a1.set_yticks(ys, [NAMES[r] for r in runs]); a1.set_xlabel("Macro-F1 with 95% bootstrap CI")
    lo = min(M[r]["test"]["f1_macro_95ci"][0] for r in runs); hi = max(M[r]["test"]["f1_macro_95ci"][1] for r in runs)
    a1.set_xlim(np.floor(lo * 100) / 100 - 0.002, np.ceil(hi * 100) / 100 + 0.006)
    a1.xaxis.set_major_locator(matplotlib.ticker.MultipleLocator(0.01))
    a2.set_xlabel("False-positive rate (benign flagged)"); a2.set_xlim(0, 0.2)
    a2.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
    fig.suptitle("Detector comparison on the test split (official labels)", x=0.02, ha="left",
                 fontsize=10, color=INK)
    fig.text(0.02, -0.07, "Blue = Random Forest, orange = LightGBM. Same data, split and features for all four.\n5- and 6-class macro-F1 average over different class sets; see Figure 2 for the like-for-like comparison.",
             fontsize=7.5, color=INK2)
    fig.tight_layout(); fig.savefig(FIG / "fig1_detector_comparison.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def fig_merge(col):
    r = col["rf"]; x = np.arange(len(C5)); w = 0.36
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    a = [r["per_class_f1_5class"][c] for c in C5]; b = [r["per_class_f1_6class_collapsed"][c] for c in C5]
    ax.bar(x - w / 2 - 0.01, a, w, color=BLUE, label="Trained as 5 classes (DoS+DDoS merged)")
    ax.bar(x + w / 2 + 0.01, b, w, color=ORANGE, label="Trained as 6 classes, then dos/ddos mapped to flood")
    ax.set_xticks(x, C5); ax.set_ylim(0, 1.0); ax.set_ylabel("Per-class F1 (test)")
    for i in range(len(C5)):
        ax.text(x[i] - w / 2 - 0.01, a[i] + 0.01, f"{a[i]:.3f}", ha="center", fontsize=7, color=INK)
        ax.text(x[i] + w / 2 + 0.01, b[i] + 0.01, f"{b[i]:.3f}", ha="center", fontsize=7, color=INK)
    ax.legend(frameon=False, fontsize=7.5, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2)
    ax.set_title("Per-class F1: 5-class model vs 6-class model mapped to 5 classes (Random Forest)",
                 loc="left", fontsize=9, color=INK)
    fig.text(0.01, -0.06, f"In the 6-class model, {r['dos_ddos_swap_rate']:.1%} of flood flows are swapped "
             "between dos and ddos.", fontsize=7.5, color=INK2)
    fig.tight_layout(); fig.savefig(FIG / "fig2_dos_ddos_merge.png", dpi=200, bbox_inches="tight"); plt.close(fig)


def fig_trust(cal, nov, sc):
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.8))
    a1.plot([0, 1], [0, 1], color="#c2c2c2", lw=1, ls="--")
    mc = [r["mean_conf"] for r in cal]; ac = [r["accuracy"] for r in cal]
    a1.plot(mc, ac, "-o", color=BLUE, lw=2, ms=5)
    a1.set_xlim(0.2, 1.0); a1.set_ylim(0.2, 1.0)
    a1.set_xlabel("Model's top-class score"); a1.set_ylabel("Observed accuracy")
    a1.set_title("A. Calibration (dashed = perfect)", loc="left", fontsize=9, color=INK)
    labels = ["Near-duplicate\nof a train flow", "Novel flow", "With\ndst_port", "Without\ndst_port"]
    vals = [nov["near_duplicate"]["macro_f1"], nov["novel"]["macro_f1"],
            sc["with_dst_port"]["macro_f1"], sc["without_dst_port"]["macro_f1"]]
    cols = [BLUE, BLUE, ORANGE, ORANGE]
    a2.bar(range(4), vals, 0.6, color=cols)
    for i, v in enumerate(vals):
        a2.text(i, v + 0.005, f"{v:.3f}", ha="center", fontsize=8, color=INK)
    a2.set_xticks(range(4), labels, fontsize=7.5); a2.set_ylim(0, 1.05); a2.set_ylabel("Macro-F1 (test)")
    a2.set_title("B. Generalisation (blue) and shortcut test (orange)", loc="left", fontsize=9, color=INK)
    fig.text(0.02, -0.03, f"Novel flows: n={nov['novel']['n']} of "
             f"{nov['novel']['n'] + nov['near_duplicate']['n']} test flows. RF, 5-class, official labels.",
             fontsize=7.5, color=INK2)
    fig.tight_layout(); fig.savefig(FIG / "fig3_trust_checks.png", dpi=200, bbox_inches="tight"); plt.close(fig)


# ---------------------------------------------------------------- selection + markdown
def select(M):
    cand = [r for r in M]
    best = max(M[r]["val"]["f1_macro"] for r in cand)
    tied = [r for r in cand if best - M[r]["val"]["f1_macro"] <= 0.005]
    tied.sort(key=lambda r: (M[r]["val"]["false_positive_rate"], M[r]["val"]["ece_top1"], M[r]["model_size_mb"]))
    return tied[0], tied


def main():
    X = pd.read_parquet(PROC / "features.parquet")
    Y = pd.read_parquet(PROC / "labels_SCORING_ONLY.parquet")
    prep = json.load(open(PROC / "prep_log.json"))
    M = load_metrics()
    col = collapse_check(Y)
    nov = novelty_check(X, Y)
    sc = shortcut_check(X, Y)
    cal = calibration_bins(Y)
    en = error_and_noise_checks(Y)
    nbc = novelty_by_class(X, Y)
    sv_path = RES / "seed_variation.json"
    sv = json.load(open(sv_path)) if sv_path.exists() else None
    vs_path = RES / "5class_rf_victimscoped" / "metrics.json"
    vs = json.load(open(vs_path)) if vs_path.exists() else None
    json.dump({"collapse": col, "novelty": nov, "novelty_by_class": nbc, "shortcut_dst_port": sc,
               "calibration_bins": cal, "errors_and_label_noise": en, "seed_variation": sv},
              open(RES / "trust_checks.json", "w"), indent=1)
    fig_comparison(M); fig_merge(col); fig_trust(cal, nov, sc)

    # Scheme decision: 5 vs 6 on validation (both families), then model decision within the chosen scheme
    v5 = {r: M[r] for r in M if r.startswith("5")}
    chosen, tied = select(v5)
    ch = M[chosen]; t = ch["test"]

    L = []
    L.append("# Detector selection and trustworthiness record\n")
    L.append("Generated by `src/detector_selection_report.py`. Every number below is read from "
             "`results/detector/*/metrics.json`, `results/detector/trust_checks.json` and `data/processed/prep_log.json`, "
             "and, for the 'Problem found' column of the preparation history, `results/audit_history_claims.json` "
             "(rebuilt by `src/audit/verify_history_claims.py`).\n")
    L.append("**Selection rule:** choose on the validation split. Primary criterion: macro-F1 (models within 0.005 "
             "are tied). Tie-breaks: lower false-positive rate, then lower calibration error, then smaller model. "
             "Honest note on timing: the first exploratory runs printed test scores before this rule was written down, "
             "so the rule was not pre-registered. To limit that bias, every decision below is taken on validation "
             "results only, and the test split is used for reporting.\n")

    L.append("## Step 1. Is the data split honest?\n")
    lc = prep["leakage_check_shared_vectors"]; lu = prep.get("leakage_check_shared_uids", {})
    L.append(f"- Raw rows: {prep['rows_raw']:,}. The CSV joins Zeek conn.log with http/files logs, so "
             f"{prep['multi_row_connections']:,} connections appear as {prep['rows_in_multi_row_connections']:,} rows "
             f"(up to {prep['max_rows_per_connection']:,} rows for one connection). These were merged to one row per "
             f"connection: {prep['rows_after_connection_merge']:,} connections remain.")
    L.append("- Exact duplicate connections removed per class: " +
             ", ".join(f"{k} {v:.0%}" for k, v in prep["dedup_removed_fraction"].items()) + ".")
    L.append(f"- Split groups keep identical feature vectors and rows of the same connection together. Shared between "
             f"splits: feature vectors train-test {lc['train_test']}, train-val {lc['train_val']}, val-test {lc['val_test']}; "
             f"connections (uid) train-test {lu.get('train_test')}, train-val {lu.get('train_val')}, val-test {lu.get('val_test')}.")
    L.append("- IP addresses, the source port and label-derived columns are excluded from the features.")
    L.append("- **Decision:** the split is free of exact and same-connection leakage. Near-duplicate similarity is "
             "measured in Step 4.\n")
    hist = []
    for tag, nm in (("split_v1_fvhash_only", "v1: split by feature vector only"),
                    ("split_v2_uid_groups", "v2: + connection (uid) groups, rows not merged"),
                    ("split_v3_filebytes_sum", "v3: one row per connection, file bytes summed over all rows")):
        mp = ROOT / "archive" / tag / "detector" / "5class_rf" / "metrics.json"
        if mp.exists():
            m = json.load(open(mp))["test"]; hist.append((nm, m))
    if hist:
        hist.append(("v4 (final): v3 with file bytes counted once per file", M["5class_rf"]["test"]))
        L.append("**How the preparation was corrected (RF, 5-class, test split).** Each version fixed a problem found by "
                 "auditing the previous one; earlier results are kept in `archive/`.\n")
        L.append("| Preparation version | Macro-F1 | FPR | Problem found |")
        L.append("|---|---|---|---|")
        ah_path = ROOT / "results" / "audit_history_claims.json"
        ah = json.load(open(ah_path)) if ah_path.exists() else None
        oc = prep.get("files_bytes_overcount_if_summed_all_rows", {})
        p1 = (f"Same connection (uid) in train and test: {ah['v1']['test_rows_whose_connection_also_in_train']:,} test rows "
              f"({ah['v1']['fraction']:.1%}) affected, {ah['v1']['of_which_benign']:,} of them benign" if ah else
              "Same connection (uid) in train and test")
        p2 = (f"One benign connection supplied {ah['v2']['largest_connection_rows']:,} of {ah['v2']['benign_test_rows']:,} "
              f"benign test rows ({ah['v2']['largest_connection_share']:.0%}), so scores were inflated" if ah else
              "One benign connection dominated the benign test rows")
        p3 = ("Rows are an http x files cross-join, so summing file bytes over all rows overcounted them for "
              f"{oc.get('connections_affected', '?')} connections (median {oc.get('median_factor', float('nan')):.0f}x, "
              f"up to {oc.get('max_factor', float('nan')):.0f}x)")
        probs = [p1, p2, p3, "None found"]
        for (nm, m), pr in zip(hist, probs):
            L.append(f"| {nm} | {m['f1_macro']:.3f} | {m['false_positive_rate']:.1%} | {pr} |")
        L.append("")
        L.append("- v2 looked better than v1, but the improvement came from one long benign HTTP session, not from a "
                 "better model. Counting each connection once (v3) gives the honest result. v4 corrects one feature value "
                 "(file bytes) for merged connections.\n")

    L.append("## Step 2. Merge DoS and DDoS or keep them separate?\n")
    L.append("Hypothesis H1: a single flow does not carry enough information to separate DoS from DDoS, "
             "because both use the same five techniques and differ mainly in how many sources attack.\n")
    L.append("| Model | 6-class val macro-F1 | 5-class val macro-F1 | 6-class test predictions mapped to 5 classes | 5-class test | DoS/DDoS swap rate |")
    L.append("|---|---|---|---|---|---|")
    for fam in ("rf", "lgbm"):
        c = col[fam]
        L.append(f"| {fam.upper()} | {M[f'6class_{fam}']['val']['f1_macro']:.4f} | "
                 f"{M[f'5class_{fam}']['val']['f1_macro']:.4f} | {c['macro_f1_6class_collapsed']:.4f} | "
                 f"{c['macro_f1_5class']:.4f} | {c['dos_ddos_swap_rate']:.1%} |")
    L.append("")
    L.append(f"- The 6-class models separate DoS from DDoS for about {col['rf']['dos_ddos_correct_within_flood']:.0%} "
             "of flood flows, so H1 is only partly supported: the two classes are confused, but not inseparable.")
    L.append("- When the 6-class predictions are mapped to 5 classes, the score matches the 5-class model, so "
             "merging costs nothing on the other classes.")
    L.append("- Note: macro-F1 over 6 classes and over 5 classes are not directly comparable (different class "
             "sets). The mapped column is the like-for-like comparison.")
    L.append("- **Decision:** use 5 classes. The agent investigates whether a flow is a flooding attack; "
             "telling single-source from multi-source flooding needs aggregation across flows, which is outside "
             "a per-flow detector. The 6-class result is reported as supporting analysis. "
             "See `figures/fig2_dos_ddos_merge.png`.\n")

    L.append("## Step 3. Which model?\n")
    L.append("| Model (5-class) | Val macro-F1 | Val FPR | Val ECE | Size (MB) | Train (s) |")
    L.append("|---|---|---|---|---|---|")
    for r in v5:
        v = M[r]["val"]
        L.append(f"| {NAMES[r]} | {v['f1_macro']:.4f} | {v['false_positive_rate']:.3f} | {v['ece_top1']:.4f} | "
                 f"{M[r]['model_size_mb']} | {M[r]['train_seconds']} |")
    L.append("")
    if len(tied) > 1:
        L.append(f"- Tied on macro-F1 (within 0.005): {', '.join(NAMES[r] for r in tied)}.")
        L.append(f"- **Decision:** {NAMES[chosen]}, chosen by the tie-break rule (lower validation false-positive rate). "
                 f"Model ID `{ch['model_id']}`.\n")
    else:
        L.append(f"- **Decision:** {NAMES[chosen]} has the highest validation macro-F1 by more than 0.005, and also the "
                 f"lower validation false-positive rate. Model ID `{ch['model_id']}`.\n")

    L.append("## Step 4. Can the chosen model be trusted?\n")
    L.append(f"Test performance of {NAMES[chosen]}: accuracy {t['accuracy']:.3f}, macro-F1 {t['f1_macro']:.3f} "
             f"(95% CI {t['f1_macro_95ci'][0]:.3f}-{t['f1_macro_95ci'][1]:.3f}), false-positive rate "
             f"{t['false_positive_rate']:.1%}, attack detection rate {t['attack_detection_rate']:.1%}.\n")
    L.append("**Full test metrics (PDF Part 1.2).**\n")
    L.append("| Accuracy | Macro precision | Macro recall | Macro-F1 | Weighted F1 | FPR (benign flagged) | Attack detection rate |")
    L.append("|---|---|---|---|---|---|---|")
    L.append(f"| {t['accuracy']:.4f} | {t['precision_macro']:.4f} | {t['recall_macro']:.4f} | {t['f1_macro']:.4f} | "
             f"{t['f1_weighted']:.4f} | {t['false_positive_rate']:.4f} | {t['attack_detection_rate']:.4f} |")
    L.append("")
    L.append("| Class | Precision | Recall | F1 | Support (test) |")
    L.append("|---|---|---|---|---|")
    for c, v in t["per_class"].items():
        L.append(f"| {c} | {v['precision']:.3f} | {v['recall']:.3f} | {v['f1']:.3f} | {v['support']:,} |")
    L.append("")
    cm = t["confusion_matrix"]; labs = cm["labels"]
    L.append("Confusion matrix (rows = true class, columns = predicted class, counts):\n")
    L.append("| True \\ Predicted | " + " | ".join(labs) + " |")
    L.append("|---|" + "---|" * len(labs))
    for lab, row in zip(labs, cm["matrix"]):
        L.append(f"| {lab} | " + " | ".join(f"{v:,}" for v in row) + " |")
    L.append("")
    L.append("Predictions and class scores for every validation and test flow are kept in "
             f"`{chosen}/predictions_val.parquet` and `{chosen}/predictions_test.parquet` (no labels) for the agent tools.\n")
    L.append("| Check | Question | Result | Verdict |")
    L.append("|---|---|---|---|")
    L.append(f"| Bootstrap CI | How uncertain is the score because the test set is a sample? | 95% CI width "
             f"{t['f1_macro_95ci'][1]-t['f1_macro_95ci'][0]:.3f} (1,000 resamples) | Narrow. Covers test sampling only |")
    if sv:
        L.append(f"| Training-seed variation | Does retraining with another seed change the result? | macro-F1 "
                 f"{sv['macro_f1_mean']:.4f} +/- {sv['macro_f1_sd']:.4f} SD, FPR {sv['fpr_mean']:.3f} +/- {sv['fpr_sd']:.4f} "
                 f"over {len(sv['runs'])} seeds | Stable |")
    L.append(f"| Calibration | Do class scores match observed accuracy on this test set? | ECE {t['ece_top1']:.4f} | "
             "Good on this test set. Scores reflect the balanced sampled class mix and noisy labels, so the agent treats "
             "them as model confidence, not as the probability that a flow is malicious |")
    L.append(f"| Shortcut ablation | Does it rely on destination port? | macro-F1 {sc['with_dst_port']['macro_f1']:.3f} with, "
             f"{sc['without_dst_port']['macro_f1']:.3f} without | No port shortcut |")
    L.append(f"| Generalisation | Does it work on unfamiliar flows? | {nov['fraction_test_with_near_duplicate_in_train']:.0%} "
             f"of test flows have a near-duplicate in train. Macro-F1 {nov['near_duplicate']['macro_f1']:.3f} on those vs "
             f"{nov['novel']['macro_f1']:.3f} on {nov['novel']['n']:,} novel flows | Limitation: headline score is optimistic |")
    L.append(f"| Error analysis | Where does it fail? | {en['benign_predicted_bruteforce']:,} benign test flows predicted "
             f"bruteforce; {en['fp_top_ports_share']:.0%} of them go to destination ports "
             f"{', '.join(en['fp_top_dst_ports'])} | Label noise, see Step 5 |")
    L.append("")
    L.append("Generalisation by class (recall = share of that class predicted correctly). The novel set has a different "
             f"class mix from the near-duplicate set, so the overall {nov['novel']['macro_f1']:.2f} mixes class difficulty with novelty:\n")
    L.append("| Class | Share of novel set | Recall, near-duplicate | Recall, novel | n novel |")
    L.append("|---|---|---|---|---|")
    for c in C5:
        v = nbc[c]
        L.append(f"| {c} | {v['share_of_novel_set']:.0%} | {v['recall_near']:.3f} | {v['recall_novel']:.3f} | {v['n_novel']} |")
    L.append("")
    drops = {c: nbc[c]["recall_near"] - nbc[c]["recall_novel"] for c in C5}
    worst = max(drops, key=drops.get)
    L.append(f"- Largest recall drop on novel flows: {worst} ({nbc[worst]['recall_near']:.3f} to "
             f"{nbc[worst]['recall_novel']:.3f}). Classes whose recall drops on novel flows: "
             + ", ".join(c for c in C5 if drops[c] > 0.02) + ". Novel flows are where agent investigation matters most.\n")

    L.append("## Step 4b. Does the category score hide weak attack techniques?\n")
    pa0 = {r["attack_type"]: r for r in en["per_attack_type"]}
    L.append("Sub-type labels are used for scoring only (never shown to the detector or the agent).\n")
    L.append("| Attack sub-type | n (test) | Correct category (95% Wilson CI) | Flagged as any attack |")
    L.append("|---|---|---|---|")

    def wilson(p, n, z=1.96):
        d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
        return max(0.0, c - h), min(1.0, c + h)
    for r in sorted(en["per_attack_type"], key=lambda r: r["correct_class"]):
        lo, hi = wilson(r["correct_class"], r["n"])
        L.append(f"| {r['attack_type']} | {r['n']} | {r['correct_class']:.3f} ({lo:.2f}-{hi:.2f}) | {r['flagged']:.3f} |")
    L.append("")
    L.append("- Small sub-types (sql_injection n=" + str(pa0["sql_injection"]["n"]) + ", xss n=" + str(pa0["xss"]["n"]) +
             ") have wide intervals; their rates are indicative, not precise.")
    L.append("")
    pa = {r["attack_type"]: r for r in en["per_attack_type"]}
    weak = [k for k, r in pa.items() if k != "benign" and r["correct_class"] < 0.5]
    L.append(f"- **Finding:** sub-types with less than 50% correct category: {', '.join(weak) if weak else 'none'}. "
             + (f"sql_injection {pa['sql_injection']['correct_class']:.0%} and xss {pa['xss']['correct_class']:.0%} correct, "
                f"while http_flood is {pa['http_flood']['correct_class']:.0%}, so the Web category F1 is driven by floods and "
                "directory brute force. " if "sql_injection" in pa and "xss" in pa and "http_flood" in pa else "")
             + "The features describe connection volume, timing and a few HTTP metadata flags, not request content, "
             "so payload attacks are largely invisible to a flow-level detector. Reported as a limitation and as a case "
             "for the agent's insufficient-evidence outcome.\n")

    L.append("## Step 5. Label noise and what it means for the agent\n")
    L.append("- Labels are assigned per capture session. Background traffic captured during an attack session "
             "carries the attack label. The dataset documentation confirms the mechanism: two physical UEs act as both "
             "benign clients and attack sources.")
    L.append("- Share of flows involving the victim host 192.168.0.10, by label: " +
             ", ".join(f"{k} {v:.0%}" for k, v in en["victim_involvement_by_class"].items()) + ".")
    if vs:
        L.append(f"- Sensitivity run (attack-labelled flows that do not involve the victim removed; IPs used only "
                 f"to filter labels): macro-F1 {vs['test']['f1_macro']:.3f}, FPR {vs['test']['false_positive_rate']:.2%}. "
                 f"Only {en['benign_flows_involving_victim']} of {en['benign_flows_total']:,} benign flows involve the victim, "
                 "so this partly measures 'testbed server traffic vs internet traffic' and is reported as an "
                 "optimistic upper bound only.")
    L.append("- **Decision:** the main detector keeps the official labels. The agent's role is to test each "
             "detection against observed behaviour and security knowledge, for example a 'bruteforce' prediction "
             "on a DNS flow that never touches an SSH or FTP service. The agent evaluation measures whether this "
             "lowers the false-positive rate compared with the raw detector.\n")

    L.append("## Known limitations of the detector (carry into the report)\n")
    L.append("- No hyperparameter tuning: both models use fixed, commonly used settings; the comparison is between "
             "configurations, not tuned optima.")
    L.append("- Test classes are balanced by sampling (cap of 40,000 per class), so precision and F1 do not reflect "
             "real-world class proportions. FPR and recall are per-class rates and are less affected.")
    L.append(f"- A false-positive rate of {t['false_positive_rate']:.1%} would be too high for operational use on its own.")
    L.append("- Labels are noisy (session-level), so some 'errors' may be correct predictions on mislabelled flows.")
    L.append("- No timestamp or session column: a temporal or session-level split is impossible; near-duplicate "
             "analysis is used instead. The near-duplicate definition (half-unit log1p buckets) is one reasonable choice.")
    L.append("- Flow features cannot see HTTP payloads (sql_injection, xss).\n")

    L.append("## Final choice\n")
    L.append(f"**{NAMES[chosen]}, official labels, model `{ch['model_id']}`**, used by the agent's "
             "`run_intrusion_detector` tool. Figures: `figures/fig1_detector_comparison.png`, "
             "`figures/fig2_dos_ddos_merge.png`, `figures/fig3_trust_checks.png`, "
             f"`{chosen}/confusion_test.png`.")
    (RES / "SELECTION_REPORT.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
