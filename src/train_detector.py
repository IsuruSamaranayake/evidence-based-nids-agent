"""
Train and evaluate the intrusion detector.

Usage:
  python src/train_detector.py --scheme 5 --model lgbm     # benign, flood(dos+ddos), probe, web, bruteforce
  python src/train_detector.py --scheme 6 --model lgbm     # dos and ddos kept separate
  python src/train_detector.py --scheme 5 --model rf

Model selection uses the VALIDATION split only; the TEST split is evaluated once per model.
Outputs go to results/detector/<scheme>class_<model>/ and models/.
"""
import argparse
import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

SEED = 42
CATEGORICAL = ["proto", "service", "conn_state"]
ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"


def load(scheme):
    X = pd.read_parquet(PROC / "features.parquet")
    y = pd.read_parquet(PROC / "labels_SCORING_ONLY.parquet")
    assert (X.case_id.values == y.case_id.values).all()
    lab = y[f"label{scheme}"]
    return X, lab


def build(model_name, classes):
    pre = ColumnTransformer(
        [("cat", OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=20,
                               sparse_output=False), CATEGORICAL)],
        remainder="passthrough", verbose_feature_names_out=False)
    if model_name == "rf":
        clf = RandomForestClassifier(n_estimators=150, max_depth=30, min_samples_leaf=2,
                                     class_weight="balanced_subsample", n_jobs=4, random_state=SEED)
    else:
        import lightgbm as lgb
        clf = lgb.LGBMClassifier(n_estimators=600, learning_rate=0.05, num_leaves=63,
                                 min_child_samples=20, subsample=0.8, subsample_freq=1,
                                 colsample_bytree=0.8, class_weight="balanced",
                                 random_state=SEED, n_jobs=4, verbose=-1,
                                 deterministic=True, force_row_wise=True)  # bit-reproducible across runs
    return Pipeline([("pre", pre), ("clf", clf)])


def metrics(y_true, y_pred, proba, classes, benign="benign"):
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=classes, zero_division=0)
    yt_att = (y_true != benign); yp_att = (y_pred != benign)
    n_ben = (~yt_att).sum()
    out = {
        "n": int(len(y_true)),
        "accuracy": accuracy_score(y_true, y_pred),
        "precision_macro": float(p.mean()), "recall_macro": float(r.mean()),
        "f1_macro": f1_score(y_true, y_pred, labels=classes, average="macro"),
        "f1_weighted": f1_score(y_true, y_pred, labels=classes, average="weighted"),
        "per_class": {c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                          "support": int(s[i])} for i, c in enumerate(classes)},
        # binary view: benign vs any attack
        "false_positive_rate": float((yp_att & ~yt_att).sum() / max(n_ben, 1)),
        "attack_detection_rate": float((yp_att & yt_att).sum() / max(yt_att.sum(), 1)),
    }
    # calibration of the top-class score (expected calibration error, 15 bins) and Brier score
    conf = proba.max(1); correct = (y_pred == y_true).astype(float)
    bins = np.linspace(0, 1, 16); ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            ece += m.mean() * abs(correct[m].mean() - conf[m].mean())
    onehot = (np.array(classes)[None, :] == np.asarray(y_true)[:, None]).astype(float)
    out["ece_top1"] = float(ece)
    out["brier"] = float(((proba - onehot) ** 2).sum(1).mean())
    return out


def bootstrap_ci(y_true, y_pred, classes, n=1000, seed=SEED):
    rng = np.random.default_rng(seed); N = len(y_true)
    k = len(classes); idx = {c: j for j, c in enumerate(classes)}
    yt = np.array([idx[v] for v in y_true]); yp = np.array([idx[v] for v in y_pred])
    acc, f1 = [], []
    for _ in range(n):
        i = rng.integers(0, N, N)
        cm = np.bincount(yt[i] * k + yp[i], minlength=k * k).reshape(k, k)
        tp = np.diag(cm); prec = tp / np.maximum(cm.sum(0), 1); rec = tp / np.maximum(cm.sum(1), 1)
        f = np.where(prec + rec > 0, 2 * prec * rec / np.maximum(prec + rec, 1e-12), 0)
        acc.append(tp.sum() / N); f1.append(f.mean())
    q = lambda v: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]
    return {"accuracy_95ci": q(acc), "f1_macro_95ci": q(f1), "n_boot": n}


def plot_cm(cm, classes, path, title):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    cmn = cm / cm.sum(1, keepdims=True)
    fig, ax = plt.subplots(figsize=(1.2 * len(classes) + 2, 1.1 * len(classes) + 1.5))
    ax.imshow(cmn, cmap="Blues", vmin=0, vmax=1)
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{cmn[i, j]:.2f}\n({cm[i, j]})", ha="center", va="center", fontsize=8,
                    color="white" if cmn[i, j] > 0.6 else "black")
    ax.set_xticks(range(len(classes)), classes, rotation=30); ax.set_yticks(range(len(classes)), classes)
    ax.set_xlabel("Predicted"); ax.set_ylabel("True"); ax.set_title(title, fontsize=10)
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scheme", type=int, choices=[5, 6], default=5)
    ap.add_argument("--model", choices=["rf", "lgbm"], default="lgbm")
    ap.add_argument("--victim-scoped", action="store_true",
                    help="Sensitivity analysis: drop attack-labelled flows that do not involve the "
                         "victim host (session-level label noise). IPs are used ONLY to filter "
                         "labels, never as model features.")
    a = ap.parse_args()
    tag = f"{a.scheme}class_{a.model}" + ("_victimscoped" if a.victim_scoped else "")
    outdir = ROOT / "results" / "detector" / tag; outdir.mkdir(parents=True, exist_ok=True)

    X, y = load(a.scheme)
    if a.victim_scoped:
        ctx = pd.read_parquet(PROC / "context.parquet")
        assert (ctx.case_id.values == X.case_id.values).all()
        victim = "192.168.0.10"
        keep = (y == "benign").values | (ctx.dst_ip == victim).values | (ctx.src_ip == victim).values
        X, y = X[keep].reset_index(drop=True), y[keep].reset_index(drop=True)
    feat = [c for c in X.columns if c not in ("case_id", "split")]
    tr, va, te = (X.split == s for s in ("train", "val", "test"))
    classes = sorted(y.unique())

    pipe = build(a.model, classes)
    t0 = time.time()
    pipe.fit(X.loc[tr, feat], y[tr])
    train_s = time.time() - t0

    res = {"model": a.model, "scheme": a.scheme, "classes": classes, "train_seconds": round(train_s, 2),
           "n_features_in": len(feat), "n_train": int(tr.sum())}
    for name, m in (("val", va), ("test", te)):
        t0 = time.time()
        proba = pipe.predict_proba(X.loc[m, feat])
        infer_s = time.time() - t0
        cls = pipe.classes_
        pred = cls[proba.argmax(1)]
        res[name] = metrics(y[m].values, pred, proba, list(cls))
        res[name]["infer_ms_per_flow"] = 1000 * infer_s / m.sum()
        cm = confusion_matrix(y[m], pred, labels=list(cls))
        res[name]["confusion_matrix"] = {"labels": list(cls), "matrix": cm.tolist()}
        if name == "test":
            res[name].update(bootstrap_ci(y[m].values, pred, list(cls)))
            plot_cm(cm, list(cls), outdir / "confusion_test.png",
                    f"{a.model.upper()} {a.scheme}-class, test (row-normalised)")
        # Retain predictions + class scores for the agent tools (NO labels in this file)
        pr = pd.DataFrame(proba, columns=[f"score_{c}" for c in cls])
        pr.insert(0, "case_id", X.loc[m, "case_id"].values)
        pr.insert(1, "pred", pred)
        pr.to_parquet(outdir / f"predictions_{name}.parquet", index=False)

    (ROOT / "models").mkdir(parents=True, exist_ok=True)
    mpath = ROOT / "models" / f"detector_{tag}.joblib"
    joblib.dump({"pipeline": pipe, "features": feat, "classes": list(pipe.classes_)}, mpath, compress=3)
    res["model_file"] = mpath.name
    res["model_sha256"] = hashlib.sha256(mpath.read_bytes()).hexdigest()
    res["model_id"] = f"{tag}-{res['model_sha256'][:12]}"
    res["model_size_mb"] = round(mpath.stat().st_size / 1e6, 2)
    json.dump(res, open(outdir / "metrics.json", "w"), indent=1)

    t = res["test"]
    print(f"[{tag}] model_id={res['model_id']} size={res['model_size_mb']}MB train={train_s:.1f}s")
    print(f"  VAL  macroF1={res['val']['f1_macro']:.4f}")
    print(f"  TEST acc={t['accuracy']:.4f} macroF1={t['f1_macro']:.4f} CI={t['f1_macro_95ci']} "
          f"FPR={t['false_positive_rate']:.4f} DR={t['attack_detection_rate']:.4f} ECE={t['ece_top1']:.4f}")
    for c, v in t["per_class"].items():
        print(f"    {c:11s} P={v['precision']:.3f} R={v['recall']:.3f} F1={v['f1']:.3f} n={v['support']}")
    print("  CM", t["confusion_matrix"]["labels"]); [print("   ", r) for r in t["confusion_matrix"]["matrix"]]


if __name__ == "__main__":
    main()
