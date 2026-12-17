"""
Report figures, computed directly from results/evaluation/*/rows.jsonl (no numbers typed in by hand).

  python src/make_figures.py   -> results/figures/fig0_architecture.{png,pdf}, fig1_accuracy_per_run, fig2_cost_per_run,
                                  fig3_detector_cases, fig4_per_class

Set A = the 25 original evaluation cases (runs 3-7, new laptop); set B = 25 unseen cases (runs 1-3, Deviation 6).
Abstention (insufficient_evidence or incomplete) counts as wrong, as in the analysis.
Colours: compact = categorical slot 1 (blue), verbose = slot 2 (orange), detector = neutral grey reference.
"""
import json
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
E = ROOT / "results" / "evaluation"
OUT = ROOT / "results" / "figures"
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
GREY, INK, INK2, GRID = "#666666", "#191919", "#666666", "#e6e6e6"
SETS = {"Set A (original 25 cases, runs 3-7)": ("agent_qwen3_1.7b", "agent_qwen3_1.7b_verbose", [3, 4, 5, 6, 7]),
        "Set B (25 unseen cases, runs 1-3)": ("agent_qwen3_1.7b__setB2", "agent_qwen3_1.7b_verbose__setB2", [1, 2, 3])}
CLASSES = ["benign", "bruteforce", "flood", "probe", "web"]

plt.rcParams.update({"font.size": 8, "axes.edgecolor": INK2, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
                     "xtick.major.width": 0.6, "ytick.major.width": 0.6, "legend.frameon": False, "savefig.dpi": 300})


def rows(tag, run):
    f = E / tag / f"run{run}" / "rows.jsonl"
    return [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()] if f.exists() else []


def acc(R, key="agent_label"):
    return float(np.mean([r[key] == r["label5"] for r in R]))


def save(fig, name):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(OUT / f"{name}.{ext}", bbox_inches="tight")
    plt.close(fig)


def fig1():
    fig, axes = plt.subplots(1, 2, figsize=(6.8, 2.3), sharey=True, gridspec_kw={"width_ratios": [5, 3.4]})
    for ax, (title, (c, v, runs)) in zip(axes, SETS.items()):
        x = np.arange(len(runs))
        ca = [acc(rows(c, r)) for r in runs]; va = [acc(rows(v, r)) for r in runs]; da = acc(rows(c, runs[0]), "detector_pred")
        ax.axhline(da, color=GREY, lw=1.2, ls=(0, (4, 2)), zorder=1)
        ax.scatter(x - 0.09, ca, s=36, color=BLUE, zorder=3, edgecolor="white", linewidth=1.5)
        ax.scatter(x + 0.09, va, s=36, color=ORANGE, zorder=3, edgecolor="white", linewidth=1.5)
        ax.text(len(runs) - 0.55, da + 0.015, f"detector {da:.2f}", color=GREY, ha="right", va="bottom", fontsize=7.5)
        ax.set_xticks(x, [f"run {r}" for r in runs]); ax.set_xlim(-0.5, len(runs) - 0.5)
        ax.set_title(title, fontsize=8, color=INK, loc="left")
        ax.yaxis.grid(True, color=GRID, lw=0.6); ax.set_axisbelow(True); ax.tick_params(length=0)
    axes[0].set_ylim(0.2, 0.8); axes[0].set_ylabel("accuracy (abstain = wrong)")
    h = [plt.Line2D([], [], marker="o", ls="", color=BLUE, label="agent, compact tool outputs"),
         plt.Line2D([], [], marker="o", ls="", color=ORANGE, label="agent, verbose tool outputs"),
         plt.Line2D([], [], color=GREY, ls=(0, (4, 2)), label="detector alone")]
    fig.legend(handles=h, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.08), fontsize=7.5)
    save(fig, "fig1_accuracy_per_run")


def paired_rel(a, b, key):
    A = {r["case_id"]: r[key] for r in a}; B = {r["case_id"]: r[key] for r in b}
    ids = [i for i in A if i in B]
    return float(np.mean([A[i] - B[i] for i in ids]) / np.mean([B[i] for i in ids]))


def fig2():
    keys = [("prompt_tokens", "prompt tokens"), ("latency_s", "latency"), ("energy_kwh", "energy")]
    fig, ax = plt.subplots(figsize=(6.8, 1.9))
    marks = {list(SETS)[0]: dict(color=INK2, facecolor=INK2), list(SETS)[1]: dict(color=INK2, facecolor="white")}
    for k, (key, lab) in enumerate(keys):
        for j, (title, (c, v, runs)) in enumerate(SETS.items()):
            vals = [100 * paired_rel(rows(c, r), rows(v, r), key) for r in runs]
            y = k + (j - 0.5) * 0.28
            ax.scatter(vals, [y] * len(vals), s=22, edgecolors=marks[title]["color"], facecolors=marks[title]["facecolor"],
                       linewidths=1.0, zorder=3)
            ax.text(max(vals) + 1.2, y, f"mean {np.mean(vals):.0f}%", va="center", fontsize=7, color=INK2)
    ax.axvline(0, color=INK, lw=0.8)
    ax.set_yticks(range(len(keys)), [l for _, l in keys]); ax.invert_yaxis(); ax.tick_params(length=0)
    ax.set_xlim(-45, 12); ax.xaxis.grid(True, color=GRID, lw=0.6); ax.set_axisbelow(True)
    ax.set_xlabel("compact vs verbose, paired difference per run (% of verbose; negative = compact cheaper)")
    h = [plt.Line2D([], [], marker="o", ls="", markerfacecolor=INK2, markeredgecolor=INK2, label=list(SETS)[0]),
         plt.Line2D([], [], marker="o", ls="", markerfacecolor="white", markeredgecolor=INK2, label=list(SETS)[1])]
    ax.legend(handles=h, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.22), fontsize=7.5)
    save(fig, "fig2_cost_per_run")


def fig3():
    """What the compact agent did with the detector's output, pooled over runs. One colour per outcome everywhere:
    agent correct / abstained / agent wrong with the detector's (wrong) label / agent wrong with another label."""
    cats = [("agent correct", BLUE), ("abstained", YELLOW), ("agent wrong: repeated the detector's error", ORANGE),
            ("agent wrong: other label", AQUA)]
    bars = []
    for title, (c, _, runs) in SETS.items():
        R = [r for run in runs for r in rows(c, run)]; short = title.split(" (")[0]
        for kind, sel in (("wrong", lambda r: r["detector_pred"] != r["label5"]), ("right", lambda r: r["detector_pred"] == r["label5"])):
            S = [r for r in R if sel(r)]
            counts = [sum(r["agent_label"] == r["label5"] for r in S), sum(r["agent_label"] == "abstain" for r in S),
                      sum(r["agent_label"] == r["detector_pred"] != r["label5"] for r in S),
                      sum(r["agent_label"] not in (r["label5"], "abstain", r["detector_pred"]) for r in S)]
            bars.append((kind, f"{short}, detector {kind} (n={len(S)})", counts))
    bars = [b for b in bars if b[0] == "wrong"] + [b for b in bars if b[0] == "right"]
    fig, ax = plt.subplots(figsize=(6.8, 1.95))
    for i, (_, lab, counts) in enumerate(bars):
        n = sum(counts); left = 0.0
        for (name, col), v in zip(cats, counts):
            w = 100 * v / n
            if v:
                ax.barh(i, w, left=left, color=col, edgecolor="white", linewidth=1.5, height=0.62)
                ax.text(left + w / 2, i, str(v), ha="center", va="center", fontsize=7,
                        color="#0b0b0b" if col == YELLOW else "white")
                left += w
    ax.set_yticks(range(len(bars)), [b[1] for b in bars]); ax.invert_yaxis(); ax.tick_params(length=0)
    ax.set_xlim(0, 100); ax.set_xlabel("share of investigations (%), compact agent, all runs pooled; numbers = investigations")
    ax.spines["left"].set_visible(False)
    ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=c, label=n) for n, c in cats], loc="upper center", ncol=4,
              bbox_to_anchor=(0.42, 1.24), fontsize=7, handlelength=1.2, columnspacing=1.2)
    save(fig, "fig3_detector_cases")


def fig4():
    c, v, runs = SETS[list(SETS)[0]]
    C = [r for run in runs for r in rows(c, run)]; V = [r for run in runs for r in rows(v, run)]
    per = lambda R, key="agent_label": [np.mean([r[key] == r["label5"] for r in R if r["label5"] == k]) for k in CLASSES]
    fig, ax = plt.subplots(figsize=(6.8, 2.0)); x = np.arange(len(CLASSES)); w = 0.24
    series = [("agent, compact", per(C), BLUE), ("agent, verbose", per(V), ORANGE), ("detector alone", per(C, "detector_pred"), GREY)]
    n_cases = Counter(r["label5"] for r in rows(c, runs[0]))
    for j, (lab, vals, col) in enumerate(series):
        b = ax.bar(x + (j - 1) * w, vals, w - 0.03, color=col, label=lab)
        for xi, val in zip(x + (j - 1) * w, vals):
            ax.text(xi, val + 0.015, f"{val:.2f}", ha="center", va="bottom", fontsize=6.3, color=INK2)
    ax.set_xticks(x, [f"{k}\n({n_cases[k]} cases)" for k in CLASSES]); ax.set_ylim(0, 1.05); ax.tick_params(length=0)
    ax.set_ylabel("accuracy, runs 3-7 pooled"); ax.yaxis.grid(True, color=GRID, lw=0.6); ax.set_axisbelow(True)
    ax.legend(loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.2), fontsize=7.5)
    save(fig, "fig4_per_class")




def fig0_architecture():
    """Architecture of the agent and harness (drawn, no data)."""
    from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
    fig, ax = plt.subplots(figsize=(6.8, 3.7)); ax.set_xlim(0, 100); ax.set_ylim(0, 58); ax.axis("off")
    def box(x, y, w, h, title, body="", fc="#f4f4f4", ec="#9c9c9c"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=0.8", fc=fc, ec=ec, lw=0.8))
        ax.text(x + w / 2, y + h - 1.3, title, ha="center", va="top", fontsize=6.6, color=INK, weight="bold")
        if body:
            ax.text(x + w / 2, y + h - 4.3, body, ha="center", va="top", fontsize=5.5, color=INK2, linespacing=1.3)
    def arrow(x1, y1, x2, y2, both=False):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="<|-|>" if both else "-|>", mutation_scale=7,
                                     lw=0.8, color=INK2, shrinkA=0, shrinkB=0))
    box(0.5, 27, 11, 11, "Case ID", "opaque ID\nno label\nno IP address")
    ax.add_patch(FancyBboxPatch((14, 12), 50, 45, boxstyle="round,pad=0.3,rounding_size=1", fc="white", ec="#c8c8c8", lw=0.8, ls="--"))
    ax.text(15, 56.3, "Phase 1: evidence gathering (tool calls)", fontsize=6.4, color=INK2, va="top")
    box(16, 37, 20, 15, "LLM (local)", "Qwen3-1.7B, 4-bit\nOllama, temperature 0\nchooses tools, arguments\nand follow-up calls", fc="#e3effc", ec=BLUE)
    box(16, 14, 20, 18, "Harness", "executes tools\nassigns call IDs and\nevidence IDs\nbudgets and guards\nlogs everything")
    box(40, 14, 22, 38, "Tools", "")
    for i, (t, d) in enumerate([("inspect_traffic", "16 features vs\nbenign reference"),
                                ("run_intrusion_detector", "Random Forest:\nclass and scores"),
                                ("explain_prediction", "SHAP (TreeExplainer)"),
                                ("retrieve_security_", "BM25, 115 passages from\nATT&CK, CAPEC, Zeek, OWASP")]):
        y = 47.5 - i * 8.2
        ax.text(51, y, t if i < 3 else "retrieve_security_\nknowledge", ha="center", va="top", fontsize=5.4, color=INK, family="monospace", linespacing=1.1)
        ax.text(51, y - (2.4 if i < 3 else 4.6), d, ha="center", va="top", fontsize=5.1, color=INK2, linespacing=1.2)
    arrow(26, 37, 26, 32, both=True); arrow(36, 23, 40, 23, both=True); arrow(11.5, 32.5, 16, 32.5)
    box(14, 1, 50, 8, "trace.jsonl + evidence store", "every LLM call (raw output) and tool call:\ncall ID, arguments, status, duration, result file")
    arrow(26, 14, 26, 9)
    box(68, 44, 31.5, 13, "Phase 2: write assessment", "JSON schema enforced by the\nmodel server; evidence IDs\nlimited to returned evidence", fc="#e3effc", ec=BLUE)
    box(68, 29.5, 31.5, 12, "Structural check", "required tools done, passage\ncited; else reject (max 2)\nor insufficient_evidence")
    box(68, 11, 31.5, 16, "Validator (every claim)", "R IDs resolve   N numbers in evidence\nS SHAP sign   K techniques, passages\nM high/low vs benign range\nC class match\n(v12: findings fed back, max 2 rounds)")
    box(68, 1, 31.5, 8, "Outputs", "assessment.json, report.md,\nvalidation.json")
    arrow(64, 50, 68, 50); arrow(83.75, 44, 83.75, 41.5); arrow(83.75, 29.5, 83.75, 27); arrow(83.75, 11, 83.75, 9)
    save(fig, "fig0_architecture")


if __name__ == "__main__":
    fig0_architecture(); fig1(); fig2(); fig3(); fig4()
    print("figures written to", OUT.relative_to(ROOT))
