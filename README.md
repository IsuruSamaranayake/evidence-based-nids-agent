# Evidence-traceable local LLM agent for network intrusion investigation

A small open-weights language model (Qwen3-1.7B, run locally on one laptop) investigates single network flows from
the NetsLab-5GORAN-IDD dataset. It calls four tools, and a harness gives every tool result an evidence ID, records
every call in a trace and checks every claim in the final report against that evidence.

The research question is not only "can we build it?" but **does the agent add anything to the detector it uses, is
each of its claims actually supported, and what does a resource-saving change cost?** Every result below comes from
pre-registered, repeated runs, with three case sets sealed before the runs.

**Report:** [`report/main.pdf`](report/main.pdf) (6 pages plus appendices). **Video:** link in the submission.

---

## Contents

1. [Main findings](#main-findings)
2. [How the system works](#how-the-system-works)
3. [Quick start: run one investigation](#quick-start-run-one-investigation)
4. [Results with evidence](#results-with-evidence)
5. [Why each design choice](#why-each-design-choice)
6. [How the results were protected from bias](#how-the-results-were-protected-from-bias)
7. [Strengths and limitations](#strengths-and-limitations)
8. [Repository map](#repository-map)
9. [Data, models, licences and use of AI tools](#data-models-licences-and-use-of-ai-tools)

Full step-by-step reproduction of every number: [`docs/REPRODUCE.md`](docs/REPRODUCE.md).
Every design decision with its alternatives and evidence: [`docs/DESIGN_DECISIONS.md`](docs/DESIGN_DECISIONS.md).

---

## Main findings

| # | Finding | Key evidence |
|---|---|---|
| 1 | The detector is strong on known hosts but weak on unseen ones. | Test macro-F1 0.912 (95% CI 0.908-0.915); host-grouped splits: median 0.38 |
| 2 | Deciding on its own, the agent never beat its detector, and on typical traffic it made it worse. | Set D: detector 0.97, agent 0.79; it fixed 3 of 55 detector errors on set A |
| 3 | Larger or other-family models were more cautious, not more correct. | Set D: Qwen3-4B 0.84, Ministral 3 0.82; 0 of 3 detector errors fixed by any model |
| 4 | Keeping the decision with the detector when it is confident makes the agent safe, but the model then never decides. | Sealed set E: 0.82 vs 0.72, McNemar p = 0.013; false alarms 0.57 to 0.26; 563/563 labels equal the detector's |
| 5 | Compact tool outputs save a quarter of the tokens and energy, at some cost in faithfulness. | Tokens -28% / -24%, energy -24% / -16% (sets A / B); unsupported claims 0.20 to 0.27 |
| 6 | About half of the agent's claims are not supported by the evidence, and our first validator hid this. | Validator v2: 54% of 8,363 stored claims unsupported (v1: 32%); v2 agrees with blind human labels at kappa 0.73 |
| 7 | When evidence was missing, honest abstention came from the harness, not the model. | SHAP tool disabled: 30/30 abstained or incomplete, but only 4/30 first submissions abstained |

**In one sentence:** a small local model can make detector alerts traceable and checkable, but it should explain the
detector's decision, not make it.

---

## How the system works

![Architecture](results/figures/fig0_architecture.png)

The harness, not the model, runs every tool and assigns call IDs and evidence IDs. The model sees only an opaque case
ID: no label and no IP address.

| Tool | What it returns | Code |
|---|---|---|
| `inspect_traffic` | the connection's record, 16 key features with the benign median, 5-95% range and percentile, class profiles | `src/agent/tools.py` |
| `run_intrusion_detector` | Random Forest class and scores for 5 classes | `src/agent/tools.py`, `models/detector_5class_rf.joblib` |
| `explain_prediction` | exact SHAP values (TreeExplainer) for a stated class | `src/agent/tools.py` |
| `retrieve_security_knowledge` | BM25 search over 115 verbatim passages from MITRE ATT&CK, CAPEC, Zeek and OWASP | `src/agent/knowledge.py`, `knowledge/passages.jsonl` |

An investigation has two phases:

```mermaid
flowchart LR
    A[Held-out case ID] --> B[Phase 1: gather evidence<br/>LLM chooses tool calls<br/>harness runs them]
    B --> C[(trace.jsonl<br/>calls/ evidence.json)]
    C --> D[Phase 2: write assessment<br/>JSON schema: only real<br/>evidence IDs allowed]
    D --> E{Structural check<br/>all 4 tools? passage cited?}
    E -- no, max 2 corrections --> D
    E -- yes --> F[Validator v1 and v2<br/>check every claim]
    F --> G[report.md<br/>assessment.json<br/>validation.json]
```

The final agent (v13) adds one rule: if the detector's top-two score margin is at least 0.3, the decision must follow
the detector. This threshold was chosen on the validation split, where the detector was right on 96.5% of flows above
it and on 48.7% below it.

---

## Quick start: run one investigation

Tested on Windows 11 with Python 3.12.4 (the detector pipeline was also reproduced on Linux with Python 3.10). The
trained detector, processed data and knowledge base are included, so no dataset download is needed for this part.

```bash
# 1. Python environment
python -m venv .venv
.venv\Scripts\Activate.ps1            # Windows PowerShell   (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt

# 2. Local model server: install Ollama from https://ollama.com, then
ollama pull qwen3:1.7b                # 1.4 GB, Apache 2.0, ID 8f68893c685c

# 3. Investigate a held-out test connection with the final agent (v13)
python src/investigate.py --config configs/agent_qwen3_1.7b_anchored.json --case C114204
```

The terminal shows each tool call with its call ID, status and result, then the report with evidence IDs and an
OK or FAIL mark per claim, the validation block, the resources used and the folder of saved files. About 35 s on an
RTX 5060 laptop GPU once the model is loaded.

```bash
# 4. Re-check the saved investigation with both validators, or re-run it
python src/investigate.py --validate results/investigations/<investigation_id>
python src/agent/validate_v2.py      results/investigations/<investigation_id>
python src/investigate.py --rerun    results/investigations/<investigation_id>
```

No GPU or Ollama? `python src/investigate.py --config configs/agent_scripted.json --case C114204` runs the same
harness, tools, trace and validator with a fixed tool order instead of the LLM.

Three complete saved investigations, with traces, tool results and both validator results, are in
[`samples/`](samples/README.md).

---

## Results with evidence

### 1. Detector (Part 1)

| | Value | Source |
|---|---|---|
| Test macro-F1 (95% bootstrap CI) | 0.912 (0.908-0.915) | `results/detector/SELECTION_REPORT.md` |
| Accuracy / false-positive rate / attack detection | 0.928 / 13.5% / 95.9% | same |
| Random Forest vs LightGBM (validation macro-F1, FPR) | 0.912 vs 0.906; 0.147 vs 0.192 | same |
| Seed variation (3 seeds) | SD 0.0008 | `results/detector/seed_variation.json` |
| Calibration error (ECE) | 0.013 | `results/detector/trust_checks.json` |
| Without destination port | 0.910 (with: 0.913) | same |
| Near-duplicate vs novel test flows | 0.911 vs 0.829 (1,885 novel flows) | same |
| Unseen source hosts (10 host-grouped splits) | median 0.38 (range 0.19-0.92) | `results/detector/split_sensitivity.json` |
| Rebuilt from the raw CSV on 3 machines | identical data, 100% identical predictions | `results/reproduction_check_*.json` |

![Detector comparison](results/detector/figures/fig1_detector_comparison.png)

Leakage was removed in four audited preparation versions; each fixed a problem found by auditing the previous one:

| Version | Macro-F1 | FPR | Problem found |
|---|---|---|---|
| v1 split by feature vector | 0.926 | 12.9% | same connection in train and test (8.4% of test rows) |
| v2 + connection groups | 0.934 | 8.3% | one benign session supplied 60% of benign test rows |
| v3 one row per connection | 0.912 | 13.4% | file bytes over-counted in an http x files cross-join |
| v4 (final) | 0.912 | 13.5% | none found |

### 2. Does the agent improve the decision? (Part 4)

![Accuracy per run](results/figures/fig1_accuracy_per_run.png)

| Case set | Detector | Agent, free (v11) | Agent, anchored (v13) | Source |
|---|---|---|---|---|
| A, 25 difficult (5 runs) | 0.56 | 0.40-0.56 per run | - | `results/evaluation/analysis/analysis.md` |
| D, 100 typical | 0.97 | 0.79 | 0.92 | `results/evaluation/analysis/setD.md`, `anchored.md` |
| E, 100 typical, **sealed** | 0.86 | 0.72 | **0.82** (p = 0.013) | `results/evaluation/analysis/anchored.md` |
| F, 100 typical, **sealed** | 0.92 | - | 0.83 (v13b with 2,048-token cap: 0.87, p = 0.22) | `results/evaluation/analysis/cap.md` |

What the agent did with the detector's output (all runs on the difficult sets): it mostly repeated the detector's
label, right or wrong.

![Agent and detector decisions](results/figures/fig3_detector_cases.png)

### 3. Baseline vs improved resources (Part 4)

Baseline: verbose tool outputs (35 features, full passages, full JSON). Improved: compact outputs (16 key features,
passages clipped to 70 words, one line per evidence item). Same model, same cases, paired and counterbalanced.

![Resource saving per run](results/figures/fig2_cost_per_run.png)

| Pooled, set A / set B | Prompt tokens | Latency | Energy | Unsupported claims |
|---|---|---|---|---|
| Compact vs verbose | -28% / -24% | -13% / -7% | -24% / -16% | 0.27 vs 0.20 (set A) |

Energy is from CodeCarbon 3.3.3: GPU measured through NVML; CPU and RAM modelled. Per-investigation CSVs are in
`results/evaluation/*/run*/codecarbon/`.

### 4. Are the claims supported? (Parts 3-4)

| Checker | Agreement with blind human labels (Cohen's kappa) | Source |
|---|---|---|
| Validator v1 (used during the runs), 48 claims | 0.22 | `results/qa/five_way_comparison.json` |
| Validator v2, on 16 held-out claims | **0.73** | same file; `notes/part4_results.md`, section 14 |
| Qwen3-4B / Ministral 3 as local judges, 48 claims | 0.38 / 0.36 | `results/qa/five_way_comparison.json` |

Human labels were locked by SHA-256 before any automatic verdict was opened (`results/qa/*_LOCK.json`).
Re-scoring every investigation stored on 16 Dec with v2 found 4,533 of 8,363 claims (54%) unsupported, against 32%
under v1 (`notes/part4_results.md`, section 15; per configuration in `results/evaluation/analysis/v1_v2_unsupported.md`).

### 5. Required tool-failure test

With `explain_prediction` disabled, every investigation ended as insufficient evidence or incomplete (set A 30/30,
set B 10/10, Qwen3-4B 10/10), and none cited SHAP evidence. Source: `results/evaluation/*diagnostic*`.

---

## Why each design choice

Short version below; the full table with evidence is in [`docs/DESIGN_DECISIONS.md`](docs/DESIGN_DECISIONS.md) and
the report's Appendix A.

| Choice | Alternatives considered | Why |
|---|---|---|
| Random Forest detector | LightGBM, tuned models, GNN, deep RL | Best validation macro-F1 and FPR; exact SHAP; retraining gives byte-identical models (LightGBM did not) |
| No GNN | graph neural network | Needs IP addresses and topology, which we removed to avoid identity shortcuts |
| No deep RL | DRL classifier | On labelled data it reduces to supervised learning with an added reward design |
| Split by connection and feature vector | random rows; time-based | Random rows leaked 8.4% of test rows; the data has no timestamps |
| No IP addresses or source port | keep them | Almost all attacks target one victim address: a model would learn the address, not the behaviour |
| Qwen3-1.7B | Qwen3-0.6B, Qwen3-4B, Ministral 3 | 0.6B made no tool call; 4B was 2.3x slower and not more correct; fits 8 GB GPU memory |
| Two-phase harness | single ReAct loop | The single loop never produced a valid report (3 rejected submissions, 1,004 s) |
| Evidence IDs restricted by the JSON schema | free text checked afterwards | Invented IDs become impossible; claim support is then measured separately |
| SHAP TreeExplainer | LIME, permutation importance | Exact and deterministic for trees; LIME varies between runs |
| BM25 retrieval | embedding search | Small corpus of exact terms (S0, REJ, T1046); deterministic; no second model in 8 GB |
| Decision anchored at margin 0.3 | no anchor; other thresholds | Chosen on validation data; tested on sealed set E |
| 3 runs and paired exact tests | single runs | Outputs vary even at temperature 0 |

---

## How the results were protected from bias

- **Plans before runs.** Each experiment's hypotheses, stop rules and analysis script were written in a dated plan in
  [`notes/`](notes/) before it ran; deviations were logged before their results ([`notes/integrity_log.md`](notes/integrity_log.md)).
- **Sealed case sets.** Sets C, E and F were drawn by seeded scripts and their SHA-256 recorded before any agent run.
- **Development on validation data only.** All prompt and harness development used validation-split cases.
- **Frozen code.** File hashes of the harness, tools, validators and configs were re-checked after the v13 runs
  ([`results/qa/check_anchored.md`](results/qa/check_anchored.md)).
- **Blind human labels**, locked by hash before the key was opened; no proprietary model was used as agent, judge or
  labeller.
- **Independent recomputation** of the key analyses by separate scripts from the stored rows and traces.
- **Audits.** Four full audits of the project and their fixes: [`notes/project_audit_16dec.md`](notes/project_audit_16dec.md).

---

## Strengths and limitations

| Strengths | Limitations |
|---|---|
| Every claim is tied to an evidence ID and checked automatically | The agent never improves on its detector's accuracy |
| Pre-registered, paired, repeated runs with sealed sets | The detector is weak on unseen source hosts (median 0.38) |
| The checker itself was measured against blind human labels | One human annotator; case sets of 25-100 give wide intervals |
| Leakage audited four times; results reproduced on 3 machines | v12, v13 and v13b were designed after earlier results (each then tested on a sealed set) |
| Negative results reported as clearly as positive ones | Energy is partly modelled; GPU memory was not measured |
| Fully local and open: laptop GPU, open-weights models only | Web attacks are mostly in payloads that flow features cannot see |

---

## Repository map

```
report/            main.tex, main.pdf, refs.bib, figures/          the paper
src/               all code (run from the project root)
  prepare_data.py, train_detector.py, ...                           Part 1: data and detector
  agent/           harness.py, harness_anchored.py, tools.py,       Parts 2-3: agent, tools, LLM client,
                   llm.py, knowledge.py, report.py,                 report writer and validators
                   validate.py (v1), validate_v2.py (v2)
  investigate.py                                                    run, re-run or validate one investigation
  evaluate_agent.py, evaluate_agent_anchored.py                     Part 4: batch evaluation
  analyze_*.py, make_figures.py                                     analysis and figures
  qa/              run_qa.py (14 tool tests), audits, LLM judges, trace audit, integrity checks
configs/           agent configurations and case sets (*_SEALED.json = sealed before the runs)
data/processed/    prepared features, context, benign reference (labels in a separate scoring file)
models/            detector_5class_rf.joblib (the chosen detector)
knowledge/         115 passages (passages.jsonl), their sources and licences (SOURCES.md), raw downloads
results/
  detector/        detector selection report, trust checks, host-split analysis
  evaluation/      every run: rows.jsonl, investigations with traces, CodeCarbon logs; analysis/ summaries
  qa/              QA report, blind audit sheets, locks and keys, validator agreement, trace audit
  figures/         figures used in the report and this README
  investigations/  investigations started with investigate.py
samples/           3 complete example investigations, explained in samples/README.md
notes/             dated plans, results notes, integrity log, audits, development logs
scripts/windows/   the PowerShell and .cmd launchers that started each experiment (run from the project root)
archive/           earlier code and split versions kept for the audit trail
docs/              REPRODUCE.md (all commands), DESIGN_DECISIONS.md
```

---

## Data, models, licences and use of AI tools

- **Dataset:** NetsLab-5GORAN-IDD, `Network_Dataset.csv`, CC BY 4.0, from
  [Kaggle](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) (SHA-256 `656ff0fe...0420f9`). Cite:
  Civciss et al., *Silent Signals, Loud Threats*, IEEE GLOBECOM 2025. The raw CSV (227 MB) is not included; the
  processed files needed to run the agent are.
- **Models:** Qwen3-1.7B, Qwen3-4B, Qwen3-0.6B (Apache 2.0) and Ministral 3 3B (Apache 2.0), served locally by
  Ollama 0.40.22. Mistral 7B was planned but its download failed, so it was not used.
- **Knowledge sources:** MITRE ATT&CK and CAPEC, Zeek documentation, OWASP; terms in [`knowledge/SOURCES.md`](knowledge/SOURCES.md).
- **Hardware:** Lenovo LOQ laptop, AMD Ryzen 7 250, NVIDIA RTX 5060 Laptop GPU 8 GB, 16 GB RAM, Windows 11.
- **Use of AI tools:** Claude (Anthropic) was used as a coding and writing assistant. No proprietary model was used as
  the agent, as a judge or as an audit labeller; every model under test and every LLM judge is an open-weights model
  run locally, and all human audit labels are the author's.

Author: S.R.M. Isuru Udana Samaranayake, isuruudana30@gmail.com.
