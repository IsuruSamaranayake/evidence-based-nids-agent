# Design decisions, alternatives and evidence

Every choice below names the alternatives considered and the evidence that decided it. The same table is Appendix A
of the report ([`report/main.pdf`](../report/main.pdf)). Numbers come from the files named in the last column.

## Data and detector (Part 1)

| Decision | Alternatives | Evidence and reason | Source |
|---|---|---|---|
| One row per Zeek connection | keep the CSV rows | The CSV cross-joins `http.log` x `files.log`: 5,403 connections appear as 124,954 rows (up to 32,400 each), so one session dominated the benign test rows | `data/processed/prep_log.json`, `notes/part1_audit_log.md` |
| Split grouped by connection and identical feature vector | random row split; time-based split | A row split put the same connection in train and test for 8.4% of test rows; the data has no timestamps, so no time split; groups give zero shared connections or vectors | `results/detector/SELECTION_REPORT.md` |
| Remove exact duplicates; cap 40,000 flows per class | keep all rows | 60% of DoS rows were duplicates; the cap keeps training within laptop memory and makes the test set class-balanced (so its FPR describes a balanced mix) | `data/processed/prep_log.json` |
| No IP addresses, source port or connection ID | keep them | Almost all attacks target one victim address, so a model would learn the address instead of behaviour | `src/prepare_data.py` (docstring) |
| No label-derived columns | - | `attack_category`, `attack_type`, `traffic_type` go to a separate scoring file that the detector and the agent never read | `data/processed/labels_SCORING_ONLY.parquet`, QA tests B1-B2 |
| 38 features: 17 Zeek fields, `history` flags, 5 ratios | raw fields only | Ratios describe behaviour independently of volume; `history` flags show the handshake pattern | `src/prepare_data.py` |
| 5 classes (DoS and DDoS merged) | 6 classes | 6-class predictions mapped to 5 give the same macro-F1 (0.912); DoS and DDoS are swapped in 6.4% of flood flows; one flow cannot show how many sources attack | `results/detector/SELECTION_REPORT.md` |
| Random Forest | LightGBM; tuned models | Validation macro-F1 0.912 vs 0.906, FPR 0.147 vs 0.192; seed SD 0.0008; retraining is byte-identical (LightGBM's multi-threaded training was not); no tuning, to keep the test split untouched | `results/detector/SELECTION_REPORT.md`, `notes/part1_audit_log.md` |
| No graph neural network | GNN (e.g. E-GraphSAGE) | Needs the host graph: IP addresses and topology, which were removed to avoid identity shortcuts. Holding out whole hosts already drops macro-F1 to a median of 0.38, so identity cues matter | report Appendix C, `results/detector/split_sensitivity.json` |
| No deep reinforcement learning | DRL classifier | On labelled data DRL reduces to supervised classification with an added reward design: more complexity, no clear benefit | report Appendix C |
| Benign reference: training-split 5-95% percentiles | mean and SD | Robust to heavy-tailed traffic features; fitted on training data only | `data/processed/benign_reference.json` |

## Agent and harness (Parts 2-3)

| Decision | Alternatives | Evidence and reason | Source |
|---|---|---|---|
| Qwen3-1.7B as main model | Qwen3-0.6B, Qwen3-4B, Ministral 3, Mistral 7B | 0.6B made no tool call (failed smoke test); 4B was 2.3x slower and not more correct on set D; Mistral 7B could not be downloaded; 1.7B fits 8 GB GPU memory with room for an 8,192-token context | `notes/part4_results.md`, sections 12, 15 and 16 |
| Ollama | llama.cpp directly, vLLM | Hash-pinned model registry, built-in tool calling and JSON-schema decoding; vLLM targets Linux servers with more GPU memory | report Appendix G |
| Two phases: gather evidence, then write | single ReAct-style loop | The single loop never produced a valid report (three rejected submissions, 1,004 s); two phases gave the first complete investigation | `notes/part2_dev_log.md`, `archive/harness_v1_single_phase.py` |
| JSON schema restricts evidence IDs to returned ones | free text checked afterwards | Free-form output invented IDs; the restriction makes every reference resolvable, so claim support is measured separately | `notes/part2_dev_log.md` (v2) |
| SHAP TreeExplainer | LIME, permutation importance | Exact and additive for trees (base value + contributions = score, verified); LIME samples, so it varies between runs; permutation importance is global | `src/agent/tools.py`, QA test T3 |
| Retrieval is a required tool | the model's own knowledge | Without retrieval the model said Zeek `S0` means an established connection; Zeek defines it as "attempt seen, no reply" | `notes/part2_dev_log.md` |
| BM25 over 115 curated passages | dense embedding search | Small corpus of exact technical terms (S0, REJ, T1046); deterministic; no second model in 8 GB | `knowledge/SOURCES.md`, QA test T4 |
| Topic-based queries built by the tool | free-text queries written by the model | The 1.7B model copied the example query; topic plus observed protocol, service and state is reproducible and logged (`query_used`) | `notes/part2_dev_log.md` (v5) |
| Temperature 0, fixed seed, thinking off | sampling; thinking on | Reproducibility and token budget; outputs still vary on GPU, hence 3 runs per configuration | configs, `notes/part4_results.md` |
| Compact tool output (the efficiency change) | quantisation; caching; smaller model | Models were already 4-bit; each case has unique evidence, so caching does not apply; the smaller model failed. Verbose output was the measured cost | report Section 4 |
| Decision anchored to a confident detector (margin 0.3) | no anchoring; other thresholds | Validation split: detector right on 96.5% of flows with margin at least 0.3 and 48.7% below; second class right in 71% of low-margin errors; then tested on sealed set E | `notes/part4_anchored_plan.md` |
| Output cap 1,024 tokens | larger cap; repetition penalty | 2,048 tested on sealed set F: +0.04, not significant, loops remained. Repetition control not tested | `notes/part4_cap_plan.md`, `results/evaluation/analysis/cap.md` |

## Evaluation (Part 4)

| Decision | Alternatives | Evidence and reason | Source |
|---|---|---|---|
| 3-5 runs, majority vote, exact McNemar and per-case Wilcoxon | single run, unpaired tests | Runs vary even at temperature 0 (label agreement 80% compact, 63% verbose); configurations are paired on the same cases | `notes/part4_evaluation_plan.md` |
| Sealed case sets (C, E, F) | reuse development sets | Removes the chance of tuning on the test cases; SHA-256 recorded before any run | `configs/*_SEALED.json`, `notes/integrity_log.md` |
| CodeCarbon energy | wall power meter | No meter available; GPU measured through NVML, CPU and RAM modelled; boundaries and warm-up documented | `results/evaluation/*/run*/codecarbon/` |
| Rule-based validator plus blind human audits | LLM-as-judge as the main check | Proprietary judges are not allowed; local judges agreed less with the human (kappa 0.36-0.38 over 48 claims) than validator v2 (0.42 overall, 0.73 held out) | `results/qa/five_way_comparison.json` |

## How the agent evolved

| Version | Change | What triggered it / effect |
|---|---|---|
| Single ReAct loop | one loop: tools, then the report | no valid report: three rejected submissions, 1,004 s |
| Two-phase | gather evidence, then write JSON from a compact evidence index | first complete investigation after the next fix |
| v2 | repeated calls blocked; per-tool limits; evidence IDs restricted by the schema | invalid IDs became impossible |
| v3 | class profiles in `inspect_traffic`; "test the prediction against the evidence" step | the agent had only the detector's label to go on |
| v4-v6 | bounded output; topic-based retrieval; tool calls only in phase 1; 1,800 s budget | the model copied the example query; both development cases then complete |
| v7, frozen as v11 | validator check C tightened; reminder to look up the predicted class | the agent cited passages about other classes |
| v12 (sealed set C) | validator findings returned to the agent | unsupported rate lower in 3/3 runs, not per case (p = 0.59), 27-36% more tokens: not adopted |
| v13 (sealed set E) | decision follows a confident detector | 0.82 vs 0.72, p = 0.013; false alarms halved: adopted |
| v13b (sealed set F) | output cap 2,048 instead of 1,024 | 0.87 vs 0.83, p = 0.22; loops remain: not adopted |
