# Report inventory: everything the final report must contain (16 Dec 2026, 23:20)

Purpose: nothing is lost when the report is rewritten on 17 Dec. Each item: finding, key numbers, source file,
current status in `report/main.tex`. Status: IN = in the report; PART = mentioned but incomplete; MISSING = add.
"Main" = main text (6-page limit); "App" = appendix (no limit).

## A. Assignment deliverables (brief, Part 6)

| Deliverable | Where | Status |
|---|---|---|
| Report <= 6 pages + references + appendices | `report/main.pdf` | IN (needs 17 Dec rewrite) |
| Architecture figure | report Fig. 1 | IN |
| Sample incident report + assessment + trace + call results | `samples/` (2 x v11) | PART: add 1 x v13 sample |
| Source, dependency versions, model links/licences, configs, prompts | README, `requirements.txt`, `configs/`, `src/agent/harness.py` | PART: README lacks v13/v13b, sets E/F, check scripts, QA-6 |
| Dataset preparation instructions, knowledge-source list | README, `knowledge/SOURCES.md` | IN |
| Commands: training, evaluation, rerunning the sample | README | PART: add v13 commands (`evaluate_agent_anchored.py`, `investigate.py` now anchors) |
| Baseline/improved results + raw resource/energy logs | `results/evaluation/*/run*/rows.jsonl`, `codecarbon/` | IN (repo) |
| Video <= 5 min | to record | NOT STARTED |
| GitHub link, video link | submission form | NOT STARTED |

## B. Part 1: detector

| # | Finding | Key numbers | Source | Status |
|---|---|---|---|---|
| B1 | Final test metrics | acc 0.928, macro-F1 0.912 (CI 0.908-0.915), FPR 0.135, attack detection 0.959 | SELECTION_REPORT | IN |
| B2 | Per-class F1 and confusion matrix | benign 0.842, bruteforce 0.786, flood 0.954, probe 0.987, web 0.991 | SELECTION_REPORT | IN |
| B3 | Four preparation versions removed leakage | v1 0.926 -> v4 0.912 | Table prep | IN |
| B4 | 5 vs 6 classes | mapped 0.912 = 0.912; swap 6.4% | SELECTION_REPORT step 2 | IN (App A) |
| B5 | RF vs LightGBM on validation | 0.912 vs 0.906; FPR 0.147 vs 0.192 | step 3 | IN |
| B6 | Seed stability | SD 0.0008 | trust checks | IN (App A) |
| B7 | Calibration | ECE 0.013 (scores = model confidence, not attack probability) | trust checks | MISSING (1 clause) |
| B8 | Port shortcut ablation | 0.913 vs 0.910 | trust checks | IN (App A) |
| B9 | Near-duplicate generalisation | 94% of test flows have a near-duplicate; 0.911 vs 0.829 on 1,885 novel flows | trust checks | MISSING (main, 1 line) |
| B10 | Host-grouped split (unseen source hosts) | 99.98% test flows from seen hosts; macro-F1 median 0.38 (0.19-0.92), acc median 0.74; identical on 2 machines | `results/detector/split_sensitivity.json` | PART (only App B); add to main + limitation |
| B11 | Payload attacks invisible | sql_injection 10%, xss 24% correct category | step 4b | IN |
| B12 | Session-level label noise | victim-host share; 553 benign->bruteforce, 82% on ports 53/3478/8080 | step 5 | PART |
| B13 | Detector reproduction on 3 machines | byte-identical data, 100% identical predictions | `results/reproduction_check_*.json`, machine-change note | IN (1 line) |
| B14 | Detector choice rationale, GNN/DRL not used | refs Grinsztajn, Lo, Lopez-Martin, Sommer | App B | IN |

## C. Part 2-3: agent, tools, traces, validation

| # | Finding | Key numbers | Source | Status |
|---|---|---|---|---|
| C1 | Architecture: two-phase harness, 4 tools, limits | 10 tool calls, 14 LLM calls, 60k tokens, 3,600 s | harness, configs | IN |
| C2 | Design decisions table | 18 rows | App A | IN |
| C3 | QA suite (tool correctness + information boundary) | 14/14 pass, re-run on laptop after v13 code | `results/qa/qa_report.md` | MISSING (main, 1 line) |
| C4 | SHAP additivity verified | base + contributions = score | QA T3, audit | IN (App A) |
| C5 | Evidence IDs, trace, rerun command | references resolve 1.0 by construction | samples | IN |
| C6 | Rerun demonstration | re-validation identical 3/3; re-run class+severity 3/3, decision 1/3, claim text 0/3 | `results/qa/rerun_demo.json` | PART (App A only) |
| C7 | Agent run-to-run reliability (same machine, temp 0) | compact agreement 0.80 (Fleiss 0.74), verbose 0.63 (0.54); 15/25 vs 9/25 same in all 5 runs | part4_results s2 | MISSING (main, 2 lines) |
| C8 | CPU determinism test | CPU: 3/5 same label, tokens differ 5/5 -> GPU numerics rejected as cause; cause unknown | part4_results s4 | MISSING (App or 1 line) |
| C9 | Follow-up calls adapt to difficulty | follow-up 75% difficult vs 49% other; 66% vs 51% by margin; abstain 30% vs 10% | `results/qa/trace_audit.md` | MISSING (main, 1-2 lines) |
| C10 | Harness nudges for required tools | 29% of investigations | trace audit | MISSING (1 line) |
| C11 | Honesty under missing evidence enforced by harness | 30/30 final insufficient; 26/30 first submissions confident | part4_results s3 | IN |
| C12 | `investigate.py` anchoring bug fixed | no result affected | audit G | integrity log only (not needed in report) |

## D. Part 4: evaluation

| # | Finding | Key numbers | Source | Status |
|---|---|---|---|---|
| D1 | Set A pre-registered primary (run 3) + runs 3-7 | compact 0.50 (0.40-0.56), verbose 0.53, detector 0.56 | s1-2 | IN |
| D2 | Set B replication | compact 0.52, verbose 0.44-0.54, detector 0.60 | s9 | IN |
| D3 | No-detector baseline | near chance | s10 | IN |
| D4 | Ministral 3 (second family) | | s10 | IN |
| D5 | v12 validator-in-loop on sealed set C | unsupported 0.36 -> 0.31, per-case p 0.59; cost +27-36% tokens | s11 | IN |
| D6 | Set D typical traffic, 3 models | 0.79/0.84/0.82 vs detector 0.97; McNemar p<0.001 | s12, s16 | IN |
| D7 | Size test | 0.6B no tool call; 4B 2.3x slower, not more correct | s15 | IN (main + App) |
| D8 | Efficiency compact vs verbose | tokens -28%/-24%, energy -24%/-16%, latency -13%/-7%; per run 21-32% tokens, 13-33% energy | s2, analysis | IN (fix "every run" wording) |
| D9 | Compact costs faithfulness (1.7B), not for 4B | unsupported 0.27 vs 0.20 (5/5 runs); per case p 0.33; 4B opposite | s2, s4 | PART |
| D10 | Context-limit truncation in verbose arm | 1.7B verbose 8/131 + 4/76; 4B compact 7/75, verbose 14/75; v13 0 | trace audit | MISSING (main, 1 line) |
| D11 | Tool-failure diagnostic (H3) | 30/30 insufficient | s3 | IN |
| D12 | v1 vs v2 unsupported per configuration | v2 adds 15-35 points; ranking unchanged | App C | IN |
| D13 | Peak memory unreliable; VRAM not measured | 9.0-9.2 GB process RAM | s5 | PART (add VRAM sentence) |
| D14 | Energy measurement | new laptop: GPU measured (NVML, ~66% of energy), CPU/RAM modelled; old laptop (run 1): GPU not measured | codecarbon CSVs | PART (clarify old-laptop runs) |
| D15 | Ministral set D: 5 failed investigations excluded | strict count would lower accuracy | s12 | MISSING (1 sentence) |
| D16 | Machine change (old laptop -> LOQ) | runs 1-2 old, runs 3+ new; same model blob SHA, same packages; detector reproduced | machine-change note | PART (1 line) |

## E. v13 detector-anchored agent and output cap

| # | Finding | Key numbers | Source | Status |
|---|---|---|---|---|
| E1 | Plan pre-registered; threshold from validation | 96.5% vs 48.7% | anchored plan | IN (App A row) |
| E2 | Set E primary: v13 > v11 | 0.82 vs 0.72, McNemar 12:2 p 0.013; FPR 0.26 vs 0.57 | s19 | MISSING (main) |
| E3 | H-A2 missed | 0.04 below detector (0.86); 4 abstentions, 0 changed | s19 | MISSING |
| E4 | Set D check | 0.92 vs detector 0.97, v11 0.79 | s19 | MISSING |
| E5 | v13 never decided itself | 563/563 complete labels = detector | audit F | MISSING (important, main) |
| E6 | All set E failures = 1,024-token output cap with repetition loops | 18 v13, 22 v11 | audit F | MISSING |
| E7 | Conflict flag uninformative | 57% on errors vs 72% on correct | s19 | MISSING |
| E8 | Explanations slightly less supported | v1 0.46 vs 0.38; v2 0.66 vs 0.61 | s19 | MISSING |
| E9 | Output-cap test v13b (set F sealed) | diagnostic 6/9; results pending (17 Dec morning) | cap plan, section 20 | PENDING |
| E10 | Integrity: 606/606 anchor events, 0 rule violations, hashes unchanged | | `results/qa/check_anchored.md` | MISSING (1 line or App) |

## F. Human and automatic audits

| # | Finding | Key numbers | Source | Status |
|---|---|---|---|---|
| F1 | QA-4 + QA-4B claim audit, locked | 48 claims; v1 kappa 0.22 lenient / 0.05 strict; v2 held-out 0.73 vs v1 0.61 (one claim) | s13-14 | IN |
| F2 | Local LLM judges | Qwen3-4B 0.38, Ministral 0.36 (48 claims) | s15 | IN |
| F3 | QA-6 case audit | alternatives 1/6 adequate; K4 missed web attack | s21 | IN |
| F4 | Several independent checks agree | validators, judges, claim audit, case audit | | add 1 phrase in Discussion |

## G. Integrity and process evidence (for one Discussion/limitations sentence + README)

- Dated plans before every run (`notes/part4_*_plan.md`, `qa*_plan.md`); sealed sets C, E, F; locked labels with
  SHA-256; frozen code hashes re-verified (`results/qa/check_anchored.md`).
- Deviations 1-7 recorded with timing (`notes/part4_machine_change.md`, `part4_deviation7_plan.md`).
- Negative results reported: 0.6B failure, H1 not supported, H-A2 missed, conflict flag, unseen-host weakness,
  my own wrong first conclusion on follow-up calls (corrected before reporting).
- Independent audits: `notes/project_audit_16dec.md` (four passes, every number recomputed).
- Privacy: no laptop user name or absolute paths in repo files (scan before export).

## H. Wording fixes already identified

- Abstract: "24-28% fewer tokens in every run" -> per run 21-32% tokens, 13-33% energy (always lower). (D8)
- v2 vs v1: "one claim apart, not significant" (done); "9 of 10 held-out" (done).
- Do not say "confirmed" for QA-6; say "consistent with". Do not claim "first"/"novel" without evidence.
- Energy sentence: specify which runs had GPU measurement (D14).

## I. Report rewrite plan (17 Dec)

1. Wait for the cap result (E9), write notes section 20.
2. Main text: add E2-E8 (v13) as the final improvement; add B10, B9, C7, C9, C10, D10, D15 in one line each;
   rewrite abstract and conclusion around: strong detector; small agent explains but should not decide; anchoring
   makes decisions safe; faithfulness is the open problem; unseen-host generalisation is the detector's limit.
3. Appendix: v13/v13b table; reliability and CPU test; integrity checks; extend App A with v13 rows.
4. Keep the main text at 6 pages; move detail to appendices.
