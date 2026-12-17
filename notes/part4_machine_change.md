# Part 4: Deviation 2, change of machine (written 13 Dec 2026 ~21:20, BEFORE run 3 starts)

Kept as a separate file so that the copy of `part4_evaluation_plan.md` from the old laptop (which contains the
"Addendum to Deviation 1" with the machine-change rule, written 10:50) can be restored without conflicts.

## Why
- The old laptop (Intel i5-1135G7, NVIDIA MX330 2 GB, 7.7 GB RAM) showed display artefacts, a worn battery
  (30% of design capacity) and, in run 1, machine-speed drift with infrastructure timeouts.
- Run 2 (paired, ABBA, old laptop) started 13 Dec 10:49 and stopped before completion when the old laptop became
  unresponsive in the evening. Its recorded cases stay on the old laptop's disk until copied; they are reported as an
  incomplete run on the old machine. (How many pairs were completed is recorded when the files are copied.)
- As fixed before run 2 started (Addendum to Deviation 1): the machine is never mixed within a run; the paired
  evaluation is repeated in full on the new machine as run 3, and the first run that completes all 25 pairs is
  primary. Run 3 is therefore the primary run if it completes. Runs 1 and 2 are reported in full, nothing dropped.

## New machine (run 3)
- Laptop: Lenovo LOQ 15AHP11, AMD Ryzen 7 250 (8 cores / 16 threads), NVIDIA GeForce RTX 5060 Laptop GPU 8 GB GDDR7.
- GPU driver: NVIDIA Studio 621.47 (CUDA UMD 13.5). GPU power limit during the runs: 115 W (Lenovo Performance mode;
  `nvidia-smi -q -d POWER`: current power limit 115.00 W, max 115.00 W). Charger connected.
- Operating conditions: laptop kept idle during measurements (no browser, video or other workload), Performance mode
  unchanged for the whole run, driver not updated during the run.
- Python 3.12.4 in a fresh virtual environment from `requirements.txt`; verified versions identical to the old laptop:
  scikit-learn 1.5.2, shap 0.46.0, codecarbon 3.3.3, psutil 7.2.2.
- Ollama 0.40.22 (same version as the old laptop).

## Evidence that the setup is identical apart from the hardware
- Model: copied model files (not re-downloaded). `ollama list`: qwen3:1.7b, ID 8f68893c685c. SHA-256 of the weights
  blob = 3D0B790534FE4B79525FC3692950408DCA41171676ED7E21DB57AF5C65EF6AB6, equal to its content-addressed file name
  (no corruption in transfer) and equal to the SHA-256 of the project's copy `models/llm/qwen3-1.7b-q4_K_M.gguf`
  (the file used since development). The trace of the smoke test records model_digest 8f68893c685c3ddf...0e7.
- Part 1: `src/verify_reproduction.py` PASS on the new laptop (features, labels, context and benign reference
  identical, max difference 0; detector test predictions 100.0000% identical; macro-F1 0.9119, FPR 0.1350 as reported;
  43.1 s). Part 1 is now reproduced on three machines (Linux VM, old Windows laptop, new Windows laptop).
- QA suite `src/qa/run_qa.py`: 14/14 pass on the new laptop (T1-T7 tool correctness, B1-B5 information boundary;
  B4 chi-square p = 0.514, identical to before).
- Code: unchanged agent, harness, tools, validator and configs. Changes to the evaluation driver for run 3 only:
  `run_eval_v2.ps1` gained a `-Run` parameter (default 3) so that all run-3 output goes to `run3/`; `evaluate_agent.py`
  records the GPU name/driver (`environment.gpu`), stores the config path relative to the project, and suppresses a
  CodeCarbon deprecation warning whose text contained the absolute project path. Tested with the scripted policy
  (paired ABBA order, session limit and resume, diagnostic mode, per-case energy) before use.

## Smoke test on the new laptop (development case, not an evaluation case)
- `python src/investigate.py --config configs/agent_qwen3_1.7b.json --case C123460` (validation split):
  complete, decision attack / bruteforce (the same decision as on the old laptop in development: detector anchoring),
  claims supported 1/5, 17/17 references resolve, 4/4 required tools.
- 111 s in total (old laptop: ~536 s). The first model call took 80.3 s because the model was loaded from disk into
  GPU memory after a restart (cold start); later calls 2.3-7.8 s. Ollama placement: 2,244 MB, 100% in GPU memory
  (old laptop: ~25% GPU). In run 3 a tiny warm-up request (not scored) loads the model before the first measured
  investigation, as in run 2.

## Consequences for interpretation
- Latency, energy and memory of run 3 are specific to the new hardware and are not compared numerically with runs 1-2;
  the compact-vs-verbose comparison (H2) is within run 3 (same machine, ABBA order).
- Decisions may differ from runs 1-2 for reasons of hardware numerics (full GPU vs mostly CPU) even with temperature 0
  and a fixed seed; cross-run agreement is reported descriptively.

## Deviation 3: repeat of the paired run on the same machine (run 4)

Timeline (stated exactly, because it matters for how much weight the check can carry):
- 21:22 (13 Dec): proposed to the user, while run 3 had recorded 3 investigations and no summary existed.
- 21:49: run 3 paired part finished and its summary was printed (so the run-3 results were visible).
- ~21:52: the user agreed; this section was written then, before run 4 started.

Purpose: measure run-to-run reliability of the agent on identical inputs, same machine, same software, same settings
(temperature 0, seed 42, same ABBA order). This replaces the planned 5-case repeat (and the run-1 vs run-2 comparison
of Deviation 1, which became impossible after the machine change). The run-3 results cannot steer this check: its
question is only whether the same inputs give the same outputs.

Procedure: `run_eval_v2.ps1 -Pairs 25 -Run 4`, run once (paired part only; no diagnostic repeat), immediately after
the run-3 diagnostic, laptop idle, same power mode (115 W), same driver, model, packages and code.

Analysis rules (fixed now):
- Primary: per configuration, the share of the 25 cases where run 3 and run 4 give the same final agent label
  (benign / class / abstain), with Cohen's kappa; also the share with the same decision and status.
- Secondary: identical tool-call sequence; identical assessment text; mean absolute difference of tokens and latency.
- Run 3 stays the primary run for H1-H3. Run 4 is never pooled with run 3 and never replaces it. If run 4 differs,
  the H1/H2 conclusions are reported with that variability; if it is identical, determinism is reported for this
  machine only.

## Deviation 4: three more repeats (runs 5-7), decided AFTER seeing run-3 vs run-4 variability

Written 13 Dec ~22:35, after run 4 finished and before runs 5-7 start.

What was observed (from the progress lines; to be recomputed from rows.jsonl by the analysis script):
- Same final agent label in run 3 and run 4: improved (compact) about 20/25, baseline (verbose) about 13/25, although
  machine, model files, software, settings, inputs, temperature (0) and seed (42) were identical.
- Accuracy changed between the runs (improved 0.40 -> 0.56; baseline 0.36 -> 0.60); the sign of the
  compact-vs-verbose accuracy difference reversed. Token, latency and energy differences kept their direction.
- Likely cause (not tested): GPU inference is not bit-for-bit deterministic (order of parallel floating-point
  operations), so near-tied next-token choices can flip at temperature 0 and the investigation then diverges.

Decision: with two runs the variability is shown but not quantified, so three more identical repeats are added
(runs 5, 6, 7; same command, same order, paired part only, laptop idle, same settings). This decision was made because
of the observed variability, not because of which configuration looked better, and no run is dropped.

Analysis rules (fixed now):
- The pre-registered primary analysis stays run 3 (H1-H3 exactly as planned) and is reported as such.
- Robustness analysis, clearly labelled as added after Deviation 3: for runs 3-7 (five runs), every metric
  (accuracy, macro-F1, FPR, abstention, incomplete rate, unsupported-claim rate, tokens, latency, energy) is reported
  per run and as mean, SD and min-max across runs, per configuration; H2 differences (compact - verbose) per run.
- Reliability: per configuration, pairwise agreement of final labels across the five runs (mean pairwise agreement,
  Fleiss' kappa) and the number of cases with the same label in all five runs.
- Conclusions about accuracy differences between configurations, or between agent and detector, are stated only if
  their direction holds in every run (or most runs, stated as such); otherwise they are reported as within run-to-run
  variability.
- The observation that compact looked more stable than verbose (run 3 vs run 4) is exploratory (seen before this
  plan); runs 5-7 test whether it persists, and it is reported as exploratory either way.

## Deviation 5: exploratory extensions, overnight 14 Dec (written ~00:45, before any of them runs)

Decided after the run-3..7 results were seen; all parts below are EXPLORATORY and reported as such. Nothing here
changes the pre-registered primary analysis (run 3) or the Deviation 3/4 robustness analysis of runs 3-7.
Script: `run_overnight_v3.ps1` (one unattended session on the new laptop, same settings as runs 3-7: Performance
mode 115 W, driver 621.47, Ollama 0.40.22, laptop idle). Log: `results/evaluation/overnight_v3_log.txt`.

Stages, in this order (most valuable first; later stages may finish after the morning):
1. qwen3:4b smoke test on the development case C123460 (not scored).
2. qwen3:4b paired run 1 (compact vs verbose, ABBA, 25 cases): configs `agent_qwen3_4b_compact.json` and
   `agent_qwen3_4b_verbose.json`, identical to the 1.7B configs except model (qwen3:4b, ID 359d7dd4bcda) and name.
3. qwen3:1.7b diagnostic repeats, runs 4 and 5 (explain_prediction disabled, first 10 cases): is the H3 result
   (10/10 insufficient evidence in run 3) stable across runs?
4. qwen3:4b paired runs 2 and 3.
5. qwen3:4b diagnostic run 1.
6. Determinism test: qwen3:1.7b improved config forced onto the CPU (`agent_qwen3_1.7b_cpu.json`, num_gpu 0, else
   identical), first 5 evaluation cases, two runs. Placed last so that the CPU load cannot affect any GPU stage.

Questions and analysis rules (fixed now):
- 4B: do the 1.7B findings hold for a larger model of the same family? (a) agent vs detector (anchoring, H1);
  (b) compact vs verbose: tokens, latency, energy, unsupported-claim rate, per run and across the 3 runs (same
  direction in every run?); (c) run-to-run agreement of final labels (3 runs). Reported descriptively; 3 runs only.
- 1.7B diagnostic repeats: share of investigations ending as insufficient_evidence/incomplete in each of runs 3-5;
  any SHAP citation; first vs final decision.
- CPU determinism: if both CPU runs give identical final labels AND identical assessment text on all 5 cases while
  GPU runs 3-7 differ on some of them, this supports (does not prove) GPU numerical non-determinism as the cause of
  run-to-run differences; if the CPU runs also differ, that explanation is rejected and the cause is reported as
  unknown. A second candidate mechanism (Ollama prompt-cache reuse changing how the prompt is evaluated) is not
  separated by this test and is stated as such.
- Latency/energy of the CPU test are not compared with GPU runs (different purpose).

## Deviation 6: replication of the frozen v11 agent on NEW unseen cases (written 14 Dec ~05:55, before the run)

- Two new case sets were drawn from the TEST split with exactly the design of `src/select_eval_cases.py`
  (`src/select_eval_cases_new_sets.py`, seeds 43 and 44), excluding the 25 evaluation cases, C020832, C123460 and the
  development cases. Set B: detector correct on 15/25; set C: 14/25 (the original set: 14/25). Only these aggregate
  counts were looked at.
- Set B (`configs/eval_cases_setB.json`) is run now with the FROZEN v11 agent (`run_setB.ps1`): three paired runs
  (compact vs verbose, ABBA) and one diagnostic run (explain_prediction disabled, first 10 cases). Results are written
  under the tags `agent_qwen3_1.7b__setB`, `agent_qwen3_1.7b_verbose__setB` and `..._setB_diagnostic...`.
- Set C (`configs/eval_cases_setC_SEALED.json`) is SEALED: it will be used only to compare a later agent version
  (v12, validator in the loop, to be developed on validation cases only) against v11, and is not run before v12 is
  frozen. If v12 is not ready in time, set C stays unused and this is stated.
- Purpose and rules for set B (exploratory replication): do the main findings hold on unseen cases? Same metrics as
  runs 3-7; per run and across the 3 runs; directions compared with the original set (efficiency of compact,
  unsupported-claim difference, agent vs detector, run-to-run agreement, diagnostic abstention). Reported in full
  whichever way they come out; never pooled with the original 25 cases in the pre-registered analysis.

### Set B, attempt 1 aborted (written 14 Dec ~06:55)
- The first set-B session (label `setB`, started 05:52) ran with qwen3:1.7b on the CPU: the CPU-only runner loaded by
  the determinism test (num_gpu 0) was still loaded in Ollama and was reused (probe ~10.5 s instead of ~3 s;
  investigations 130-460 s). It was also interrupted at 06:44 by the charger check (charger briefly disconnected).
  Its 13 recorded investigations (`*__setB/run1`) are kept as a record and EXCLUDED from analysis (different
  hardware placement), as are the few rows of its run 3.
- Attempt 2 (label `setB2`): same cases, configs and procedure; the script first unloads all models (`ollama stop`)
  so the model is loaded fresh with default (GPU) placement; placement is verified from the traces
  (runtime_placement.gpu_share) before analysis.
