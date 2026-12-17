# Full reproduction guide

This guide lists every command behind every number in the report, in the order they were run. For a first look,
the [quick start in the README](../README.md#quick-start-run-one-investigation) runs one investigation in a few
minutes.

Conventions:
- Run every command from the repository root.
- The Windows launchers that started the long experiments (`run_*.ps1` and `start_*.cmd`) are in `scripts/windows/`.
  They switch to the repository root themselves. They activate a virtual environment at `C:\venvs\nids`; change that
  line for another machine.
- `python src/train_detector.py` defaults to LightGBM: always pass `--model rf` for the chosen detector.
- Plans and results notes are in `notes/`; the decision and deviation log is `notes/integrity_log.md`.
- On Windows, clone into a short folder (for example `C:\nids`): the longest stored trace path is 172 characters,
  and Windows limits full paths to 260 unless long paths are enabled (`git config --global core.longpaths true`).

## Setup

Python 3.10 or newer (the runs used 3.12.4). From the repository root:

```
python -m venv .venv
.venv\Scripts\activate          # Windows (PowerShell: .venv\Scripts\Activate.ps1)
source .venv/bin/activate       # Linux / macOS
pip install -r requirements.txt
```

Dataset: download `Network_Dataset.csv` from https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd
(licence CC BY 4.0) and place it at `data/raw/Network_Dataset.csv`.
Expected SHA-256: `656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9`.

## Part 1: data preparation and detector

The processed data and the chosen detector (`models/detector_5class_rf.joblib`) are included, so steps 1-6 are
needed only to rebuild them. Run in this order (times measured on an Intel i5-1135G7, 4 cores):

| Step | Command | Time | Output |
|---|---|---|---|
| 1. Prepare data | `python src/prepare_data.py --csv data/raw/Network_Dataset.csv --out data/processed` | ~90 s | `data/processed/` |
| 2. Exploratory analysis | `python src/eda_report.py --csv data/raw/Network_Dataset.csv` | ~60 s | `results/eda/` |
| 3. Train detectors | `python src/train_detector.py --scheme 5 --model rf` (also `--scheme 6`, `--model lgbm`, `--victim-scoped`) | 15-60 s each | `models/`, `results/detector/<run>/` |
| 4. Seed variation | `python src/seed_variation.py` | ~100 s | `results/detector/seed_variation.json` |
| 5. Selection report | `python src/detector_selection_report.py` | ~90 s | `results/detector/SELECTION_REPORT.md`, figures |
| 6. Verify reproduction | `python src/verify_reproduction.py` | ~2-3 min | `results/reproduction_check_<os>.json` |
| 7. Audit: rebuild earlier split versions | `python src/audit/verify_history_claims.py` | ~2 min | `results/audit_history_claims.json` |

Run step 7 before step 5 so the report's preparation-history table can read its numbers.

The full set of detector runs used in the report:

```
python src/train_detector.py --scheme 5 --model rf
python src/train_detector.py --scheme 6 --model rf
python src/train_detector.py --scheme 5 --model lgbm
python src/train_detector.py --scheme 6 --model lgbm
python src/train_detector.py --scheme 5 --model rf --victim-scoped
```

## Where to read the results

- `results/eda/EDA_REPORT.md`: class distribution, sub-types, missing values, data dictionary, feature profiles
- `results/detector/SELECTION_REPORT.md`: preparation history, model comparison, DoS/DDoS merge, trust checks, limitations
- `notes/part1_audit_log.md`: what each audit found and how it was fixed
- `notes/part1_dataset_provenance.md`: dataset source, licence, citation, testbed

All steps are deterministic: a clean rebuild reproduces every model file byte-for-byte (see `notes/part1_audit_log.md`, Audit 5).

Chosen detector: Random Forest, 5 classes (benign, bruteforce, flood = dos + ddos, probe, web), official labels.

## Part 2-3: the agent (local open model, four tools, traces, validation)

Model server: [Ollama](https://ollama.com) (tested with 0.40.22). Models used (all open weights, run locally):

| Model | Pull command | Licence | Use |
|---|---|---|---|
| Qwen3-1.7B, Q4_K_M (Ollama ID 8f68893c685c) | `ollama pull qwen3:1.7b` | Apache 2.0 | main agent (v11, v12, v13 anchored, v13b) |
| Qwen3-4B, Q4_K_M (Ollama ID 359d7dd4bcda) | `ollama pull qwen3:4b` | Apache 2.0 | exploratory, larger model |
| Ministral 3 3B (Mistral AI, Dec 2025) | `ollama pull ministral-3:3b` | Apache 2.0 | cross-family check (Deviation 7); local LLM judge |
| Qwen3-0.6B, Q4_K_M | `ollama pull qwen3:0.6b` | Apache 2.0 | size test: failed the smoke test (no tool call), not evaluated further |

Model pages: https://ollama.com/library/qwen3 and https://ollama.com/library/ministral-3 (weights also on Hugging Face:
https://huggingface.co/Qwen). Mistral 7B was planned (`configs/agent_mistral_7b_*.json`) but its download failed, so it
was not used. Qwen3-4B and Ministral 3 also served as local LLM judges in the validator audit (`src/qa/llm_judge.py`).

Prompts and settings: the agent's system and writing prompts are in `src/agent/harness.py` (`SYSTEM_PROMPT`,
`WRITE_PROMPT` and the no-detector variants); tool descriptions and schemas in `src/agent/tools.py` (`SCHEMAS`);
generation settings (temperature 0, seed 42, context 8192, thinking off) and limits (10 tool calls, 14 LLM calls, 60k
tokens, 3600 s, per-tool caps, 2 corrections) in `configs/*.json`.

Weight-file SHA-256 values are written to the run logs in `results/evaluation/*_log.txt`.

Knowledge collection (115 passages from MITRE ATT&CK, MITRE CAPEC, Zeek, OWASP; sources and licences in
`knowledge/SOURCES.md`): `python src/build_knowledge.py` (`--offline` rebuilds from `knowledge/raw/`).
Class profiles for the traffic tool (training labels only): `python src/build_class_profiles.py`.

Run one investigation and watch the tools execute (call IDs, evidence IDs, decision, validation):

```
python src/investigate.py --config configs/agent_qwen3_1.7b_anchored.json --case C114204   # final agent (v13)
python src/investigate.py --config configs/agent_qwen3_1.7b.json --case C123460            # v11, no anchoring
python src/investigate.py --rerun results/investigations/<investigation_id>      # same case and config, new run
python src/investigate.py --validate results/investigations/<investigation_id>   # re-check a saved run (validator v1)
python src/agent/validate_v2.py results/investigations/<investigation_id>        # stricter validator v2
```

Each investigation folder contains `trace.jsonl` (every LLM and tool call with call ID, arguments, status, duration
and result file), `calls/` (full tool results), `evidence.json`, `assessment.json`, `report.md` and
`validation.json`. The [`samples/`](../samples/README.md) folder holds three investigations with their traces, call results and both validator results:
an attack and an insufficient-evidence case from v11, and an attack from the final v13 agent on the sealed set E
(see `samples/README.md`). To re-check a sample: `python src/investigate.py --validate samples/<folder>`.

Configurations (`configs/`): `agent_qwen3_1.7b_anchored.json` (v13, final agent: compact tool outputs plus the
detector anchor), `agent_qwen3_1.7b_anchored_cap2048.json` (v13b: as v13, but with a 2,048-token output cap),
`agent_qwen3_1.7b.json` (v11, improved: compact tool outputs), `agent_qwen3_1.7b_verbose.json`
(baseline: verbose tool outputs), `agent_qwen3_1.7b_v12.json` (validator in the loop), `*_nodet.json` (no-detector
baseline), `agent_ministral3_3b_compact.json`, `agent_mistral_7b_compact.json`; `agent_scripted.json` runs the harness
without an LLM (fixed tool order, decision = detector) for tests.

Quality checks of tools, validator and information boundary: `python src/qa/run_qa.py` (exit code 0 = all pass).

## Part 4: evaluation

Plans written before the runs (all in `notes/`): `notes/part4_evaluation_plan.md` (H1-H3), `notes/part4_machine_change.md`
(Deviations 2-6), `notes/part4_deviation7_plan.md`, `notes/v12_plan.md`, `notes/qa4b_plan.md`, `notes/qa5_plan.md`.

```
# paired, counterbalanced (ABBA) run of improved vs baseline on the 25 evaluation cases
python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --paired-config configs/agent_qwen3_1.7b_verbose.json --run 3
# tool-failure diagnostic (explain_prediction disabled, first 10 cases)
python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --fail-tool explain_prediction --label diagnostic --limit 10 --run 3
# replication on unseen set B / sealed set C
python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --paired-config configs/agent_qwen3_1.7b_verbose.json --cases configs/eval_cases_setB.json --label setB2 --run 1
python src/evaluate_agent.py --config configs/agent_qwen3_1.7b.json --paired-config configs/agent_qwen3_1.7b_v12.json --cases configs/eval_cases_setC_SEALED.json --label setC --run 1
# analysis and figures (read only results/evaluation/*/rows.jsonl and traces)
python src/analyze_runs.py        # -> results/evaluation/analysis/analysis.json, analysis.md
python src/make_figures.py        # -> results/figures/
```

Every row of `results/evaluation/<config>/run<N>/rows.jsonl` holds the decision, validation counts, tokens, latency,
energy (CodeCarbon 3.3.3: GPU measured via NVML, CPU and RAM modelled; per-investigation CSVs in `codecarbon/`),
peak memory, a machine-speed probe and the power state. Windows launchers used for the runs (in `scripts/windows/`): `run_eval_v2.ps1`,
`run_overnight_v3.ps1`, `run_setB.ps1`, `run_deviation7.ps1` (started by `start_deviation7.cmd`), `run_setD.ps1`,
`run_overnight_chain.ps1`, `run_fixes_16dec.ps1`.

Blind human audits: `python src/qa/make_claim_audit_B.py` / `make_claim_audit_C.py` create the sheets in
`results/qa/` (do not open the `*_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json` files before labelling);
`python src/qa/validator_agreement.py`, `claim_audit_B_analysis.py` and `claim_audit_C_analysis.py` score them.

Further evaluation added 14-16 Dec (plans in `notes/`, dated before the runs; summary in `notes/integrity_log.md`):

```
# set D: 100 random test connections (typical traffic), 3 runs per model
python src/select_eval_cases_typical.py                     # -> configs/eval_cases_setD_typical.json
python src/evaluate_agent.py --config configs/agent_qwen3_4b_compact.json --cases configs/eval_cases_setD_typical.json --label setD --run 1
python src/analyze_setD.py                                  # -> results/evaluation/analysis/setD.json, setD.md
# validator v2 (designed on QA-4, frozen, tested on held-out QA-4B) and its unit tests
python src/agent/test_validate_v2.py
python src/agent/validate_v2.py --all results/evaluation    # writes validation_v2.json next to each validation.json
python src/qa/v2_summary.py                                 # -> results/evaluation/analysis/v1_v2_unsupported.md
# local LLM judges on the blind audit sheets (open models only)
python src/qa/llm_judge.py --model qwen3:4b --run 1 --sheet claim_audit_BLIND.csv
python src/qa/llm_judge_compare.py
# reproducibility demonstration (re-validate and re-run 3 stored investigations)
python src/qa/rerun_demo.py                                 # -> results/qa/rerun_demo.json
# audit fixes of 16 Dec: trace audit (context limit, follow-up calls), case-level audit sheet, host-grouped split
python src/qa/trace_audit.py                                # -> results/qa/trace_audit.md
python src/qa/make_case_audit.py                            # -> results/qa/case_audit_SHEET.md (blind)
python src/split_sensitivity.py --seeds 0 1 2 3 4 5 6 7 8 9 # -> results/detector/split_sensitivity.json
```

`results/detector/split_sensitivity_cloudcheck.json` is the same computation run on a second machine (Linux). Its
results are identical to the laptop run apart from timings.

Detector-anchored agent v13 and output-cap test v13b (16-17 Dec). The plans `notes/part4_anchored_plan.md` and
`notes/part4_cap_plan.md` were written before the runs. Sets E and F were sealed before any agent run on them. The
runs were started by `scripts/windows/start_anchored_16dec.cmd` (`run_anchored_16dec.ps1`) and
`scripts/windows/start_cap_16dec.cmd` (`run_cap_16dec.ps1`).

```
python src/select_eval_cases_setE.py     # -> configs/eval_cases_setE_SEALED.json (seed 47, 100 random test flows)
python src/select_eval_cases_setF.py     # -> configs/eval_cases_setF_SEALED.json (seed 48)
# v13 vs v11 on set E, paired and alternating, runs 1-3
python src/evaluate_agent_anchored.py --config configs/agent_qwen3_1.7b_anchored.json --paired-config configs/agent_qwen3_1.7b.json --cases configs/eval_cases_setE_SEALED.json --label setE --run 1
# v13 vs v13b on set F, runs 1-3
python src/evaluate_agent_anchored.py --config configs/agent_qwen3_1.7b_anchored_cap2048.json --paired-config configs/agent_qwen3_1.7b_anchored.json --cases configs/eval_cases_setF_SEALED.json --label setF --run 1
python src/analyze_anchored.py           # -> results/evaluation/analysis/anchored.md
python src/analyze_cap.py                # -> results/evaluation/analysis/cap.md
python src/qa/check_anchored.py          # frozen-file hashes, anchor rule in every trace, run order -> results/qa/check_anchored.md
```

These commands match the batch files. Each `.ps1` file also runs a smoke or diagnostic step with a stop rule first,
then validator v2 on all stored runs.

Case-level manual audit QA-6: `python src/qa/make_case_audit.py` creates a blind sheet of 6 investigations. The
author's labels are locked in `results/qa/case_audit_LABELLED.json` and `case_audit_LOCK.json` (SHA-256 recorded
before the key was opened).

## Publishing a clean copy

`python src/export_repo.py --dest ../evidence-based-nids-agent --tidy` (the command that made this repository) copies the project without the raw data, model weights and
machine-identifying files, replaces home-folder paths by `~`, stops if any user or computer name remains, moves the
launchers to `scripts/windows/` and includes the chosen detector. `python src/qa/repo_size_check.py <folder> <name>`
then checks file sizes and searches for a name.

Hardware used for Parts 2-4: Lenovo LOQ 15AHP11 (AMD Ryzen 7 250, NVIDIA GeForce RTX 5060 Laptop GPU 8 GB,
16 GB RAM, Windows 11), Python 3.12.4. Part 1 timings above were measured on the earlier laptop.
