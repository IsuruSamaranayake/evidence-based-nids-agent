# Integrity log: plans, freezes, seals, locks, deviations and failures

One place to check how the results were protected from hindsight. Every item points to a file in this repository.
Times are local (UTC+05:30). "Before" means the file was written and saved before the runs or comparisons it governs.

## 1. Pre-registered plans (written before the results they govern)

| Plan | Written | Governs |
|---|---|---|
| `notes/part4_evaluation_plan.md` | 12-13 Dec (last edit 13 Dec 08:26) | Hypotheses H1-H3, measures, statistics, set A |
| Deviations 1-6 (in `notes/part4_evaluation_plan.md` / `part4_results.md`) | 12-13 Dec, each before its result | Infrastructure fixes, set B replication |
| `notes/part4_deviation7_plan.md` (+ addenda: baseline guard, reordering) | 14 Dec morning, before the stages it governs | No-detector baseline, second model family |
| `notes/v12_plan.md`, `notes/qa5_plan.md` | 14 Dec | Validator-in-the-loop (v12) on sealed set C |
| `notes/part4_setD_plan.md` (+ addendum 23:58) | 14 Dec ~23:50 | Typical-traffic set D, Qwen3-1.7B and Ministral 3B |
| `notes/qa_llm_judge_plan.md` | 15 Dec ~20:55 | Local LLM judges vs human vs validator |
| `notes/validator_v2_plan.md` (+ addendum 1, 23:55) | 15 Dec ~23:35 | Validator v2: design on QA-4, test on QA-4B |
| `notes/part4_size_test_plan.md` | 16 Dec 00:20 | Qwen3-0.6B size test (smoke-test stop rule) |
| `notes/part4_setD_4b_plan.md` | 16 Dec 00:50 | Set D for Qwen3-4B |

## 2. Frozen code (SHA-256 printed at the start of every run log)

- Agent harness v11 (`src/agent/harness.py`, `llm.py`, `tools.py`), validator v1 (`src/agent/validate.py`) and evaluator
  (`src/evaluate_agent.py`): hashes logged in `results/evaluation/*_log.txt`; identical across all runs after the
  14 Dec installation (harness 83E341A9..., llm 3F0F8ADA..., tools FF2C4760..., validate 5338A67B..., evaluate_agent
  C0142E30...). Older versions kept in `archive/`.
- Harness changes were checked with regression tests: standard configurations send byte-identical LLM requests
  before and after each change (`notes/part2_dev_log.md`).
- Validator v2 (`src/agent/validate_v2.py`): frozen 15 Dec ~23:55; hash recorded in its plan addendum and in the sealed
  QA-4B verdict file.
- Detector: deterministic rebuild reproduces model files byte-for-byte (`notes/part1_audit_log.md`, Audit 5).

## 3. Sealed data and answers

| Item | Sealed how | Opened |
|---|---|---|
| Set C cases (seed 44) | `configs/eval_cases_setC_SEALED.json`, not used during development | 14 Dec runs only |
| Set D cases (seed 45) | `configs/eval_cases_setD_typical.json`, built by script before any run | 15-16 Dec runs |
| QA-4 validator verdicts | `results/qa/claim_audit_validator_verdicts_DO_NOT_OPEN_BEFORE_LABELLING.json` | after lock, 15 Dec 20:39 |
| QA-4B v1 key | `results/qa/claim_audit_B_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json` | after lock, 16 Dec 00:17 |
| QA-4B v2 verdicts | `results/qa/claim_audit_B_v2_verdicts_DO_NOT_OPEN_BEFORE_LABELLING.json` (15 Dec 23:30, SHA-256 59fefaff...) | after lock, 16 Dec 00:17 |
| QA-5 key | `results/qa/claim_audit_C_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json` | not opened (QA-5 not labelled) |

## 4. Human labels locked before comparison

| Sheet | Labels | Locked | SHA-256 | Lock record |
|---|---|---|---|---|
| QA-4 (32 claims) | S 6, P 9, U 17 | 15 Dec 12:15 | f2976a32... | `results/qa/claim_audit_LOCK.json` |
| QA-4B (B01-B16, random half) | S 2, P 4, U 10 | 16 Dec 00:16 | af3d167e... | `results/qa/claim_audit_B_LOCK.json` |

Both hashes were re-checked on the laptop copy before the sealed answers were opened. Labelling procedure (chat
interface, rules explained, factual misreadings pointed out, no labels proposed) is recorded in the lock files.

## 5. Deviations and failures (all reported)

- Lost or failed runs: one set B case lost to an HTTP 500 and resumed with the same code; Ministral HTTP 500 failures
  (set A: 3 of 75 no-detector, 1 of 75 with-detector; set D: 5 of 300), reported as runtime failures; runs stopped on
  battery power are not counted (the evaluator refuses to measure on battery).
- Mistral 7B: planned, never evaluated (download failed: connection refused, then stalled at 13.5%).
- Qwen3-0.6B: failed the pre-registered smoke test (0 tool calls); remaining stages skipped by rule.
- Ministral tail cases: runs 1 and 3 reached their last 5 cases via `configs/eval_cases_tail5.json` (same records)
  after the 3-error stop rule ended them early.
- Interim result corrected: Ministral's Deviation 7 verdict on 15 cases ("no measurable independent ability") was
  replaced by the final verdict on all available cases ("blind deference", not significant).
- QA-4B labelled on 16 of 32 claims (stop decided before any verdict was seen; rows shuffled at creation).
- QA-5 (human audit of v12) not done: the v12 faithfulness gain is validator-measured only.
- Operational errors by the assistant (none affected results): a PowerShell parse error before the first night run;
  a tail script without the project environment (nothing ran; fixed and re-run); a stalled download misread as
  progressing.

## 6. Negative results reported

- The agent corrected none of the detector's errors (majority vote, sets A-D) and on typical traffic lowered accuracy
  from the detector's 0.97 to 0.79 (Qwen3-1.7B) / 0.82 (Ministral 3B), McNemar p < 0.001.
- v12 lowered the unsupported-claim rate in 3 of 3 runs but not significantly per case (p = 0.59), at +27-36% tokens.
- Validator v1 agreed with the human at chance level on QA-4 (kappa -0.06 / 0.01).

## 7. Reproducibility checks

- `python src/investigate.py --rerun <folder>` and `--validate <folder>`. Demonstration on 3 stored set A investigations
  (`results/qa/rerun_demo.json`, 16 Dec 07:25): re-validation byte-identical 3/3; re-run reproduced suspected class and
  severity 3/3, decision 1/3, tool sequence 2/3, exact claim texts 0/3 (GPU inference is not bit-exact at temperature
  0; hence 3 runs and majority votes throughout).
- Detector: deterministic rebuild reproduces model files byte-for-byte.
- Every investigation folder keeps the full trace (`trace.jsonl`), tool outputs (`calls/`), evidence, assessment,
  report and validation, so every claim can be re-checked without re-running the model.

## 16 Dec 08:10 - v1/v2 per-configuration summary
- `src/qa/v2_summary.py` run once via `start_v2_summary.cmd` (no code change to the frozen validators). Output
  `results/evaluation/analysis/v1_v2_unsupported.json/.md`. Reported in full (Appendix C), including the negative
  observation that v2 flags 12/32 scripted template claims.

## 16 Dec 09:00 - project audit and fixes
- Independent audit: `notes/project_audit_16dec.md`. New read-only analyses (no change to frozen agent or
  validator code): `src/split_sensitivity.py` (detector split grouped by source IP, 10 seeds: macro-F1 median 0.38,
  range 0.19-0.92, vs 0.912 on the main split; 99.98% of main-split test flows come from source hosts seen in
  training), `src/qa/trace_audit.py` (context-limit truncation and follow-up calls), `src/qa/make_case_audit.py`
  (blind case-level audit QA-6; seed 46; key file sealed).
- Negative results reported: detector generalisation to unseen hosts is unstable; the verbose baseline hit the
  context limit in 6-19% of investigations; the harness nudged for a required tool in 29% of investigations.
- A first conclusion from 75 traces (follow-ups not targeted at difficult cases) was wrong and was corrected by the
  full audit before being reported anywhere.

## 16 Dec 11:29-19:49 - detector-anchored agent v13
- Plan, hypotheses, stop rules, analysis script and sealed set E written and committed before the runs
  (`notes/part4_anchored_plan.md`). Threshold 0.3 chosen on the validation split. Frozen harness, llm, tools,
  validators and evaluator unchanged (subclass in `src/agent/harness_anchored.py`).
- Disclosure: set E's selection output (detector 86/100 correct, 12 low-margin cases) was seen at selection, after the
  rule was fixed. Set D informed the design, so it is reported only as a development check.
- Results reported in full (`notes/part4_results.md` section 19), including the missed H-A2, the uninformative
  conflict flag and the higher unsupported-claim rate.

## 16 Dec 22:37-23:10 - case audit locked; investigate.py fix
- QA-6 labels locked before the key was opened (`results/qa/case_audit_LOCK.json`); the author revised answers once
  before locking. Results in `notes/part4_results.md` section 21.
- `src/investigate.py` now dispatches to the anchored class for configurations with `anchor_margin` (it previously
  ignored the rule). Evaluation results are unaffected; see `notes/project_audit_16dec.md` section G.

## 16 Dec 20:27 - 17 Dec 05:07 - output-cap test (v13b)
- Plan, sealed set F (selection output not viewed), analysis script and stop rule written before the runs
  (`notes/part4_cap_plan.md`). Only `max_tokens_per_call` changed (1,024 -> 2,048). Diagnostic on development cases
  passed the stop rule (6/9).
- Results reported in full (`notes/part4_results.md` section 20): primary H-B1 not supported (p = 0.23), H-B2 not met;
  numbers recomputed independently.
