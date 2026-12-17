# Independent project audit (16 Dec 2026, 08:45-09:40)

Scope: everything except the report and video. Method: read the assignment brief line by line, read the source code,
and recompute key numbers from stored files with code written for this audit (not the project's own scripts).
Nothing in the project was changed by the audit; one new script and one new result file were added.

## A. Checks that passed (recomputed independently)

| Check | Result |
|---|---|
| Detector test metrics from the stored model and data | acc 0.9279, macro-F1 0.9119, FPR 0.1350, per-class F1 and confusion matrix identical to the report |
| Detector model hash | c7b89414e4e2 = model ID used by the agent |
| Connection (uid) and feature-vector leakage across splits | 0 shared uids, 0 shared vectors (prepare_data.py logic re-read) |
| Benign reference and class profiles | fitted on the training split only |
| SHAP additivity | base value + sum of contributions = model score, exactly, on 8 checks |
| QA suite `src/qa/run_qa.py` re-run in a separate copy | 14/14 pass (tool correctness, information boundary) |
| Validator v2 unit tests | 15/15 pass |
| Label leakage in 175 stored traces | no label field, attack sub-type name or IP address found |
| Agent metrics per run, recomputed from rows.jsonl | all report numbers for sets A, B, D match (accuracy, FPR, abstention) |
| Caching | none used; every tool result carries `cached: false` |

## B. Problems found

1. **Host-level (session) leakage not tested (important). Fixed: tested and reproduced on the laptop (identical numbers).** 33,429 of 33,437 test flows (99.98%) come from source hosts
   that also appear in training, so 0.912 measures performance on known hosts. New test
   (`src/split_sensitivity.py`, same rows, features and RF settings; split grouped by source IP, 10 seeds):
   macro-F1 median 0.38 (range 0.19-0.92), accuracy median 0.74 (0.50-0.93). Part of the drop comes from tiny test
   classes in some seeds, but large failures also occur (seed 1: 13,141 probe test flows, recall 0.03), because a few
   hosts generate most attack flows. Result file: `results/detector/split_sensitivity.json` (computed in the cloud
   workspace on the same processed data; rerun on the laptop for the repo).
2. **Context-limit truncation.** Context is 8,192 tokens; Ollama truncates longer input. Full trace audit (calls with
   prompt >= 97% of the context): Qwen3-1.7B compact 0 of 150 investigations (max 5,457 tokens) vs verbose 8 of 131
   on set A and 4 of 76 on set B; Qwen3-4B compact 7 of 75 and verbose 14 of 75 on set A, compact 4 of 300 on set D;
   Ministral 0. So the verbose baseline lost part of its context in 6-19% of investigations, which favours the compact
   configuration in the quality comparison; for Qwen3-4B both configurations are affected.
3. **Required manual audit only partly covered.** The brief asks for a case-level audit of representative benign, attack
   and difficult held-out cases, including whether alternatives and uncertainty are handled appropriately. The blind
   audit covered 48 claims (numbers, SHAP, passages) but not alternatives/uncertainty, and QA-3 used validation cases.
4. **Adaptive tool use (corrected after the full trace audit).** A first look at 75 set C traces suggested that
   follow-up calls were not targeted at difficult cases. The full audit of 1,749 standard investigations
   (`results/qa/trace_audit.md`) shows the opposite: an investigative follow-up call (alternative-class explanation,
   alternative-class knowledge, or a repeated inspection) occurred in 75% of difficult-case investigations vs 49% of
   the others, and in 66% vs 51% when the detector margin was below 0.3; alternative-class explanations 17% vs 8%
   (margin < 0.3 vs >= 0.3); abstention 30% vs 10%. The small sample was not representative. The harness nudged the
   agent to call a missing required tool in 502 of 1,749 investigations (29%).
5. **Repo gaps.** Sample investigation folder missing (README placeholder); README lists Mistral 7B as used (download
   failed); status line dated 14 Dec; new scripts not listed (validate_v2, llm_judge, set D, size test, rerun demo,
   v2 summary, split sensitivity).
6. **Minor.** Ministral set D: 5 failed investigations were excluded from accuracy (disclosed); counting them as
   abstentions would be the stricter choice. GPU memory (VRAM) is not measured; peak memory is process RAM.
   Verbose set B run 3 has 24 of 25 cases. Compact and verbose differ in two settings (tool output and message
   format), which is documented.

## C. Status of the fixes

| # | Fix | Who |
|---|---|---|
| 1 | Run split_sensitivity.py on the laptop; add result and a limitation sentence | Claude |
| 2 | Scan all traces for calls at the context limit; disclose | Claude |
| 3 | Case-level audit of about 6 held-out cases (alternatives, uncertainty) | Author (Claude prepares the sheet) |
| 4 | Measure follow-up calls over all traces; pick a documented conflicting-evidence example | Claude |
| 5 | Sample investigation in the repo; README update | Claude |
| 6 | Strict-count sentence for Ministral; VRAM limitation sentence | Claude |

## D. Fix results (16 Dec, 09:00-09:40)

- Fixes 1, 2 and 4 done: `run_fixes_16dec.ps1` ran on the laptop (all steps exit 0). Split sensitivity identical
  to the cloud check. Trace audit numbers above.
- Fix 5 done: `samples/` holds an attack case (C114204) and an insufficient-evidence case (C213396) with trace, call
  results, evidence, both validator results and notes on their weaknesses; re-validation reproduces the stored
  verdicts. README updated (models actually used, prompts and settings, new scripts, samples).
- Fix 3 prepared: `results/qa/case_audit_SHEET.md` (6 cases, blind; key file not opened). Waiting for the author.
- Fix 6: to be written into the report (Ministral strict count, VRAM not measured).

## E. Second pass (16 Dec, 11:10-11:40): checks not covered by the first pass

Passed (recomputed independently):
- Case sets: dev (6) from the validation split; sets A, B, C, D (25, 25, 25, 100) all from the test split; no case
  appears in two sets.
- Set D majority vote (ties to the lowest run): accuracy 0.79 / 0.84 / 0.82 (Qwen3-1.7B / Qwen3-4B / Ministral),
  detector 0.97; correct detector decisions lost 18 / 13 / 15 (changed 8 / 1 / 9, abstained 10 / 12 / 6); detector
  errors fixed 0 / 0 / 0; exact McNemar p = 8e-6 / 2e-4 / 6e-5; benign FPR 0.42 / 0.00 / 0.00. Matches the report.
- Efficiency (Qwen3-1.7B, compact vs verbose, paired by case): set A tokens -28.2%, latency -13.2%, energy -24.1%;
  set B -24.0%, -6.7%, -15.8%. Per-case Wilcoxon (runs averaged, n = 25): all p < 0.04. Run order within pairs is
  counterbalanced (65/60 and 39/36) and every run was on mains power.
- Audit agreement from the locked label files (lock hashes re-verified: f2976a32..., af3d167e...): QA-4 v1 lenient
  kappa 0.01, strict -0.06; QA-4B v1 0.61, v2 0.73. Validator v2 code today has the same SHA-256 (de2e576a...) as
  recorded in the sealed QA-4B verdict file, so v2 was not changed after sealing.
- Detector choice used the validation split; the earlier exploratory look at test scores is disclosed in
  `results/detector/SELECTION_REPORT.md`.

Wording and statistics to correct in the report (no code or data change needed):
1. Abstract says tokens fell 24-28% and energy 15-24% "in every run". Those are the pooled set values; per run the
   reductions were 21-32% (tokens) and 13-33% (energy), always a reduction.
2. "Caught 93% of human-unsupported claims" pools design and held-out claims; on held-out claims only it is 9/10.
3. v2's held-out advantage over v1 rests on one claim of 16 (McNemar: 1 discordant pair), so it is not statistically
   shown; the design-set gain is in-sample. Say this plainly.
4. The verbose configuration lost context in 6-19% of investigations yet still had fewer unsupported claims, so the
   "compact costs faithfulness" finding is, if anything, understated.

## F. Third pass (16 Dec, 20:15-21:00): the v13 runs and a final re-check

Passed (`src/qa/check_anchored.py` over every v13 investigation on the laptop, `results/qa/check_anchored.md`;
independent recomputation from the raw rows):
- Frozen files and the sealed set E file have the same SHA-256 as recorded in the plan before the runs.
- 606/606 v13 investigations carry an `anchor` trace event whose top-two classes and margin match the detector
  call; every complete investigation's (decision, class) is an allowed pair (0 violations).
- Set E pairs counterbalanced (150/150), all investigations on mains power; no v13 LLM call near the context limit
  (max 5,840 prompt tokens).
- Set E majority vote: detector 0.86, v13 0.82, v11 0.72; McNemar v13 vs v11 12:2, p = 0.013; benign FPR 0.26 /
  0.26 / 0.57. Set D: v13 0.92 vs detector 0.97. Matches `analyze_anchored.py`.
- QA suite re-run on the laptop after the new code was added: 14/14 pass (including the information boundary).

New findings (must be reported):
1. **v13 never decided anything itself.** In all 563 complete v13 investigations (sets E and D) the label equals the
   detector's: the model never used its freedom on low-margin cases (second class or insufficient_evidence). The
   gain over v11 therefore comes entirely from removing the model's authority over the label; the model contributes
   the cited explanation only.
2. **All abstentions on set E are output truncation, not caution.** Every incomplete investigation on set E (18 v13,
   22 v11) ended because the assessment JSON reached the 1,024-token per-call output cap and was cut off; the
   deterministic retries (temperature 0) reproduced the same cut. So the 0.04 gap behind the missed H-A2 is an
   engineering limit, not a decision. A larger output cap is the obvious fix; it is not run now (post-hoc change).
   The same failure type ("assessment rejected after maximum corrections") appears in the earlier configurations,
   where it is likewise counted as an abstention.
3. The conflict flag (`detector_check`) does not identify detector errors (section 19 of `part4_results.md`).

## G. Fourth pass (16 Dec, 22:50-23:10)

- **Bug fixed: `src/investigate.py` ignored the anchoring rule.** It imported the frozen Investigation class
  directly, so running or re-running an anchored (v13/v13b) configuration through it would silently drop the rule.
  No reported result is affected (all evaluation runs used `evaluate_agent_anchored.py`). Fix: it now uses the same
  dispatcher (`make_investigation`): anchored only when the configuration has `anchor_margin`, otherwise the frozen
  class, so older configurations behave exactly as before. Tested with the scripted backend: an anchored config
  writes the `anchor` trace event, the base config does not; `--rerun` reloads the configuration by name, so it
  picks up `anchor_margin`.
- Case audit QA-6: answers locked (labels SHA-256 68dab30d...) before the key was read; the key file had been copied
  into the workspace at 09:40 together with other outputs but was not opened until after the lock. Strata as
  planned (2 typical benign, 2 typical attack, 2 difficult).
- Dependencies: `requirements.txt` covers every import of the new scripts (scipy, scikit-learn, pandas, numpy).
- Still open for the repo: README must list v13 / v13b, sets E and F, the check scripts and QA-6; add one v13 sample
  investigation (the final recommended configuration) next to the two v11 samples.
- Overnight v13b run: set F run 1 finished 22:25, run 2 in progress, no errors.
