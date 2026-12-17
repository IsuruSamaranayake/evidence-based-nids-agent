# Plan: detector-anchored agent (v13) - written 16 Dec 2026 ~12:10, before any v13 run

## Why
On typical traffic (set D) every agent configuration lowered the detector's accuracy (Qwen3-1.7B 0.79, Qwen3-4B 0.84,
Ministral 0.82 vs detector 0.97): it changed or abstained on correct detector decisions and fixed none of the 3
detector errors. This was found after set D was run; v13 is designed in response, so set D can only serve as a
development check for v13. A new sealed set E is the confirmation test.

## What changes (and what does not)
- Frozen and unchanged: `src/agent/harness.py`, `llm.py`, `tools.py`, `validate.py`, `validate_v2.py`,
  `src/evaluate_agent.py` (content SHA-256 with LF line ends: 83e341a9..., 3f0f8ada..., ff2c4760..., 5338a67b...,
  c0142e30...). Model qwen3:1.7b, compact tool output, all limits as in `configs/agent_qwen3_1.7b.json`.
- New: `src/agent/harness_anchored.py` (fb6b03b7...) subclasses the frozen Investigation; `src/evaluate_agent_anchored.py`
  (e81e59cf...) runs the frozen evaluator with it; `configs/agent_qwen3_1.7b_anchored.json` (40fdc91a...) adds
  `anchor_margin` 0.3. Tested with a deterministic stand-in model (rule enforced in schema and submission check; a
  violating submission is rejected and corrected; the baseline config still uses the frozen class).
- Decision rule, chosen on the VALIDATION split only (33,523 flows): detector correct 96.5% when its top-two margin
  >= 0.3, 48.7% below; among wrong low-margin flows the second class is right in 71%. So:
  margin >= 0.3 -> decision must follow the detector; the agent tests and explains it and reports a conflict in
  `detector_check` (human review) instead of overriding. Margin < 0.3 -> top-two classes or insufficient_evidence.
  Missing required evidence -> insufficient_evidence (frozen rule).

## Cases
- Set E: `configs/eval_cases_setE_SEALED.json` (SHA-256 9a566f8b...), `src/select_eval_cases_setE.py`: simple random
  sample of 100 test-split flows, seed 47, excluding sets A-D, the replaced case and the dev cases (overlap 0 with each).
  Disclosure: the selection script prints the class mix and detector accuracy (here 86/100; 12 cases with margin
  < 0.3). This was seen at selection time, after the rule above had been fixed and tested.
- Smoke test: the 6 development cases (validation split).

## Runs (one launcher, `run_anchored_16dec.ps1`)
1. Smoke: v13 on the 6 dev cases, 1 run. Stop rule: fewer than 5 of 6 complete -> stop, report as a failed attempt.
2. Set E, runs 1-3, paired and alternating: v13 vs the unchanged v11 compact agent (`agent_qwen3_1.7b`).
3. Set D, runs 1-3: v13 only (development check; compare with the stored v11 runs on set D).
4. `validate_v2.py --all results/evaluation`, then `src/analyze_anchored.py` (written before the runs).
No change to code, prompts, rule or threshold after the smoke test. Every investigation is reported, including
incomplete ones (abstain = wrong).

## Hypotheses and tests (set E, majority vote of 3 runs, ties -> lowest run)
- H-A1 (primary): v13 accuracy > v11 compact accuracy; exact McNemar test, alpha 0.05.
- H-A2 (descriptive): v13 accuracy within 0.03 of the detector's, and benign FPR not above v11's.
- Secondary (descriptive): accuracy on low-margin cases (v13 vs detector); detector_check - share of "conflicting"
  flags that fall on detector errors; unsupported-claim rate (v1 and v2); tokens, latency, energy.
- Expected: accuracy close to the detector's, lower only through abstentions on low-margin cases. If v13 merely copies
  the detector, the honest conclusion is that in this setting the agent adds explanation and triage, not accuracy.
