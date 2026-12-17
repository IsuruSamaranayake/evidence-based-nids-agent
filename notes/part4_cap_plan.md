# Plan: output-cap test of the anchored agent (v13b) - written 16 Dec 2026 ~20:55, before any v13b run

## Why
The third audit found that every incomplete investigation on set E (18 v13, 22 v11) ended because the assessment JSON
hit the 1,024-token output cap per LLM call; deterministic retries repeated the cut. The cut texts show the model
repeating sentences, so a larger cap may or may not help. This is a change made after seeing results, so it is
tested on a new sealed set F.

## What changes
`configs/agent_qwen3_1.7b_anchored_cap2048.json` (6c7202ea...): identical to v13 except `max_tokens_per_call` 2048.
Context stays 8,192. No code change: harness, anchored subclass, tools, validators, evaluator as frozen (hashes in
`notes/part4_anchored_plan.md`, verified in `results/qa/check_anchored.md`).

## Cases
- Diagnostic: `configs/diag_cap_cases_setD.json` - the 9 set D (development) cases where v13 hit the cap.
- Set F: `configs/eval_cases_setF_SEALED.json` (f1802eab...), `src/select_eval_cases_setF.py` (seed 48, 100 random
  test-split flows, no overlap with sets A-E or dev). Its selection output (class mix, detector accuracy) was written
  to a file and NOT viewed before the runs.

## Runs (`run_cap_16dec.ps1`)
1. Diagnostic: v13b on the 9 cases, 1 run. Stop rule: fewer than 5 of 9 complete -> stop (a larger cap does not fix
   the loops); report as a negative result.
2. Set F, runs 1-3, paired and alternating: v13 vs v13b.
3. Set E, runs 1-3: v13b only (secondary; compare with stored v13 and v11 runs).
4. `validate_v2.py --all`, then `src/analyze_cap.py` (4e527205..., written before the runs).
No change of code, prompts, rule, threshold or cap after the diagnostic.

## Hypotheses (set F, majority vote of 3 runs, ties -> lowest run)
- H-B1 (primary): v13b has fewer incomplete investigations than v13; exact McNemar over the 300 paired (run, case)
  investigations (complete vs incomplete), alpha 0.05.
- H-B2: v13b accuracy within 0.03 of the detector, and not below v13.
- Descriptive: accuracy, macro-F1, benign FPR, abstention, labels differing from the detector, unsupported claims
  (v1, v2), tokens, latency, energy; same table on set E.
