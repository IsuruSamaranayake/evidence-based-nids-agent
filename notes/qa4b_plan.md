# QA-4B plan (written 14 Dec 2026 ~07:40, before any labelling)

Why: the run-3..7 analysis found a higher validator-judged unsupported-claim rate for the compact configuration in
5 of 5 runs, but (i) not significant per case (p = 0.33), (ii) reversed for qwen3:4b, (iii) driven mainly by the
validator's class-match (C) check, and (iv) the validator's magnitude (M) check has at least one observed false
positive. A blind human judgement is needed before any faithfulness claim is made.

Material: 32 claims from run 3 (the pre-registered primary run), 16 per configuration, sampled with seed 7 by
`src/qa/make_claim_audit_B.py`: per configuration 8 claims the validator marked supported and 8 it marked unsupported
(run 3 totals: compact 99 supported / 31 unsupported claims; verbose 83 / 24). The labeller sees statement and cited
evidence only (no configuration, no investigation id, no validator verdict; shuffled). Residual cue: compact
knowledge passages are clipped to 70 words. Same labelling rules as QA-4 (`results/qa/claim_audit_B_GUIDE.md`).

Analysis (`src/qa/claim_audit_B_analysis.py`, fixed now):
- Per configuration, human-judged unsupported rate re-weighted to the whole of run 3 by the validator strata, in two
  views (U only; P or U), and the compact - verbose difference.
- Validator vs human on these 32 claims: agreement, Cohen's kappa, precision and recall for unsupported claims.
Interpretation rules: with 16 claims per configuration the comparison is coarse; it is used to check whether a human
sees the same direction as the validator, not to estimate the size precisely. If the human finds no compact-verbose
difference or the opposite, the faithfulness difference is reported as a validator-level observation only.
The labeller (the author) is not told which claim came from which configuration until labelling is complete.
