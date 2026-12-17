# Local LLM judge: third view on claim support (plan, written 15 Dec 2026 ~20:55, BEFORE any judge run)

**Why.** QA-4 showed the rule-based validator agrees with the blind human audit only at chance level (kappa -0.06
strict, 0.01 lenient; human labels locked 12:15, SHA-256 f2976a32...). Question: does a small local open-weight LLM,
given the same written rules as the human, agree with the human better than the rule-based validator?
No proprietary model is used as a judge (brief).

**Judges.** `ministral-3:3b` (different family from the Qwen3-1.7B agent that wrote the claims, so no self-preference)
and `qwen3:4b` (same family as the agent; thinking off). Each judges the 32 QA-4 claims twice (runs 1 and 2).
Temperature 0, seed 0, output constrained to {verdict: S|P|U, reason}. Script: `src/qa/llm_judge.py`.

**Input.** Only the rules (a condensed version of the human labelling guide, fixed in the script), the statement and
its cited evidence. The judges never see the human labels (dropped on reading) or the validator's verdicts.

**Measures** (`src/qa/llm_judge_compare.py`), human labels as reference: 3-class agreement and Cohen's kappa;
binary agreement and kappa for "unsupported" in the strict (S only) and lenient (S or P) views, as for the validator;
run-to-run consistency; agreement with the validator. Kappa is the primary measure, because an "always U" judge
would already agree with the human on 81% (strict) of the claims.

**Reading.** Descriptive (n = 32, one human annotator). A judge is called better than the validator only if its kappa
is higher in both binary views. Whatever the result, it is reported; the human audit stays the reference. Failed
judge calls count as U and are listed.
