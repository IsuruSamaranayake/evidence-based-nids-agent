# v12 plan: validator in the loop (written 14 Dec 2026 ~07:50, before any v12 code or result exists)

Motivation (from notes/part4_results.md): about a quarter of the claims in final reports are judged unsupported by
the validator, mainly because of wrong or class-neutral knowledge citations (C), magnitude wording (M) and numbers not
in the cited evidence (N). The harness already rejects structurally invalid assessments; v12 also feeds the
validator's per-claim findings back to the agent before accepting the report.

Design (agent, tools, prompts for evidence gathering, budgets and validator code unchanged):
- After an assessment passes the existing schema/consistency check, run the existing validator on the draft.
- If some claims are unsupported, send one correction message listing each failing claim with the validator's reason
  ("number 22270.0 not in cited evidence", "statement about bruteforce but cited passages are class-neutral", ...)
  and ask the agent to correct the claim, cite the right evidence, or delete the claim. At most 2 such rounds.
- The final report is whatever the agent submits after the last round; remaining unsupported claims stay and are
  counted. The decision field may not be changed in a correction round (only findings/interpretation), so that the
  loop cannot trade faithfulness for accuracy unnoticed. (If this restriction proves impossible, it is reported.)

Development: only on validation-split cases (configs/dev_cases.json) and the scripted policy; no test case is used.
Freeze: code hash and config recorded before the evaluation.

Evaluation (on sealed set C, configs/eval_cases_setC_SEALED.json, 25 unseen test cases):
- v11 compact vs v12 compact, paired, ABBA order, 3 runs each, same machine and settings as runs 3-7.
- Primary measure: unsupported-claim rate. Secondary: accuracy, abstention, FPR, agreement with the detector,
  tokens, latency, energy (the cost of the extra round), run-to-run agreement.
- Known threat (Goodhart): v12 is optimised against the same validator that scores it, so a lower validator-judged
  rate is partly guaranteed by construction. Therefore a blind human audit of a sample of v11 and v12 claims from set C
  (same rules as QA-4/QA-4B) is part of the evaluation, and the conclusion about faithfulness rests on it.
- Results are reported whichever way they come out; v11 remains the system evaluated in the primary analysis.

Time box: if v12 is not frozen and tested by Tuesday 15 Dec, 20:00 (Sri Lanka), it is dropped and described as
future work; set C then stays unused and this is stated.

## Addendum 1 (14 Dec 2026, about 10:00 Sri Lanka): v12 frozen BEFORE any real-model run

- Implementation: `Investigation.validator_feedback` in src/agent/harness.py, switched on by
  `validator_feedback_rounds: 2` (configs/agent_qwen3_1.7b_v12.json; otherwise identical to agent_qwen3_1.7b, v11
  compact). The draft is checked by the unchanged validator (validate.py SHA-256 5338a67b...6a30, same file as v11);
  scratch copies go to `drafts/roundN/` inside the investigation folder, the final validation is done as before.
- Rules as planned: at most 2 rounds; the feedback lists each unsupported claim with the validator's reason; a rewrite
  is accepted only if it passes the existing structural check AND keeps decision, suspected_class and severity
  unchanged (otherwise the previous draft stays, logged as `validator_feedback_result accepted=false`). Remaining
  unsupported claims stay in the report and are counted.
- Tests (scripted replies only, development case C123460): nothing to fix -> no extra model call; a claim fixed in
  round 1 -> accepted, loop stops; a rewrite that changes the decision -> rejected twice, original kept; invalid JSON ->
  ignored; still unsupported after 2 rounds -> kept and counted. v11 path unchanged: with rounds = 0 the harness sends
  byte-identical LLM requests (SHA-256 over all requests of 4 investigations, compact and verbose configurations).
- Frozen code: harness.py SHA-256 83e341a9...058a, llm.py 3f0f8ada...a6f (also contain the Deviation 7 options,
  which are off in v11/v12 configurations).
- Development deviation from the plan, stated honestly: the plan foresaw development on validation-split cases with
  the real model; because the laptop is unattended until the evening, v12 was frozen after scripted tests only. The
  only real-model step before set C is an automatic smoke test on 2 development cases (dev_cases.json); if v12 does not
  record both, set C is not opened. No tuning on the smoke-test output is possible (the run continues unattended).
- Evaluation run (unattended, night 14-15 Dec, inside run_deviation7.ps1 after the Ministral stages): set C,
  3 paired ABBA runs, v11 compact (agent_qwen3_1.7b) vs v12, label setC. Analysis and the blind human audit of v11 vs
  v12 claims from set C follow the plan above.
