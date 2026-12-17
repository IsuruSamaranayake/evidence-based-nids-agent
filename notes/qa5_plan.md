# QA-5 plan: blind human audit of v11 vs v12 claims on set C (written 14 Dec 2026, before any set-C result exists)

Purpose: v12 feeds the validator's findings back to the agent, so the validator-judged unsupported-claim rate of v12
is expected to fall partly by construction (Goodhart). Whether v12 claims are really better supported is judged by a
human, blind to the version.

- Generator: `python src/qa/make_claim_audit_C.py` after the 3 set-C runs (v11 compact vs v12) are complete.
  Claims of the 3 runs are pooled per version; 8 validator-supported + 8 validator-unsupported claims per version
  (seed 11; all claims if a stratum has fewer than 8); shuffled; no version, run, investigation id or validator
  verdict on the sheet. Same rules and guide as QA-4B (results/qa/claim_audit_B_GUIDE.md); verdicts S / P / U.
- Scoring: `python src/qa/claim_audit_C_analysis.py` -> per version, the human-unsupported rate re-weighted by the
  validator strata (views: U only; P or U), the v12 - v11 difference, and validator-human agreement.
- Interpretation (fixed now): v12 counts as an improvement in faithfulness only if the re-weighted human-unsupported
  rate is lower for v12 than for v11 in BOTH views. With 16 claims per version the estimate is imprecise; the result
  is reported as an estimate with this caveat, whatever its direction.
- The labeller does not open the KEY file before labelling is complete. Tested on 14 Dec with run-3 claims standing in
  for the two versions and random labels (test files deleted).
