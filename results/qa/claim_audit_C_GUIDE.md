# QA-5: blind audit of claims from sealed set C, v11 vs v12 (labelling guide)

**Purpose.** v12 feeds the validator's findings back to the agent, so v12 is scored by the same validator it was
optimised against. This blind human audit decides whether v12 claims are really better supported. The sheet has 32
claims from both versions (set C, runs 1-3), mixed and shuffled; it does not say which version wrote which claim and
hides the validator's verdicts (file `claim_audit_C_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json` - do not open it before you
finish). Afterwards `python src/qa/claim_audit_C_analysis.py` compares your labels with the validator and between the
versions (decision rule in `notes/qa5_plan.md`).

**File to fill:** `claim_audit_C_BLIND.csv` (open in Excel). Fill the two empty columns for every row and save as CSV.
Do QA-4 and QA-4B first; the rules are the same.

## How to judge one claim

Read the **statement**, then read **only the cited evidence** next to it. Ignore what you know from elsewhere.

| Verdict | Use when |
|---|---|
| **S** (supported) | Every factual part of the statement is backed by the cited evidence: values are copied correctly, comparisons ("high", "low", "above normal") agree with the benign reference in the evidence, and any security interpretation is described by a cited knowledge passage and fits the observed values. |
| **P** (partly supported) | The main point is backed, but one part is not (an extra value that is not in the cited evidence, an exaggeration, or a second clause with no support). |
| **U** (unsupported) | The main point is not backed by the cited evidence, contradicts it, or relies on evidence that is not cited. |

## Specific rules

1. **Numbers:** a number in the statement must appear in the cited evidence (rounding is fine). A correct number
   that comes from evidence that is NOT cited does not count.
2. **High / low / large / normal:** compare with the benign range in the evidence. "Within benign 5-95% range"
   means not high and not low.
3. **Detector and SHAP:** "the detector predicts X with score s" is supported by the prediction evidence.
   SHAP "supports / opposes" must match the direction shown. SHAP explains the model, not the real cause:
   "feature f proves an attack" is at most P.
4. **Knowledge:** an interpretation such as "consistent with a brute-force attack" needs a cited passage about that
   attack, and the observed values must fit the passage (e.g. a password-guessing passage does not support a flow
   where the server never replied). A Zeek connection-state definition supports statements about the state only.
5. **Hedged statements** ("may", "could") are judged on whether the evidence makes the possibility reasonable.
6. Write a short reason for every P and U (e.g. "33 not in cited evidence", "called large but within benign range").

Label all 32 claims in one sitting if possible (~45-60 min). Do not change a label after seeing the validator's
verdicts; disagreements are the result, not mistakes to fix.
