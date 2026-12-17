# QA-4B: blind audit of claims from the main evaluation run (labelling guide)

**Purpose.** A second blind audit, with 32 claims from the main evaluation run (run 3). The claims come from two
versions of the agent, mixed and shuffled; the sheet does not say which version wrote which claim, and it hides the
validator's verdicts (file `claim_audit_B_KEY_DO_NOT_OPEN_BEFORE_LABELLING.json` - do not open it before you finish).
Afterwards `python src/qa/claim_audit_B_analysis.py` compares your labels with the validator and between the versions.

**File to fill:** `claim_audit_B_BLIND.csv` (open in Excel). Fill the two empty columns for every row.
Do QA-4 (`claim_audit_BLIND.csv`) first if you have not done it yet; the rules are the same.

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
