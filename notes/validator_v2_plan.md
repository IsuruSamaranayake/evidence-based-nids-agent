# Validator v2 (plan, written 15 Dec 2026 ~23:35, before building or testing it)

**Why.** QA-4 (32 claims, blind human audit, locked 12:15) showed the frozen v1 validator agrees with the human at
chance level (kappa -0.06 strict / 0.01 lenient) and passes 10 of 17 human-unsupported claims. v1 is kept unchanged
(it was used during all runs and inside the v12 loop); v2 is a separate, additional checker applied afterwards to
the stored investigations.

**Design set = QA-4 only.** The new checks come from the categories of QA-4 disagreements, listed here before coding.
QA-4B (32 different claims) is the held-out test set: v2 is frozen (SHA-256 recorded) before the QA-4B human labels
are locked and compared. The assistant has seen the text of QA-4B claims B01-B07 while presenting them; v2's checks are
taken only from the QA-4 categories below.

**New checks (a claim must also pass all v1 checks R, N, S, K, M, C):**
- **D - model claims need model evidence.** A statement about the detector / model / prediction / score / classifier /
  SHAP needs at least one cited prediction or explanation item. (QA-4: Q08, Q12, Q23)
- **O - attack interpretations need this connection's support.** A statement that names an attack class (or "attack",
  "malicious", "suspicious") needs at least one cited item about THIS connection that points to an attack: a prediction
  or SHAP item for an attack class, an observation outside the benign 5-95% range, or a class profile in which an
  attack class has a higher share than benign. Passages, Zeek definitions and in-range observations alone are not
  enough. (QA-4: Q11, Q16, Q18, Q19, Q22)
- **M2 - magnitude words, wider matching.** As v1's M, but the feature mentioned is also found through common
  synonyms (pkt -> packet, src -> originator/source, dst -> responder/destination, ratio, rate), and when only one
  ranged observation is cited it is the one checked; "very low/high", "unusual", "anomalous" included. (QA-4: Q07, Q13,
  Q18, Q19, Q22)
- **Z - definitions are not observations.** A statement that gives this connection a Zeek state (SF, S0, S1, REJ, OTH,
  RSTO, RSTR, ...) needs a cited item showing this connection has that state (record, class profile, benign share,
  or SHAP conn_state_X with value 1); Zeek definition passages alone do not count. (QA-4: Q29, Q06)
- **B - benign / class-profile direction.** A statement that the traffic is consistent with benign (or "no signs of
  attack") and cites class profiles fails if, in the majority of cited class profiles, some attack class has a higher
  share than benign; a statement that it is NOT aligned with benign fails if benign has the highest share in the
  majority. (QA-4: Q25, Q32)

**Evaluation (after QA-4B is locked).** On QA-4B: binary agreement and Cohen's kappa of v1 and v2 with the human
(strict and lenient views), recall/precision for unsupported claims; v2 counts as an improvement only if its kappa is
higher than v1's in both views on QA-4B. QA-4 numbers for v2 are reported as design-set (optimistic) only. Then all
stored investigations are re-scored with v2 and unsupported-claim rates reported for v1 and v2 side by side; no agent
result is re-run or changed.

**Addendum 1 (15 Dec ~23:55, before any QA-4B comparison).** Built and tested on 15 synthetic cases (all pass,
`src/agent/test_validate_v2.py`). One change made before freezing, from inspecting check D's triggers on stored claims
(no human labels involved): the words "probability" and "confidence" were removed from the model-claim pattern because
they also matched class-profile phrases. Frozen: `src/agent/validate_v2.py` SHA-256 de2e576ad0912b1f62f91b7053d2170c978967938b56db445945be3e07e772fc. Applied to 81 stored
investigations (380 claims): unsupported v1 107, v2 215. Design-set check on QA-4 (optimistic, v2 was designed from
these claims): v1 kappa -0.06 strict / 0.01 lenient -> v2 0.38 / 0.28. The held-out test is QA-4B.
