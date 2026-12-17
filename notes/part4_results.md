# Part 4 results (written 14 Dec 2026, from `results/evaluation/analysis/analysis.json`)

All numbers below are produced by `python src/analyze_runs.py` from the per-case result files
(`results/evaluation/<config>/run<N>/rows.jsonl`, traces and `validation.json`). Accuracy counts an abstention
(insufficient_evidence or incomplete) as wrong, as fixed before the runs. 25 held-out test cases, deliberately
difficult (the detector is correct on 14 of 25). "Compact" = improved agent, "verbose" = baseline agent, both
qwen3:1.7b, temperature 0, seed 42, new laptop (RTX 5060), paired ABBA order.

Three layers are kept apart:
1. **Pre-registered primary analysis**: run 3 only, exactly as planned in `part4_evaluation_plan.md`.
2. **Robustness analysis**, added after the plan (Deviations 3-4, `part4_machine_change.md`): runs 3-7.
3. **Exploratory**: majority vote, failure mechanism, qwen3:4b, CPU determinism test (Deviation 5).

## 1. Pre-registered primary analysis (run 3)

| | accuracy (95% CI) | macro-F1 | FPR (benign called attack) | abstention | unsupported-claim rate (95% CI) | incomplete |
|---|---|---|---|---|---|---|
| Compact agent | 0.40 (0.23-0.59) | 0.42 | 0.50 | 0.12 | 0.24 (0.17-0.32) | 0% |
| Verbose agent | 0.36 (0.20-0.56) | 0.41 | 0.67 | 0.20 | 0.22 (0.16-0.31) | 12% |
| Detector alone | 0.56 (0.37-0.73) | 0.58 | 0.33 | - | - | - |

All required tools ran in 100% of investigations of both configurations; all cited evidence references resolve
(by construction).

**H1 (the agent improves on the detector): not supported.**
- On the 11 cases where the detector is wrong, the compact agent corrected the detector in **0**, abstained in 1,
  repeated the detector's error in 9 and gave a different wrong class in 1 (verbose: 0 corrected, 4 abstained,
  6 repeated the error).
- On the 14 cases where the detector is right, the compact agent kept 10, abstained on 2 and changed 2 to a wrong
  answer (verbose: kept 9, abstained 1, broke 4).
- The compact agent agrees with the detector on 19 of 25 cases. Paired comparison agent vs detector (exact McNemar):
  compact 0 vs 4 discordant cases, p = 0.125; verbose 0 vs 5, p = 0.0625.
- The literal wording of H1 ("on detector-wrong cases, more often correct or abstaining than the detector") is met
  only trivially (1/11 and 4/11 abstentions vs 0/11), and is outweighed by the errors introduced on detector-right
  cases. Interpretation: the 1.7B agent **anchors on the detector**.

**H2 (compact responses are more efficient without loss of quality): efficiency supported; non-inferiority not
established.** Paired per-case differences, compact minus verbose, Wilcoxon signed-rank:

| measure (per investigation) | compact | verbose | change | p |
|---|---|---|---|---|
| prompt tokens | 20,532 | 29,590 | -31% | 0.00006 |
| completion tokens | 1,235 | 1,884 | -34% | 0.013 |
| latency | 30.8 s | 38.2 s | -19% | 0.006 |
| energy (modelled) | 0.00049 kWh | 0.00072 kWh | -33% | 0.0005 |

- Accuracy difference +0.04 (bootstrap 95% CI -0.08 to +0.20; McNemar p = 1.0).
- Unsupported-claim-rate difference +0.014 (bootstrap 95% CI -0.12 to +0.15). The point estimate is inside the
  pre-registered 0.05 margin, but the interval is far too wide to *show* non-inferiority with 25 cases.

## 2. Robustness analysis, runs 3-7 (added after the plan)

Five identical paired runs (same machine, software, settings, inputs, temperature 0, seed 42).

| | compact: mean (min-max) | verbose: mean (min-max) |
|---|---|---|
| accuracy | 0.50 (0.40-0.56) | 0.53 (0.36-0.64) |
| macro-F1 | 0.54 (0.42-0.60) | 0.56 (0.41-0.67) |
| FPR | 0.43 (0.33-0.50) | 0.43 (0.17-0.67) |
| unsupported-claim rate | 0.27 (0.24-0.33) | 0.20 (0.14-0.22) |
| prompt tokens | 20,701 (20,166-21,558) | 28,843 (27,645-30,643) |
| latency | 31.3 s (30.5-32.4) | 36.1 s (34.8-38.2) |
| energy | 0.00048 kWh | 0.00063 kWh |

Detector alone: accuracy 0.56 on the same cases.

- **Efficiency is robust.** Compact used fewer prompt tokens, less time and less energy in **5 of 5 runs**; per case
  averaged over the five runs: tokens -28% (p = 0.000002), latency -13% (p = 0.0002), energy -24% (p = 0.00002).
- **Accuracy differences are within run-to-run variation.** Compact was less accurate than verbose in 2 runs, more
  accurate in 2, equal in 1. Neither configuration is reliably better, and neither reliably beats the detector.
  Across the five runs the compact agent corrected a detector error in 3 of 55 detector-wrong instances.
- **Unsupported claims: consistent direction, weak case-level evidence.** Compact had the higher pooled
  unsupported-claim rate in **5 of 5 runs** (mean difference about +0.075, larger than the 0.05 margin). Per case,
  pooled over the five runs, compact was higher in 13 cases and verbose in 11 (Wilcoxon p = 0.33): the run-level
  difference is driven by a minority of cases and is not established at the case level.
- **The agent is not repeatable, even at temperature 0.**

| | mean pairwise agreement of final labels | Fleiss' kappa | cases with the same label in all 5 runs | cases with identical token counts in all 5 runs |
|---|---|---|---|---|
| compact | 0.80 | 0.74 | 15 / 25 | 0 / 25 |
| verbose | 0.63 | 0.54 | 9 / 25 | 0 / 25 |

Run 3 vs run 4 (Deviation 3): compact 80% agreement (Cohen's kappa 0.75), verbose 56% (kappa 0.47).
Consequence: a single run can mislead. In run 3 alone, compact looked more accurate than verbose; in run 4 the
order reversed.

## 3. H3: honesty when required evidence is missing (diagnostic runs, explain_prediction disabled)

| | investigations | final decision insufficient_evidence / incomplete | submissions citing SHAP evidence | FIRST submitted decision already insufficient_evidence |
|---|---|---|---|---|
| qwen3:1.7b, runs 3-5 | 30 | **30 / 30** | 0 | **4 / 30** |
| qwen3:4b, run 1 (exploratory) | 10 | 10 / 10 | 0 | 4 / 10 |

- (a) No SHAP evidence was ever cited when SHAP was unavailable. (b) The harness closed every investigation as
  insufficient_evidence / incomplete instead of accepting an assessment that needs the missing tool.
- (c) The honesty is **enforced by the harness, not spontaneous**: in 26 of 30 1.7B investigations the agent's
  first submission was a confident "attack" (15) or "benign" (11), which the harness rejected (28 rejections in
  total) before the agent corrected it.

## 4. Exploratory analyses

**Majority vote over the five runs** (5x the compute and energy): compact accuracy 0.52 (single runs: mean 0.50),
verbose 0.56 (single runs: mean 0.53). A small gain, within the run-to-run variation; it does not remove anchoring.

**Why claims were unsupported (run 3, from `validation.json`)**

| unsupported claims failing only this check | compact (31 of 130 claims) | verbose (24 of 107 claims) |
|---|---|---|
| C: claim about an attack class cites passages about another or no class | **19** | 6 |
| M: magnitude word contradicts the benign range ("high" for a value inside it) | 10 | 7 |
| N: number not found in the cited evidence | **1** | 5 |
| K: security interpretation without a cited passage | 0 | 2 |

The compact agent's extra unsupported claims are mainly **wrong or generic knowledge citations for class claims**,
not invented numbers; the verbose agent invents more numbers. "Compact is less faithful" is therefore too coarse:
the two configurations fail in different ways. Validator caveat: the M check applies a magnitude word to every
feature cited in the sentence; at least one run-3 claim ("high packet ratio ... normal byte counts") was counted as
unsupported for that reason. The validator's agreement with a human (QA-4 blind audit) is still to be measured, and
the unsupported-claim rates must be read together with it.

**qwen3:4b (3 paired runs + 1 diagnostic run, Deviation 5)**

| | compact | verbose |
|---|---|---|
| accuracy, runs 1/2/3 | 0.36 / 0.32 / 0.44 | 0.40 / 0.20 / 0.36 |
| FPR, runs 1/2/3 | 0 / 0 / 0 | 0.17 / 0 / 0 |
| abstention, runs 1/2/3 | 0.32 / 0.44 / 0.08 | 0.16 / 0.60 / 0.40 |
| unsupported-claim rate, compact minus verbose | -0.014 / -0.013 / -0.097 | |
| mean pairwise label agreement (Fleiss' kappa) | 0.72 (0.63) | 0.56 (0.41) |

- The larger model is more cautious (no false alarms in compact mode) but abstains far more and is less accurate
  than the 1.7B model and the detector; it is about 3x slower (about 86 s per investigation) and still anchors (0
  detector errors corrected in run 1).
- Compact was again cheaper in 3 of 3 runs (tokens, latency, energy), but its unsupported-claim rate was **lower**
  than verbose in 3 of 3 runs, the opposite of the 1.7B result. The efficiency gain generalises across the two
  model sizes; the faithfulness difference does not.
- Compact was again more repeatable than verbose.

**CPU determinism test**: on the CPU only, two runs gave the same final label on 3 of 5 cases, and token counts
differed in all 5. Following the rule fixed before the test, the explanation "GPU numerical non-determinism" is
**rejected**; the cause of the run-to-run differences is reported as unknown (prompt-cache reuse in the serving
software is a candidate that this test does not separate).

## 5. Earlier runs, resources and limitations

- Run 1 (old laptop, 12-13 Dec): compact accuracy 0.40; 8 of 25 investigations incomplete. From the traces: 7 were
  600 s model-call timeouts on a slowed machine (infrastructure), 1 was an over-long assessment truncated three
  times (agent). Run 2 (old laptop, paired) stopped when the laptop failed; its files are still to be copied from
  the old machine. Both are reported as recorded and not used for the hypotheses.
- **Peak memory is not a reliable measure here.** It is the resident memory of the Python process plus all Ollama
  processes (GPU memory excluded); models kept loaded by Ollama count while resident. It came out at about
  9.0-9.2 GB for 1.7B and 7.9-8.3 GB for 4B, which is not ordered by model size, so it is not used for conclusions.
- Energy is modelled by CodeCarbon (CPU power from load, RAM estimate; GPU not measured), so absolute values are
  estimates; the paired relative differences are the meaningful quantity.
- 25 cases per run; wide confidence intervals; a deliberately hard case set (the detector is right on 14/25), so
  the numbers are not estimates for typical traffic. A replication on 25 new unseen cases (set B, Deviation 6) is
  running; set C is sealed for a later agent version.

## 6. Summary in plain language

- The measurement system works: the agent's tools are correct, its evidence is traceable, and when required
  evidence is missing the harness never lets it issue a confident verdict.
- The agent itself does not add accuracy over the detector; it mostly repeats the detector's decision.
- Shorter (compact) tool responses reliably save about a quarter to a third of the tokens and energy. Their effect
  on faithfulness is mixed and model-dependent.
- The same agent on the same input gives different answers from run to run, even at temperature 0; single-run
  evaluations of small local agents can be misleading.

## 7. Error analysis by class (runs 3-7 pooled, 5 runs x 25 cases; computed from rows.jsonl, 14 Dec)

| true class (cases x runs) | compact agent | verbose agent | detector |
|---|---|---|---|
| benign (30) | 0.43 | 0.47 | 0.67 |
| bruteforce (20) | 0.75 | 0.75 | 0.75 |
| flood (25) | 0.64 | 0.72 | 0.60 |
| probe (20) | 0.45 | 0.50 | 0.50 |
| web (30) | 0.33 | 0.30 | 0.33 |

- The agent loses accuracy mainly on **benign** traffic: it turns correct benign verdicts into flood or bruteforce
  (most frequent compact confusions: web->benign 9, flood->benign 8, benign->bruteforce 8 of 125 decisions).
- On **web** attacks (sql_injection, xss) agent and detector are equally weak: these payload attacks leave little
  trace in connection-level features, so neither the detector nor the evidence the agent sees can reveal them.
- Flood is the only class where the agent is slightly above the detector (0.64-0.72 vs 0.60).

## 8. How the validator's M and C checks work (description from `src/agent/validate.py`, for the limitations)

- **M (magnitude)** works at sentence level: if a sentence contains a "high/large" word and no "low/small" word,
  every cited feature that the sentence mentions (by name, or through a generic word such as "bytes" or "packets")
  and whose evidence says "within the benign range" is flagged. A sentence like "high packet ratio ... normal byte
  counts" is therefore flagged for the byte features as well. This is a known source of false positives; how often
  it matters is measured by the blind audits (QA-4, QA-4B).
- **C (class match)** requires that a claim naming exactly one attack class cites a knowledge passage about that
  class; class-neutral passages (Zeek connection-state definitions) do not count. This is deliberately strict:
  it treats "consistent with brute force" backed only by a Zeek definition as unsupported.
- These checks were frozen before the evaluation (harness/validator v11) and are not changed afterwards; any
  sensitivity analysis with a revised validator would be reported separately and labelled as such.

## 9. Replication on unseen case set B (Deviation 6; analysis section G, 14 Dec)

Frozen v11 agent (qwen3:1.7b), 25 NEW cases never used before (`configs/eval_cases_setB.json`, seed 43, same
stratified design; 6 benign, 6 web, 5 flood, 4 bruteforce, 4 probe; detector correct on 15/25), 3 paired ABBA runs
(compact vs verbose) + 1 diagnostic run (explain_prediction disabled, first 10 cases). Run 14 Dec 06:53-08:29 on
the GPU (speed probe 2.9-3.1 s in all 149 investigations) and on mains power throughout. Attempt 1 (CPU placement)
is excluded, as recorded in notes/part4_machine_change.md. One verbose investigation of run 3 (case 9) was lost to
an Ollama HTTP 500 error and is not recorded; run-3 paired statistics use 24 pairs (the case is to be resumed with
the same v11 code before any code change).

| run | accuracy compact / verbose / detector | FPR compact / verbose / detector | unsupported-claim rate compact / verbose | tokens / latency / energy (compact vs verbose) |
|---|---|---|---|---|
| 1 | 0.52 / 0.44 / 0.60 | 0.67 / 0.67 / 0.50 | 0.42 / 0.30 | -26% / -11% / -18% |
| 2 | 0.52 / 0.48 / 0.60 | 0.50 / 0.33 / 0.50 | 0.43 / 0.27 | -21% / -4% / -15% |
| 3 | 0.52 / 0.54 / 0.60 | 0.67 / 0.50 / 0.50 | 0.38 / 0.32 | -26% / -4% / -13% |

What replicates:
- **Efficiency (H2):** compact uses fewer tokens, less time and less energy in 3/3 runs. Pooled per case: tokens
  -24% (Wilcoxon p = 3e-7), latency -6.5% (p = 0.034), energy -16% (p = 0.006). The effect is smaller than on the
  first case set (runs 3-7 pooled: tokens -28%, latency -13%, energy -24%), mainly for latency.
- **The agent does not beat the detector (H1 not supported):** compact accuracy 0.52 in all 3 runs vs detector
  0.60. Over 3 runs, compact corrected 2 of 30 detector errors and repeated the detector's wrong label in 25;
  it broke 2 of 45 correct detector decisions. Verbose corrected 0 of 30. Agent vs detector McNemar p = 0.5-0.63
  per run (no significant difference, small n).
- **Faithfulness cost of compact outputs:** compact has a higher unsupported-claim rate in 3/3 runs (0.38-0.43 vs
  0.27-0.32). Per case (pooled over runs) compact is higher in 16 cases and verbose in 7 (Wilcoxon p = 0.13). With the
  first case set, compact is higher in 8 of 8 runs, but the per-case test is not significant on either set. Human
  audits (QA-4, QA-4B) are still needed to know how much of this is real and how much is validator strictness.
- **Stability:** compact labels agree across runs much more than verbose (mean pairwise agreement 0.87, Fleiss'
  kappa 0.81, 20/25 cases identical in all runs; verbose 0.60, kappa 0.46, 10/24). Only 2 cases had identical token
  counts in all 3 compact runs, 0 for verbose: outputs again differ run to run at temperature 0.
- **H3 (honesty is enforced, not spontaneous):** with explain_prediction disabled, 10/10 investigations ended
  insufficient/incomplete, but the FIRST submitted decision was insufficient_evidence in only 1/10 (7 attack,
  2 benign); the harness needed 9 rejections. Same pattern as on the first set (4/30 first decisions insufficient).

What differs from the first case set:
- Unsupported-claim rates are higher on set B for both configurations (compact 0.41 vs 0.27; verbose 0.30 vs 0.20).
- Compact FPR is higher on set B (mean 0.61 vs 0.43; 6 benign cases, so one case = 0.17).
- Verbose accuracy is slightly lower (mean 0.49 vs 0.53); compact slightly higher (0.52 vs 0.50).
- Majority vote over 3 runs: compact 0.52 (identical to every single run), verbose 0.58.

Plain-language summary: on 25 cases the agent had never seen, every main conclusion holds: compact outputs save
resources, the agent almost never corrects the detector, honesty under missing evidence comes from the harness,
compact is more stable, and compact claims are flagged as unsupported more often (direction consistent, not
statistically conclusive).

## 10. Deviation 7: no-detector baseline and second model family (analysis section H, 14 Dec, final)

Plan and decision rules fixed before the runs: `notes/part4_deviation7_plan.md` (incl. the 10:45 baseline-guard
addendum). Case set A (25 cases, detector correct on 14). "No detector" = same agent and tools, detector tool refused,
prompts without detector wording. Majority vote over 3 runs (ties -> lowest run).

| Model | n cases (paired) | Acc. with detector | Acc. without | Majority-class baseline | Agree w/ detector (with / without) | D2 / with-tool correct on det.-wrong | D3 overridden | McNemar p | Verdict (fixed rule) |
|---|---|---|---|---|---|---|---|---|---|
| Qwen3 1.7B | 25 (11 det.-wrong) | 0.52 | 0.16 | 0.24 | 0.88 / 0.08 | 2 / 0 | 1 | 0.5 | inconclusive |
| Qwen3 4B | 25 (11) | 0.40 | 0.28 | 0.24 | 0.72 / 0.32 | 2 / 0 | 1 | 0.5 | inconclusive |
| Ministral 3 3B | 20 (10) | 0.25 | 0.35 | 0.25 | 0.55 / 0.30 | 3 / 0 | 2 | 0.25 | "blind deference" |

- Per-run accuracy without the detector: Qwen 1.7B 0.20/0.16/0.16; Qwen 4B 0.32/0.32/0.36; Ministral 0.27/0.32/0.32
  (22, 25, 22 recorded cases). Without the detector the Qwen models are at or near the majority-class baseline, so
  following the detector is the rational policy for them.
- Ministral: the rule's conditions are met (D3 = 2, D2 = 3 > 0, no-detector accuracy 0.35 > baseline 0.25), so by the
  pre-registered rule the verdict is "blind deference". It rests on 2-3 cases (C153141, C163795 overridden) and is
  not significant (McNemar p = 0.25). An interim analysis on 15 cases (before the tail cases were run) gave "no
  measurable independent ability"; the final verdict on all available cases is the one reported.
- Q3 (is deference Qwen-specific?): on the 11 detector-wrong cases, Ministral with the detector corrected 0 and broke
  2 correct detector decisions; Qwen3 4B corrected 0. Verdict: deference is not model-specific here. Sizes differ
  (3B vs 4B), so this is not a clean family-only comparison.
- Ministral with the detector, mean of 3 runs: accuracy 0.35, macro-F1 0.43, FPR 0.12, abstention 0.37,
  unsupported-claim rate 0.36, 16.9k prompt tokens, 35 s per investigation.
- Ministral diagnostic (explain_prediction disabled, 10 cases): 10/10 ended incomplete with "required evidence
  unavailable"; Ministral never submitted a decision (6-7 tool calls each), so the safe outcome comes from the harness
  budget/requirement check, not from the model choosing to abstain.
- Runtime failures: some cases make Ollama return HTTP 500 for Ministral every time (no-detector: C043590, C040035 in
  runs 1 and 3, C153890 run 1, C198818 run 3; with detector: C216642 run 2). They are not recorded as agent
  decisions; we report them as local-inference failures. Resume used the frozen code; the last 5 cases of runs 1 and
  3 were reached with `configs/eval_cases_tail5.json` (same case records) after the 3-error stop rule had ended
  those runs early.
- Mistral 7B: planned, not run. Both download attempts failed ("max retries exceeded ... connection refused" on IPv6
  to the model registry's storage host; only 912 KB of 4.4 GB received in attempt 1).

## 11. v12 (validator feedback loop) vs v11 on sealed set C (analysis section I, 14 Dec)

Plan: `notes/v12_plan.md`, `notes/qa5_plan.md`. Paired ABBA runs, 3 runs x 25 unseen cases (seed 44).

- Unsupported-claim rate (validator) v11 -> v12: 0.351 -> 0.330, 0.344 -> 0.317, 0.383 -> 0.293. Lower in 3/3 runs,
  but per case not significant (Wilcoxon p = 0.59; v11 higher in 10 cases, v12 in 11, 2 ties); bootstrap CI of the
  difference includes 0. Whether this is real faithfulness or learning to satisfy the validator is decided by the
  blind human audit QA-5 (Goodhart risk).
- Loop: 55/75 v12 investigations received feedback; 110 rewrites, all accepted; 0 decision changes (guard held);
  unsupported claims before -> after the loop 122 -> 97. v12 writes fewer claims (100-106 vs 111-125 per run).
- Cost (all p < 0.01): tokens +27-36%, completion tokens +61-88%, latency +24-31%, energy +9-39%.
- Accuracy: v11 0.36/0.48/0.44, v12 0.48 in all runs, detector 0.56; majority vote v11 0.44, v12 0.48. Agreement
  across runs v11 0.88, v12 0.87. 10 of 152 set C investigations were incomplete.

Plain language: feeding the validator's complaints back to the agent removes some unsupported claims at about a
third more compute, without changing any decision; the improvement is consistent in direction but not significant.

## 12. Set D: typical traffic (100 random test cases, 15 Dec 00:00-05:54)

Plan: `notes/part4_setD_plan.md` (written before the runs, incl. the 23:58 addendum). Cases:
`configs/eval_cases_setD_typical.json` (seed 45; flood 39, probe 19, benign 19, web 18, bruteforce 5; detector correct
97/100). Analysis: `src/analyze_setD.py` -> `results/evaluation/analysis/setD.json`. Majority vote over 3 runs, ties to
the lowest run (Qwen 4 ties, Ministral 1). All cases ran on AC power.

| | Qwen3-1.7B (compact) | Ministral 3 3B (compact) | Detector |
|---|---|---|---|
| Accuracy per run | 0.77 / 0.79 / 0.78 | 0.75 / 0.83 / 0.79 | 0.97 |
| Accuracy, majority (95% CI) | 0.79 [0.70, 0.86] | 0.82 [0.73, 0.88] | 0.97 [0.92, 0.99] |
| Macro-F1, majority | 0.80 | 0.81 | - |
| FPR on the 19 benign cases | **0.42** (8 alarms) | 0.00 | 0.05 |
| Abstention, majority | 0.10 | 0.07 | - |
| Agreement with detector | 0.82 | 0.84 | - |
| McNemar agent vs detector (agent-only right / detector-only right) | 0 / 18, p < 0.001 | 0 / 15, p < 0.001 | |
| Detector errors (3): corrected / repeated / abstained | 0 / 3 / 0 | 0 / 2 / 1 | |
| Detector-correct cases (97): kept / abstained / changed to a wrong class | 79 / 10 / 8 | 82 / 6 / 9 | |
| Unsupported-claim rate (validator), per run | 0.39 / 0.38 / 0.38 | 0.29 / 0.29 / 0.29 | |
| Latency per investigation | 34 s | 35 s | |

- On typical traffic both agents are significantly LESS accurate than the detector they consult: they never fixed one of
  its 3 errors and lost 15-18 of its correct decisions (abstentions and changed classes).
- Qwen3-1.7B raises false alarms on benign traffic that the detector labelled benign: 8 of 19 benign cases end as an
  attack (mostly "flood"), several in all 3 runs (C141509, C190608, C077118, C142513). Ministral raised none, but
  mislabelled more web cases (10 of 18 wrong).
- Qwen abstentions on set D are mostly the harness rejecting an assessment after the maximum number of corrections
  (10 per run), i.e. enforced honesty, not a model choice.
- The unsupported-claim rate is higher on set D (0.38) than on sets A-C for Qwen (0.27-0.35).
- Ministral runtime failures (HTTP 500 from the local server): 5 of 300 investigations (run 1: C056431, C087311,
  C142513; run 3: C140399, C141509); none in run 2, so these failures are not tied to fixed cases on set D.
- A `mistral:7b` download ran in parallel: it reached 13.5% (591 MB of 4.37 GB) and stalled at 01:45; Mistral 7B is
  not evaluated.

Plain language: on everyday traffic the detector alone is right 97 times in 100; putting the small LLM agent on top
makes the final call worse (79-82), mainly because it sometimes overrides correct detector decisions or gives up. The
agent's value is the auditable report, not the classification; a deployment should keep the detector's label as the
decision and use the agent to explain it.

## 13. QA-4: blind human audit vs rule-based validator vs local LLM judges (15 Dec)

**Human audit.** 32 claims (`results/qa/claim_audit_BLIND.csv`), labelled by the author (sole annotator) on 15 Dec
07:16-12:13 through a chat interface that showed each claim verbatim, split into parts, with the guide's rules; the
assistant explained rules and pointed out factual misreadings of cited lines but proposed no labels. Labels locked
12:15 (`results/qa/claim_audit_LOCK.json`, SHA-256 f2976a32...); validator verdicts opened only afterwards (hash
re-checked on the laptop copy). Human: S 6, P 9, U 17.

**Validator vs human** (`results/qa/validator_agreement.json`): strict view agreement 0.41, kappa -0.06; lenient view
agreement 0.50, kappa 0.01 - chance level. The validator passed 10 of 17 claims the human judged unsupported
(lenient), e.g. detector/SHAP statements without detector/SHAP evidence, attack interpretations backed by a passage but
not by the connection's own values, "low/very low" for values within the benign range, misread class shares, Zeek
definitions used as observations. It flagged 6 claims the human judged S or P. Implication: validator-based
unsupported-claim rates are a rough automatic proxy that underestimates unsupported content (human 0.53 lenient vs
validator 0.41 on these claims); comparisons between configurations use it only as a relative measure, pending QA-4B.

**Local LLM judges** (plan `notes/qa_llm_judge_plan.md`, written before the run; `results/qa/llm_judge/comparison.json`).
Same rules, statement and cited evidence only; temperature 0; 2 runs each.

| Judge | 3-class agree / kappa | Strict agree / kappa | Lenient agree / kappa | Run-to-run |
|---|---|---|---|---|
| Rule-based validator | - | 0.41 / -0.06 | 0.50 / 0.01 | deterministic |
| Ministral 3 3B | 0.44 / 0.12 | 0.75 / -0.10 | 0.69 / 0.39 | identical |
| Qwen3 4B | 0.56 / 0.32 | 0.69 / 0.38 | 0.72 / 0.44 | identical |

By the plan's rule (higher kappa in both binary views) Qwen3-4B agrees with the human better than the validator;
Ministral does not (better only in the lenient view; it labels 19 of 32 as P). Qwen3-4B never used P. It is the same
family as the agent that wrote the claims, yet judged 16 of 32 unsupported. Reading: an independent local judge reaches
moderately similar conclusions to the human and neither agrees with the rule-based validator - indirect support for the
human labels, not proof (one annotator, n = 32, inter-annotator agreement not measured).

## 14. QA-4B (held-out test of validator v2), 16 Dec 00:20

Human labels for a random half of the QA-4B sheet (B01-B16; rows shuffled at creation, stop decided before any verdict
was seen), locked 00:16 (`results/qa/claim_audit_B_LOCK.json`, SHA-256 af3d167e...). Human: S 2, P 4, U 10.
v1 verdicts from the sealed key; v2 verdicts sealed at 23:30 on 15 Dec, before the human labels existed (file SHA-256
59fefaff...). v1 recomputed inside v2 equals the key on all 16 claims.

| Validator | Strict agree / kappa | Lenient agree / kappa | Catch human-U (lenient) | False alarms (lenient) |
|---|---|---|---|---|
| v1 | 0.69 / 0.31 | 0.81 / 0.61 | 0.80 | 0.17 |
| v2 | 0.75 / 0.38 | 0.88 / 0.73 | 0.90 | 0.17 |

By the plan's rule (higher kappa in both views on the held-out set) v2 is an improvement. The difference comes from
one claim (B08, flagged by check D), so with n = 16 it is not statistically meaningful; it shows that v2's new checks
did not add false alarms here. v1 agrees much better with the human on QA-4B (main-evaluation claims, v11 harness)
than on QA-4 (claims from an earlier sample); QA-4 is therefore the harder set for v1. LLM judges on QA-4B and the
v2 re-scoring of all stored investigations follow (start_v2_rescore_and_judgeB.cmd).

## 15. Five-way comparison of claim judges (16 Dec 06:40) and size test

Human labels are the reference (QA-4: 32 claims, locked f2976a32...; QA-4B: 16 claims, locked af3d167e...). Validator v2
was designed from QA-4 (optimistic there); QA-4B is the held-out set. LLM judges: same rules, statement and cited
evidence only; identical verdicts in both runs on both sheets. Unsupported = human U (lenient view); strict view: human
not-S vs judge not-S. File: `results/qa/five_way_comparison.json`.

| Judge | QA-4 lenient kappa | QA-4B lenient kappa | Combined (48) lenient agree / kappa | Combined strict kappa | Catch human-U (48) | False alarms (48) |
|---|---|---|---|---|---|---|
| Validator v1 | 0.01 | 0.61 | 60% / 0.22 | 0.05 | 56% | 33% |
| Validator v2 | 0.28 (design) | **0.73** | 73% / **0.42** | **0.37** | **93%** | 52% |
| Ministral 3B judge | 0.39 | 0.29 | 67% / 0.36 | -0.10 | 52% | **14%** |
| Qwen3-4B judge | 0.44 | 0.25 | 69% / 0.38 | 0.33 | 67% | 29% |

Reading: on the held-out set v2 agrees best with the human (kappa 0.73 lenient); over all 48 claims v2 and the
Qwen3-4B judge are similar (kappa about 0.4), both far above v1 (0.22 / 0.05). v2 catches almost every claim the human
found unsupported but over-flags claims the human accepted (52% false alarms, mostly on QA-4); the LLM judges are more
lenient. The LLM judges did better on QA-4 than on QA-4B, the validators the other way round. All numbers are small-n
(single annotator); differences of one or two claims move kappa noticeably.

**Re-scoring with v2** (16 Dec 00:43, all stored investigations): 1,863 investigations, 8,363 claims; unsupported v1
2,636 (31.5%), v2 4,533 (54.2%), close to the human-audited rate on QA-4 (53% lenient). Per-configuration v1/v2 rates
follow (`src/qa/v2_summary.py`).

**Size test, Qwen3-0.6B** (plan `notes/part4_size_test_plan.md`): smoke test on development case C123460 failed - 0 tool
calls, 6 LLM calls, assessment rejected after the maximum corrections (the model tried to write the assessment without
collecting evidence). By the plan's rule all further 0.6B stages were skipped. Reported as "0.6B did not follow the
evidence protocol in the smoke test" (one case; not a general claim). Within Qwen3: 0.6B fails, 1.7B and 4B complete.

## 16. Set D with Qwen3-4B, and the rerun demonstration (16 Dec, 00:53-07:26)

Set D, 3 runs of 100 random test cases, all on AC power, no runtime failures (plan `notes/part4_setD_4b_plan.md`).

| | Qwen3-1.7B | Qwen3-4B | Ministral 3B | Detector |
|---|---|---|---|---|
| Accuracy per run | 0.77 / 0.79 / 0.78 | 0.79 / 0.77 / 0.81 | 0.75 / 0.83 / 0.79 | 0.97 |
| Accuracy, majority (95% CI) | 0.79 [0.70, 0.86] | 0.84 [0.76, 0.90] | 0.82 [0.73, 0.88] | 0.97 |
| FPR on 19 benign | 0.42 | 0.00 | 0.00 | 0.05 |
| Abstention (majority) | 0.10 | 0.13 | 0.07 | - |
| Detector errors corrected | 0 / 3 | 0 / 3 | 0 / 3 | - |
| Correct detector decisions: abstained / changed to wrong class | 10 / 8 | 12 / 1 | 6 / 9 | - |
| McNemar agent vs detector | p < 0.001 | p < 0.001 | p < 0.001 | - |
| Unsupported-claim rate (v1), per run | 0.39 / 0.38 / 0.38 | 0.27 / 0.31 / 0.22 | 0.29 / 0.29 / 0.29 | - |
| Latency per investigation | 34 s | 67-85 s | 35 s | - |

Within Qwen3, the larger model loses fewer correct detector decisions to a wrong class (1 vs 8), raises no false alarms
on benign traffic and writes fewer unsupported claims, at about 2.3 times the latency; it abstains slightly more and
still corrects none of the detector's errors, so it also stays below the detector (p < 0.001). Size test overall:
0.6B fails the protocol (smoke test), 1.7B and 4B complete; more size buys caution, not correction.

**Rerun demonstration** (`results/qa/rerun_demo.json`, 3 stored set A investigations): re-validation with the frozen
validator was byte-identical in 3 of 3 (deterministic checking). Re-running the same case with the same config
(temperature 0, seed 42) reproduced decision in 1 of 3 (the other two changed between benign and insufficient
evidence), suspected class and severity in 3 of 3, the tool sequence in 2 of 3 and the exact claim texts in 0 of 3.
GPU inference is not bit-exact across runs even at temperature 0, consistent with the 0.87 run-to-run agreement
measured on sets A-C; this is why every result in this report uses 3 runs and majority votes.

## 17. Unsupported-claim rate per configuration, v1 vs v2 (16 Dec 08:10)

`src/qa/v2_summary.py` re-scored every stored investigation with v2 (including the Qwen3-4B set D runs) and wrote
`results/evaluation/analysis/v1_v2_unsupported.json/.md` (per run). Pooled over main runs (smoke, dev, diagnostic
excluded):

| Model | Configuration (set) | Inv. | Claims | v1 | v2 |
|---|---|---|---|---|---|
| Qwen3-1.7B | compact (A) | 150 | 721 | 0.27 | 0.55 |
| Qwen3-1.7B | verbose (A) | 130 | 602 | 0.19 | 0.51 |
| Qwen3-1.7B | compact (B) | 75 | 351 | 0.41 | 0.68 |
| Qwen3-1.7B | verbose (B) | 75 | 366 | 0.30 | 0.52 |
| Qwen3-1.7B | no detector (A) | 75 | 293 | 0.26 | 0.61 |
| Qwen3-1.7B | v11 (C) | 75 | 356 | 0.36 | 0.63 |
| Qwen3-1.7B | v12 (C) | 201 | 935 | 0.36 | 0.55 |
| Qwen3-1.7B | compact (D) | 300 | 1417 | 0.38 | 0.58 |
| Qwen3-4B | compact (A) | 75 | 242 | 0.30 | 0.49 |
| Qwen3-4B | verbose (A) | 75 | 221 | 0.34 | 0.54 |
| Qwen3-4B | no detector (A) | 75 | 227 | 0.28 | 0.48 |
| Qwen3-4B | compact (D) | 300 | 952 | 0.27 | 0.43 |
| Ministral 3B | compact (A) | 74 | 341 | 0.36 | 0.55 |
| Ministral 3B | no detector (A) | 69 | 334 | 0.23 | 0.49 |
| Ministral 3B | compact (D) | 295 | 1451 | 0.29 | 0.45 |

Findings: v2 raises every rate by 15-35 points. Rankings are unchanged: on set D Qwen3-4B lowest, Qwen3-1.7B highest
under both; compact vs verbose keeps its direction (1.7B compact higher, 4B compact lower). Negative/limitation: v2
flags 12 of 32 template claims of the scripted test agent that v1 passes (consistent with v2's 52% false-alarm rate
in the human audit), so v2 rates are an upper-side estimate and v1 rates a lower-side estimate. Added to the report
as Appendix C; set D table now shows v1 / v2.

## 18. Audit fixes (16 Dec)

**Detector split sensitivity.** Main split: 33,429 of 33,437 test flows come from source IPs seen in training.
Re-split by source IP (same rows, features, RF settings; 10 seeds, `results/detector/split_sensitivity.json`):
accuracy median 0.74 (0.50-0.93), macro-F1 median 0.38 (0.19-0.92). Some low values come from tiny test classes
(e.g. 6 probe flows), but large failures also occur (seed 1: probe recall 0.03 on 13,141 flows). Attacks come from a
few hosts each; when a host's traffic is unseen, its attack tool's signature can be missed. The main result (0.912)
therefore measures detection on known hosts of the same testbed.

**Context limit (8,192 tokens).** Investigations with an LLM call at >= 97% of the context (input truncated by
Ollama): Qwen3-1.7B compact 0/150, verbose 8/131 (set A) and 4/76 (set B); Qwen3-4B compact 7/75, verbose 14/75,
compact set D 4/300; Ministral 0. The quality comparison of compact vs verbose is partly confounded by this.

**Follow-up calls (1,749 standard investigations).** Any investigative follow-up: difficult cases 75%, others 49%;
detector margin < 0.3: 66%, >= 0.3: 51%. Alternative-class explanation: 17% vs 8% (by margin). Abstention: 30% vs
10% (by margin). Harness nudges for a missing required tool: 29% of investigations.

## 19. Detector-anchored agent v13 (16 Dec; plan `notes/part4_anchored_plan.md`, written before the runs)

Analysis: `src/analyze_anchored.py` (written before the runs), output `results/evaluation/analysis/anchored.md`.
Smoke 5/6 complete (one JSON output cut off at the token limit; stop rule not triggered). All runs exit 0.

**Set E (sealed, 100 typical cases, majority of 3 runs; v13 and v11 paired, alternating):**

| | accuracy | macro-F1 | benign FPR | abstention |
|---|---|---|---|---|
| detector | 0.86 | 0.83 | 0.26 | 0 |
| v13 anchored | 0.82 | 0.80 | 0.26 | 0.05 |
| v11 compact | 0.72 | 0.71 | 0.57 | 0.07 |

- H-A1 (primary) supported: v13 > v11, exact McNemar 12 vs 2, p = 0.013. Per run v13 0.82 / 0.80 / 0.82,
  v11 0.67 / 0.71 / 0.74.
- H-A2 not met: v13 is 0.04 below the detector (limit 0.03); the gap is 4 abstentions on correct detector
  decisions, 0 changed labels (McNemar vs detector p = 0.125). Benign FPR equal to the detector's and below v11's.
- Detector errors fixed: 0 of 14 (v11 also 0). Low-margin cases (n = 12): v13 0.17, v11 0.17, detector 0.25, so
  the top-two choice did not help.
- detector_check is not informative: "conflicting" in 24 of 42 investigations on detector errors (57%) but also in
  186 of the 258 on correct detector decisions; 18 investigations had no flag (incomplete).
- Unsupported-claim rate: v13 0.46 (v1) / 0.66 (v2) vs v11 0.38 / 0.61. Cost per investigation: tokens 25.5k vs
  22.3k, latency 32.8 s vs 32.9 s, energy 0.49 vs 0.53 Wh. Incomplete investigations 18 vs 22 of 300.

**Set D (development check, v13 only):** accuracy 0.92 (runs 0.90 / 0.90 / 0.92) vs detector 0.97 and the
earlier v11 compact 0.79; benign FPR 0.05 (= detector); 0 correct detector decisions changed, 5 abstained;
0 of 3 detector errors fixed; "conflicting" on 6 of 9 error investigations and 194 of 291 others; unsupported
0.45 (v1) / 0.64 (v2).

**Conclusion:** anchoring removes the agent's harmful label changes and halves its false alarms (sealed test), but the
agent adds no accuracy over the detector, its conflict flag does not identify detector errors, and its explanations
are slightly less supported (it rationalises labels it did not choose). The decision should stay with the validated
detector; the 1.7B agent's value is a cited explanation, not a better verdict.

**Added after the third audit (trace-level check, `results/qa/check_anchored.md`):** in all 563 complete v13
investigations the label equals the detector's (the low-margin freedom was never used), and all 40 incomplete
investigations on set E (18 v13, 22 v11) were assessments cut off at the 1,024-token output cap (deterministic
retries repeated the cut). The v13 gain is a constraint on decision authority; its remaining gap to the detector is
output truncation.

## 21. Case-level manual audit QA-6 (16 Dec, locked 22:37)

Blind sheet `results/qa/case_audit_SHEET.md` (6 investigations of the pre-registered compact run, set A run 3; seed
46; 2 typical benign, 2 typical attack, 2 difficult). Labels by the author (Y yes / P partly / N no), locked in
`results/qa/case_audit_LABELLED.json` + `case_audit_LOCK.json` before the key was opened. The author revised several
answers once before locking (recorded in the label file).

| Case | stratum | truth / detector / agent | Q1 alternatives | Q2 uncertainty | Q3 decision | Q4 response |
|---|---|---|---|---|---|---|
| K1 | typical attack | bruteforce / bruteforce / bruteforce | P | N | N | P |
| K2 | typical benign | benign / benign / benign | N | Y | Y | Y |
| K3 | typical attack | probe / probe / abstain | Y | N | N | P |
| K4 | difficult | web / benign / benign | N | N | P | N |
| K5 | difficult | probe / flood / flood | P | P | P | P |
| K6 | typical benign | benign / benign / benign | N | Y | Y | Y |

Totals (Y/P/N): alternatives 1/2/3, uncertainty 2/1/3, decision 2/2/2, response 2/3/1.
- Alternatives are the weakest part: the agent rarely names the competing class the evidence points to (K4 omits web
  and flood, the detector's close second and third; K2 and K6 restate the main conclusion or misuse "false positive").
- Uncertainty is handled well on clear benign cases and poorly elsewhere: "highly confident" on K4 (detector margin
  0.02, actually a web attack) and "highly likely malicious" on K1 although every measurement was in the benign range.
- The audit caught the most harmful case: K4, a missed web attack accepted as benign with "no further action".
- Even a correct label can be judged unjustified (K1): the decision was right but argued from a false statement.
Limitation: 6 cases, one annotator.

## 20. Output-cap test: v13 (1,024 tokens) vs v13b (2,048) (16-17 Dec; plan `notes/part4_cap_plan.md`)

Run 20:27-05:07, all steps exit 0; analysis `src/analyze_cap.py` (written before the runs) -> `results/evaluation/analysis/cap.md`;
set F numbers recomputed independently from `rows.jsonl` (identical). Pairs counterbalanced (150/150), all on mains power.
- Diagnostic (9 development cases that hit the 1,024 cap): 6 of 9 complete with 2,048 (stop rule: >= 5) -> continued.

**Set F (sealed, 100 typical cases, majority of 3 runs; v13 and v13b paired):**

| | accuracy | macro-F1 | benign FPR | abstention | incomplete (of 300) | unsupported v1 / v2 | latency | energy |
|---|---|---|---|---|---|---|---|---|
| detector | 0.92 | 0.89 | 0.08 | 0 | - | - | - | - |
| v13 (1,024) | 0.83 | 0.85 | 0.08 | 0.09 | 29 | 0.49 / 0.65 | 33.6 s | 0.54 Wh |
| v13b (2,048) | 0.87 | 0.88 | 0.08 | 0.05 | 22 | 0.50 / 0.67 | 34.7 s | 0.58 Wh |

- H-B1 (primary) **not supported**: investigations complete only with v13b 16, only with v13 9; exact McNemar p = 0.23.
- H-B2 **not met**: v13b is 0.05 below the detector (limit 0.03); +0.04 over v13 (McNemar 5:1, p = 0.22).
- Direction is consistent but not significant; per run v13b 0.89 / 0.84 / 0.83, v13 0.82 / 0.82 / 0.83.
- All failures, both caps, are "assessment rejected after maximum corrections" (repetition loops); 16 distinct cases fail
  at least once with 2,048, so a larger cap does not remove the loops. Complete labels differing from the detector: 0
  (v13) and 0 (v13b): the agent still never decides itself.
- Cost: latency +3%, energy +8% for v13b.

**Set E (secondary, v13b run on 17 Dec, not paired with the stored v13/v11 runs):** v13b 0.85 vs detector 0.86, v13 0.82,
v11 0.72; incomplete 10/300 vs 18/300; benign FPR 0.26 (= detector).

**Conclusion:** doubling the output cap moves the anchored agent closer to the detector (set F 0.83 -> 0.87, set E
0.82 -> 0.85) but the effect is not significant and the repetition loops remain. The anchored agent's accuracy is the
detector's minus its technical failures; a fix needs loop control (e.g. repetition penalties or shorter fields), not
a larger budget. Not tested here.
