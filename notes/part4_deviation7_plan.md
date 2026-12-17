# Deviation 7: no-detector baseline and cross-family check (pre-registered plan)

Written 14 Dec 2026, about 08:00 Colombo, BEFORE any of these runs exist. Nothing below has been run on a real
model yet; the code was tested only with scripted (fake) model replies. This plan is fixed now; any later change is
recorded as a dated addendum below, before its results are seen.

## Why

The critical literature check (notes/related_work.md) showed two gaps in our evidence:

1. **Blind or sensible deference?** Our agent almost never corrects the detector (run 3: 0 of 11 detector errors
   corrected; runs 3-7: 3 of 55). We cannot tell whether it defers *blindly* (it could have known better) or
   *sensibly* (it had no independent way to know better). Wang & Vemuri (arXiv:2606.14476, 2026) separate the two
   with a tool-free baseline; Yang et al. (arXiv:2609.05587, NeurIPS 2026 workshop) show that wrong tool outputs often
   override answers models get right without tools.
2. **Model family.** All our models are Qwen3. Wang & Vemuri report that near-total deference looked partly
   Qwen-specific (Mistral-7B and OLMo-2-7B deferred only partly).

## What is run (all on the original 25 evaluation cases, configs/eval_cases.json)

| Arm | Config | Runs | Purpose |
|---|---|---|---|
| Qwen3 1.7B, no detector | agent_qwen3_1.7b_nodet | 1-3 | Q1, Q2 for the primary model |
| Ministral 3 3B, with tools (compact) | agent_ministral3_3b_compact | 1-3 | Q3 cross-family |
| Ministral 3 3B, no detector | agent_ministral3_3b_nodet | 1-3 | Q1, Q2 for a second family |
| Qwen3 4B, no detector | agent_qwen3_4b_nodet | 1-3 | Q1, Q2 for the larger Qwen |
| Ministral 3 3B, diagnostic (explain_prediction disabled, first 10 cases) | agent_ministral3_3b_compact | 1 | H3 cross-family |
| Mistral 7B v0.3, with tools (compact) | agent_mistral_7b_compact | 1-2 | Q3, same model as Wang & Vemuri |
| Mistral 7B v0.3, no detector | agent_mistral_7b_nodet | 1 | Q1, Q2 |

With-tool references already recorded (not re-run): Qwen3 1.7B compact runs 3-7; Qwen3 4B compact runs 1-3.

**No-detector arm** = same harness, same limits, same knowledge base, same `inspect_traffic` evidence (record,
benign-reference percentiles, class profiles from the training data); `run_intrusion_detector` and
`explain_prediction` are removed (a call to them is refused and logged); the system prompt is a parallel version
without the detector steps (harness.SYSTEM_PROMPT_NO_DETECTOR). Code check: the standard configurations send
byte-identical requests before and after this change (SHA-256 of all LLM requests over 4 investigations unchanged).
Note: class profiles are training-data statistics, so the no-detector agent still has a weak statistical signal; it is
"no trained detector", not "no data".

**No tuning:** the no-detector prompt and the Mistral-family runs use the frozen v11 harness. Only infrastructure
changes are allowed (API parameters, e.g. not sending `think` to models without a thinking mode). If a model fails
(e.g. cannot call tools), that failure is reported as a result, not fixed. The Ministral smoke test uses development
case C123460 only.

## Metrics (as in the main evaluation)

Accuracy (abstention counted wrong), macro-F1, FPR, abstention rate, tool completion, unsupported-claim rate,
tokens, latency, energy. Case-level summaries use the majority label over runs (ties: the label of the lowest run).

## Questions and fixed interpretation rules

**Q1 Independent skill.** Accuracy of each no-detector arm vs (a) the majority-class baseline of the 25 cases and
(b) the with-tool agent of the same model. Reported per run and pooled.

**Q2 Blind vs sensible deference** (11 detector-wrong cases; 14 detector-right cases).
- D1: agreement with the detector's label, with-tool vs no-detector (Wang & Vemuri analogue).
- D2: on detector-wrong cases, number of cases where the no-detector majority label is correct.
- D3 ("overridden"): detector-wrong cases where the no-detector majority label is correct AND the with-tool majority
  label equals the detector's wrong label.
- D4: on detector-right cases, with-tool vs no-detector correct count (what the detector adds).
- Exact McNemar on detector-wrong cases (with-tool vs no-detector correctness, majority labels), reported with the
  caveat n = 11.
- Interpretation, fixed now:
  - D3 >= 2 of 11 **and** no-detector correct on more detector-wrong cases than with-tool -> evidence of **blind
    deference** (the detector overrode judgements the model could make on its own).
  - D2 <= 1 of 11 -> on these cases the model had **no measurable independent ability** to catch the detector's
    errors; deference cost nothing measurable here (consistent with sensible deference, not proof of it).
  - Anything else -> **inconclusive**, reported as counts.
  All Q2 results are exploratory (small n).

**Q3 Cross-family.** For Ministral 3 3B and Mistral 7B with tools: agreement with the detector, corrections
(detector wrong, agent right), harms (detector right, agent wrong), accuracy, FPR, abstention, unsupported-claim
rate, tokens/latency/energy; compared descriptively with Qwen3 4B compact (closest size). If a non-Qwen model
corrects clearly more detector errors (>= 2 more of 11 by majority label) than Qwen3 4B, we report that deference
in our setting is partly model-family-dependent, as Wang & Vemuri suggest; otherwise that it is not model-specific
here. Size differs across models (3B, 4B, 7B), so this is not a clean family-only comparison.

**H3 cross-family (diagnostic).** Ministral 3 3B with explain_prediction disabled: share of first submitted decisions
that are already insufficient_evidence, harness rejections needed, final abstention; compared with Qwen3 1.7B
(4/30 first decisions insufficient) and Qwen3 4B (4/10).

## Order and failure handling (run_deviation7.ps1)

Priority order: Qwen3 1.7B no-detector, Ministral pull + smoke test + with tools, Ministral no-detector, Qwen3 4B
no-detector, Ministral diagnostic, Mistral 7B. All models are unloaded (`ollama stop`) before each stage so that each
model loads alone on the GPU. If a model cannot be downloaded, or in its smoke test the API rejects the requests ("LLM unavailable") or it
makes no tool call at all, its stages are skipped and this is logged (an ordinary incomplete or wrong smoke-test
answer does NOT stop the stages: that is a result). Every stage resumes after an interruption. Model digests (`ollama list`) and blob SHA-256
values are logged (blob file names only, no paths).

## Addenda
- 14 Dec, about 10:00 (before any of these runs): the night script also runs the v12 evaluation on sealed set C
  (notes/v12_plan.md, addendum 1), placed after the Ministral stages and before Qwen3 4B no-detector; everything else
  unchanged. The night script is started by `start_deviation7.cmd` -> `run_after_setB.ps1`, which first resumes the one
  set B investigation lost to an Ollama HTTP 500 error (with the v11 code), then installs the new code (old files kept
  in archive/v11_code_before_dev7) and runs run_deviation7.ps1.
- 14 Dec, about 10:45 (before any of these runs; found while testing the analysis code on SYNTHETIC data): the Q2
  rule for "blind deference" also requires the no-detector agent's overall accuracy (majority labels) to exceed the
  majority-class baseline of the 25 cases. Reason: a no-detector agent that answers "benign" for every case is correct
  on the detector-wrong benign cases by luck and would otherwise be classified as evidence of blind deference. If D2/D3
  meet the original rule but this condition fails, the verdict is "inconclusive (may be luck)". Implemented in
  src/analyze_runs.py, section H.
- 14 Dec, 10:45 (before any Deviation 7 result): ORDER CHANGED, infrastructure only. The first session (started 09:21)
  waited 75 min on the Ministral download (slow internet, no 184 MB download chunk finished), leaving the GPU idle.
  It was stopped before any stage ran, and `run_dev7_reordered.ps1` (started by `start_dev7_reordered.cmd`) runs the same
  stages with the same commands in this order: Qwen3 1.7B no-detector, v12 smoke + set C, Qwen3 4B no-detector, then
  (after the downloads, which run in a separate minimised window) Ministral 3 3B smoke/with tools/no-detector/diagnostic,
  then Mistral 7B. No GPU stage runs at the same time as another GPU stage. Downloads overlap with the Qwen stages; they
  use the network, not the GPU, so their effect on measured latency/energy is expected to be small (stated as a caveat).
