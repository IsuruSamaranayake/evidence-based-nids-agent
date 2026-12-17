# Size test: Qwen3-0.6B (plan, written 16 Dec 2026 00:20, before any run of this model)

**Question.** Within one model family (Qwen3), how does agent size affect accuracy, deference to the detector and
claim support? Existing points: 1.7B (main model) and 4B; this adds 0.6B. (8B is not downloaded.)

**Same set-up as the other models.** Frozen v11 harness, compact tool output; configs
`agent_qwen3_0.6b_compact.json` and `agent_qwen3_0.6b_nodet.json` differ from the 1.7B configs only in model and name.

**Runs (in order).** (1) smoke test on development case C123460 (1 investigation): if it does not complete with at
least one tool call, the rest is skipped and reported as "too small to follow the protocol". (2) Set A with the
detector, 3 runs. (3) Set A without the detector, 3 runs. (4) Set D (100 random cases), 3 runs, if time allows.

**Measures.** As for the other models: accuracy, macro-F1, abstention, incomplete rate, agreement with the detector,
Deviation 7 quantities (D1-D4, verdict by the fixed rule incl. the baseline guard), validator v1 and v2
unsupported-claim rates, tokens, latency, energy. Comparison table across 0.6B / 1.7B / 4B (and Ministral 3B as the
other family). Descriptive; no new hypothesis.

**Note on comparability.** Qwen3-4B was run on set A only (with and without the detector); Ministral 3B on set A
(with/without, diagnostic) and set D; Qwen3-1.7B on all sets. The cross-model table therefore uses set A (and set D
where available).
