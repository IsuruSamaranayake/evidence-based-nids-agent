# Set D: typical-traffic check (plan, written 14 Dec 2026 ~23:50, BEFORE any run on these cases)

**Why.** Sets A-C were chosen to be difficult (detector correct on 14-15 of 25), so the agent's accuracy there does not
describe typical traffic. This was listed as a limitation. Set D answers: on a simple random sample of the test split,
does the agent keep the detector's accuracy, how often does it raise false alarms on benign traffic, and how often
does it abstain?

**Cases.** `configs/eval_cases_setD_typical.json`, built by `src/select_eval_cases_typical.py` (seed 45): simple random
sample of 100 test cases, natural class mix, excluding every case used before. Class mix: flood 39, probe 19,
benign 19, web 18, bruteforce 5. The detector is correct on 97/100 (expected for typical traffic).

**Configuration.** Frozen v11 agent, Qwen3-1.7B, compact tool outputs (`configs/agent_qwen3_1.7b.json`), label
`setD`, 3 runs, same code fingerprints as sets A-C. Nothing is tuned on set D.

**Measures (descriptive; no hypothesis is tested).** Per run and majority vote over runs (ties -> lowest run):
accuracy and macro-F1 vs the detector (paired McNemar), agreement with the detector, abstention rate, FPR on the 19
benign cases, unsupported-claim rate, tokens, latency, energy. On the 3 detector errors: corrected / repeated /
abstained (too few for any test).

**How it will be reported.** One sentence in Results and a table row in the appendix: "On 100 randomly sampled test
connections the agent ..." Whatever the result, it is reported. If the run is incomplete by the morning, the runs
that finished are reported and the rest stated as not run.

**Addendum (14 Dec 23:58, before any set D case was run; the 23:40 start stopped at the warm-up because the charger
was not connected, so no case was recorded).** Second model family on set D: Ministral 3 3B, compact
(`configs/agent_ministral3_3b_compact.json`), 3 runs, after the 3 Qwen3-1.7B runs; same measures, reported as
exploratory. Ministral cases on which the local server returns HTTP 500 are reported as runtime failures, as in
Deviation 7. A model download (`ollama pull mistral:7b`) may run at the same time; it uses network and disk, not the
GPU, so latency and energy on set D are not compared with other sets.
