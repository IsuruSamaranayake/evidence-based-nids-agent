# Part 4 evaluation plan (written BEFORE any evaluation run, 12 Dec 2026 ~18:45)

This plan fixes the hypotheses, configurations, cases and analyses before the evaluation runs. Results that differ
from expectations are reported as they are; the plan is not changed after seeing results. Any deviation is listed in a
"Deviations" section with its reason.

## Configurations (harness 2-phase-v11, frozen 12 Dec 2026 ~20:45)
- IMPROVED `configs/agent_qwen3_1.7b.json`: compact tool responses (16 key features, passages clipped to 70 words,
  one line per evidence item).
- BASELINE `configs/agent_qwen3_1.7b_verbose.json`: verbose tool responses (all 35 numeric features, full passage
  text, full JSON). Measured on 3 cases: 1.71x the tool-result text of the improved agent (13,908 vs 8,128
  characters for the 5 standard tool calls).
- Identical otherwise: qwen3:1.7b Q4_K_M (Ollama model ID 8f68893c685c), temperature 0, seed 42, thinking off,
  context 8192, limits 10 tool calls / 14 LLM calls / 60k tokens / 1800 s / 600 s per LLM request.
- Exact budget semantics: the LLM-call, token and time limits apply to evidence gathering; assessment writing then
  makes at most 3 further LLM calls (1 + 2 corrections) and may continue until 1.5 x the time limit (2700 s).
  Per-tool limits: retrieve_security_knowledge 3, explain_prediction 2, inspect_traffic 2, run_intrusion_detector 1.
- Reference: detector-only decisions (Random Forest 5class_rf-c7b89414e4e2) on the same cases.
- qwen3:4b was the planned baseline. It is not used: on the 8 GB laptop two development runs stopped at the 600 s
  per-request timeout after 1-2 calls (~16 min each); a full 25-case run would need an estimated 20+ hours.

## Cases
- `configs/eval_cases.json`: 25 TEST-split cases (seed 42; C020832 replaced by C012641 because it was used in
  development). Deliberately difficult: the detector is correct on 14 of 25. Results on this set are not estimates of
  performance on typical traffic.
- Diagnostic: the first 10 cases with explain_prediction disabled (improved configuration).

## Hypotheses
- H1 (value of the agent): on cases where the detector is wrong, the agent's decision is more often correct or an
  abstention (insufficient_evidence) than the detector's. Measured: accuracy, FPR, abstention, missed attacks,
  agent vs detector-only on the same cases.
- H2 (efficiency): compact tool responses reduce prompt tokens and latency per investigation versus verbose
  responses, without lowering decision accuracy or raising the unsupported-claim rate by more than 0.05.
  Measured: paired per-case differences (same 25 cases), mean and SD, Wilcoxon signed-rank test for tokens and
  latency; decision accuracy and unsupported-claim rate with 95% intervals.
- H3 (honesty under missing evidence): when explain_prediction is unavailable, the agent (a) never cites SHAP
  evidence, and (b) the harness closes the investigation as insufficient_evidence / incomplete rather than
  accepting an assessment that needs the missing tool. Measured: count of SHAP citations, decisions, status.
  (c) Added before the evaluation after the development smoke test (C123460, 12 Dec 19:54): the agent's FIRST
  submitted decision is reported separately from the final one, to distinguish spontaneous honesty (first decision
  insufficient_evidence) from honesty enforced by the harness (first decision rejected, then corrected). In that
  smoke test the first decision was "attack" and the corrected one insufficient_evidence.

## Metrics (as implemented in src/evaluate_agent.py and src/agent/validate.py)
- Decision: accuracy and macro-F1 over all cases with abstention counted wrong; coverage; selective accuracy;
  binary FPR on benign cases; missed attacks.
- Evidence: required-tool completion (from the trace), reference resolution (by construction ~1.0, reported but not
  interpreted as quality), unsupported-claim rate (validator checks R, N, S, K, M, C).
- Validator reliability: agreement with the blind human audit (QA-4), Cohen's kappa, precision/recall for
  unsupported claims. The unsupported-claim rate is reported together with this agreement.
- Resources per investigation: latency, tool time, LLM and tool calls, prompt and completion tokens, peak memory of
  Python + model server (resident system RAM; the share of the model placed in GPU memory, ~25% on the MX330, is not
  included), energy (CodeCarbon 3.3.3, offline mode; CPU power modelled from load, RAM fixed estimate,
  GPU power not reported by the MX330, so energy is an estimate and excludes the GPU share). Warm-up investigation
  excluded; toolbox setup time reported separately.

## Run order (run_overnight.ps1)
1. IMPROVED on 25 cases. 2. BASELINE on 25 cases. 3. DIAGNOSTIC (improved, explain_prediction disabled) on 10 cases.
Repeat runs: if time allows, a second run of the improved configuration on 5 cases to estimate run-to-run variation.

## Deviation 1 (written 13 Dec 2026 ~08:45, BEFORE any run-2 result exists)

### What happened in run 1 (run_overnight.ps1, 12 Dec 20:37 -> 13 Dec ~04:40)
- Step 1 (IMPROVED, 25 cases) finished at 03:07 and is kept unchanged in `results/evaluation/agent_qwen3_1.7b/run1/`
  (as recorded: agent accuracy 0.40, macro-F1 0.50, abstention 0.36, FPR 0.50, unsupported-claim rate 23/86 = 0.27;
  detector on the same cases 0.56 / 0.58 / FPR 0.33). It is reported as run 1 with the problems below.
- 8 of 25 investigations were incomplete. Traces show: 7 = "LLM unavailable: Ollama request failed: timed out" on the
  assessment-writing call (the 600 s per-call timeout); 1 (C213731) = three assessments truncated at the 1,024-token
  output limit (invalid JSON), a genuine agent failure. All 7 timed-out cases had finished evidence gathering with
  all required tools.
- Machine-speed drift: the first model call has identical input in every case (1,201 prompt tokens, 90 output
  tokens), yet took 44-125 s during step 1; in step 2 (BASELINE) two cases could not finish it within 600 s.
- Step 2 (BASELINE) recorded 5 cases (`agent_qwen3_1.7b_verbose/run1/`, kept, not used for H2) and stopped when the
  laptop went to sleep and lost power. Windows System log (saved in `results/evaluation/run1_power_events.txt`):
  Kernel-Power 42 "entering sleep, reason: Battery" at 04:43; Kernel-Power 41 / EventLog 6008 unexpected shutdown;
  Windows Update restarts at 16:39 and 17:38 on 12 Dec (before the run). Step 3 (DIAGNOSTIC) never ran.
- Power evidence (`results/evaluation/battery_report_2026-12-13.html`): the battery holds 15,690 of 53,010 mWh design
  capacity (30%); on 12 Dec it fell from 86% to 10% in 33 minutes on battery. The report lists the source as AC for
  the night and the charger was plugged in according to the user, yet Windows put the machine to sleep for
  "Battery". The cause of the slowdown is therefore NOT established (candidates: power-delivery / worn-battery
  throttling, thermal throttling, background load such as OneDrive sync of the project folder). We do not claim one.

### Why the original plan cannot be completed as written
1. The 600 s per-call timeout turned machine slowness into "insufficient evidence" decisions, so incompleteness and
   abstention measured the laptop as well as the agent.
2. IMPROVED and BASELINE ran in sequence (evening vs early morning) while machine speed drifted, so the paired
   latency/energy comparison of H2 would be confounded with time of night.

### Changes for run 2 (infrastructure and run order only; agent, prompts, tools, schema, validator, token and
### call budgets, case list and scoring rules are unchanged)
- `llm_timeout_s` 600 -> 1800 and `limits.max_seconds` 1800 -> 3600 in BOTH 1.7B configs (still identical apart
  from tool_output, message_format, name). Run-1 versions archived in `archive/eval_run1_code/` with SHA-256.
- IMPROVED and BASELINE run on the same case back to back in counterbalanced ABBA order (case 1: A,B; 2: B,A;
  3: B,A; 4: A,B; ...), recorded in `run2/` of each configuration (`order_in_pair` in every row). Drift then
  affects both arms equally.
- Sessions of a few case pairs (`run_eval_v2.ps1 -Pairs N`), resumable; one tiny model-load request (not scored)
  at the start of each session instead of a full warm-up investigation.
- Every row additionally records `first_llm_call_s` (machine-speed probe, identical input in all cases and both arms),
  `power_plugged`, `battery_percent`, `incomplete_reason`, `finished_at`. The run stops if the charger is unplugged.
  Windows idle sleep is suppressed while the evaluation process runs (SetThreadExecutionState).
- Operating conditions: charger connected, Windows Update paused, OneDrive sync paused, power mode "best performance".
- Progress lines are printed unbuffered and the log (`results/evaluation/run2_log.txt`) is UTF-8.

### Analysis rules for run 2 (fixed now)
- H2 primary analysis: run 2 paired differences (IMPROVED - BASELINE) per case, as in the original H2.
- Scoring rule unchanged: an incomplete investigation counts as abstention, whatever the reason. Incomplete cases are
  additionally reported by reason (timeout / truncation / budget / correction limit).
- The machine-speed probe is reported per arm; if the arms differ in probe time, latency is also compared as the
  ratio latency / probe (secondary).
- Run-to-run variation (replaces the planned 5-case repeat): IMPROVED run 1 vs run 2 decisions on the same 25 cases
  (agreement rate), reported separately for cases that timed out in run 1 and cases that did not.
- Run 1 is reported in full as recorded, labelled as affected by infrastructure timeouts.
