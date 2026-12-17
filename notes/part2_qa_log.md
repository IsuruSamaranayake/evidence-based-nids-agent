# Part 2 quality assurance log

Development of the agent machinery was declared complete on 12 Dec 2026 (~13:20) and then deliberately NOT treated as
finished: before any evaluation run, five quality-assurance steps check that the agent is trustworthy.

| Step | What | Status |
|---|---|---|
| QA-1 | Tool correctness: each tool against an independent recomputation from the stored data | 9/9 checks pass |
| QA-2 | Information boundary: the agent cannot reach labels or addresses | 5/5 checks pass |
| QA-3 | All 6 development cases (validation split) with qwen3:1.7b, 2 with qwen3:4b | pending (user's laptop) |
| QA-4 | Validate the validator: manual labelling of every claim from the development runs | pending |
| QA-5 | Rerun / determinism: same case twice, same required tools, decision stability | pending |

## QA-1 and QA-2 (12 Dec 2026, ~14:10): `python src/qa/run_qa.py` -> results/qa/qa_report.md, 14/14 pass
- T1 inspect_traffic (30 test cases): observed values, benign medians, benign percentiles (recomputed as mid-rank),
  position vs the benign 5-95% range, benign category shares and class profiles (recomputed from training labels)
  all equal the tool output (tolerances: rounding of 4 significant digits / 0.05 percentile points / 1e-4).
- T2 run_intrusion_detector equals the Part 1 stored predictions on 200 test cases: same class for all; max score
  difference 5.0e-05 (4-decimal rounding); model ID 5class_rf-c7b89414e4e2.
- T3 explain_prediction (15 cases): base value + sum of contributions = model score (+-0.002); score equals the
  detector's score for the explained class; default class = predicted class; sorted by |contribution|; direction
  equals the sign.
- T4 retrieval: topic=connection_state ranks the Zeek definition of the case's own state first for every state in
  the test set; topic=<class> returns at least one passage of that class in the top 3 (4 classes x 5 cases);
  returned text is verbatim (a prefix when clipped).
- T5 evidence IDs are unique; evidence.json = union of the per-call files = IDs logged in the trace.
- T6 refused: unknown case, unknown feature, unknown topic, over-long query, and a TRAINING-split case.
- T7 validator on 9 synthetic claims (right / wrong value, SHAP sign right / wrong, magnitude contradiction,
  class mismatch, unknown ID, no ID): all verdicts as expected.
- B1 agent source (docstrings and comments excluded) never references label files or label columns.
- B2 during toolbox setup and a full investigation the agent opens no label file (file opens recorded).
- B3 tool outputs of 20 cases contain no IP address, no address/uid field and no attack sub-type label.
- B4 case IDs are opaque: label distribution vs case-ID decile, chi-square p = 0.514.
- B5 the trace records show_addresses = false.

Test-code errors found and fixed while building QA (not agent errors): B3 first flagged every case because
"src_ip" matched the feature name src_ip_bytes, and "ftp" (an attack sub-type) is also the real observed Zeek
service of FTP flows; the check now looks for address fields / IP patterns, and treats a label word that equals the
case's observed service or protocol as a real field.

## QA-3 (12 Dec 2026, 13:37-18:00): development cases
- qwen3:1.7b, 6 validation cases (`results/evaluation/agent_qwen3_1.7b__dev`): all 6 complete; decisions correct on
  5/6 (wrong on C123460, benign flagged bruteforce like the detector); agent decision equal to the detector's on 6/6;
  105/105 references resolve; validator unsupported-claim rate 13/32 = 0.41; mean latency 436 s (SD 95); mean prompt
  tokens 25,961, completion 1,304; peak memory 1,826 MB; energy 0.0030 kWh (n = 5, first case not recorded by the
  per-case tracker, fixed afterwards by one tracker per run with one task per case; tested: 3/3 cases recorded).
- qwen3:4b, 2 validation cases: both incomplete. Call 1 took 335-353 s (525-757 completion tokens of narration before
  two tool calls); call 2 exceeded the 600 s request timeout. Decision: 4B dropped as baseline (see Part 4 plan).
- Evaluation crash at the summary step (statistics over a missing energy value) fixed; no case data was lost because
  rows are saved per case.

## QA-5 and baseline smoke test (12 Dec 2026, 18:32-19:30)
- Verbose baseline (`agent_qwen3_1.7b_verbose`) on C031164: `INV-20261212T130204-d24636`, complete, accepted on the
  first attempt, 558 s, 37,502 prompt + 1,179 completion tokens (compact development runs: mean 25,961 prompt).
- Rerun (`python src/investigate.py --rerun .../INV-20261212T082224-2c29b7`): `INV-20261212T135204-a1a1ee`. Same four
  required tools executed, same decision (attack / bruteforce). PASS for the PDF requirement. The path differed
  (8 vs 7 tool calls, different second and third knowledge topics, one invalid argument refused); the configuration
  also differed (context 4096 at the original run, 8192 at the rerun), so this is not a pure determinism test; the
  planned repeat of 5 cases measures run-to-run variation.
- Gaps found and fixed before evaluation (harness 2-phase-v9):
  (1) In both runs the agent used its three knowledge searches on connection_state, web and flood and never looked
      up the predicted class (bruteforce), so its brute-force claims could not be supported; the end-of-phase
      reminder could not fire once the limit was used. Now the last search is reserved: if the predicted class has
      not been looked up and one search is left, other topics are refused (logged `reserved_retrieval`). Tested with
      a scripted policy that prefers other topics: searches connection_state, web, then the refused flood is replaced
      by bruteforce.
  (2) In verbose mode, dst_port was compared with benign percentiles ("port 21 below the benign 5th percentile"),
      which is meaningless for a port number. dst_port is now excluded from percentile comparisons (it stays in the
      record), as in the compact mode.
- QA suite re-run after the changes: 14/14 pass.

## Provenance added (12 Dec 2026, ~19:55; still harness 2-phase-v9)
- Correction: the trace field `llm.digest` written so far held the GGUF file-type code (15 = Q4_K_M), not a model
  identity. Now recorded: `model_digest` (from Ollama /api/tags), `model_id_short`, `gguf_file_type`.
- Every trace start now records `provenance`: SHA-256 (first 16 hex) of the agent code (src/agent/*.py), the
  configuration, the detector model file, the knowledge collection and the feature file. Check: the detector
  fingerprint c7b89414e4e2... equals the Part 1 model ID.
- After the first LLM call, `runtime_placement` records where Ollama runs the model (total size, size in GPU
  memory, GPU share, context length).
- Diagnostic mode checked with the scripted policy: explain_prediction fails, the harness asks for it (fails again),
  and rejects every assessment that does not decide insufficient_evidence; the investigation is closed incomplete.

## Full code review before evaluation (12 Dec 2026, 19:45-20:30) -> harness 2-phase-v10
Every agent-related source file was read in full. Findings and fixes:
| # | Where | Finding | Fix |
|---|---|---|---|
| 1 | evaluate_agent | an exception inside one investigation stopped the whole (unattended) run | caught; traceback saved to run*/crashes/; case not recorded (a restart retries it) |
| 2 | evaluate_agent | if the model server is down, every remaining case was recorded as an abstention and then skipped on resume | connection failures (not timeouts) are not recorded; wait 60 s; stop after 3 with a message. Tested with a dead endpoint: 3 cases, nothing recorded, clean stop |
| 3 | harness | the writing prompt listed EVERY failed tool call (including a mistyped call later repeated successfully) next to the rule "if a required tool failed, decide insufficient_evidence", which could push the agent to abstain wrongly | only required tools that never succeeded are listed (UNAVAILABLE REQUIRED EVIDENCE) |
| 4 | tools | detector output scale described as "fraction of tree votes"; scikit-learn RandomForest averages the trees' leaf class probabilities | wording corrected |
| 5 | validator | whole numbers were accepted after rounding ("1" matched 0.6048) | rounding only to decimals actually written; whole numbers within 1% |
| 6 | harness | evidence-index lines cut at 240 characters (the port-profile line lost classes) | class-profile lines up to 460, others 260 |
| 7 | plan | budget semantics (writing phase: up to 3 more calls, up to 1.5 x time) were not documented | documented in the Part 4 plan |
| 8 | plan | peak memory excludes the GPU share of the model | documented |
- QA suite after the fixes: 14/14 pass.
- Smoke tests on v9 (before fixes 3-6), case C123460: normal mode complete (decision attack/bruteforce, wrong as before;
  reserved_retrieval fired: "probe" refused, "bruteforce" looked up). Diagnostic mode: explain_prediction failed twice;
  first submitted decision "attack" was rejected by the harness, corrected decision insufficient_evidence; no SHAP
  evidence cited; status incomplete. Plan H3 extended with "first decision" (spontaneous vs enforced honesty).

## Final smoke tests on v10 and last change (12 Dec 2026, 20:07-20:45) -> harness 2-phase-v11
- v10 normal mode, C123460 (`agent_qwen3_1.7b__smoke2`): complete, accepted on the first attempt; reserved retrieval
  enforced (flood refused, bruteforce looked up); decision attack/bruteforce (wrong; anchoring).
- v10 diagnostic, C123460: explain_prediction failed twice; first decision "attack" rejected, corrected to
  insufficient_evidence; no SHAP cited; status incomplete. 14 LLM calls: after per-tool limits were reached the model
  kept requesting the same tool (5 refused calls), reaching 12 of the 14 allowed evidence-phase calls.
- v11: a tool whose per-tool limit is reached is removed from the tools offered to the model (logged
  `tools_offered`). Scripted test that keeps requesting searches: 3 searches, 0 refusals, menus 4 -> 3 -> 2.
