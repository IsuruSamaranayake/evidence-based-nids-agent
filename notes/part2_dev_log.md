# Part 2 development log

Observations made while building and testing the agent. Each entry records what was run, what was seen and
what was changed. Times are Sri Lanka time (UTC+05:30).

## 12 Dec 2026, 08:55-09:12: first real-LLM run (old single-phase harness)
- Run: `python src/investigate.py --config configs/agent_qwen3_1.7b.json --case C020832` on the Windows laptop
  (Ollama 0.40.22, qwen3:1.7b Q4_K_M, model ID 8f68893c685c). Investigation `INV-20261212T032518-373ff5`.
- Phase that worked: the model called all four tools correctly in its first response (parallel tool calls).
- Failure: three submit_assessment attempts without evidence IDs in the nested schema; the harness rejected
  each one and closed the investigation as incomplete after the 900 s budget (1,003.6 s, 7 LLM calls,
  34,540 prompt + 2,155 completion tokens). The harness behaved as designed: no unsupported report was accepted.
- Causes: (1) nested submission schema too hard for a 1.7B model; (2) verbose JSON tool output (~9,800 characters
  for four calls); (3) slow generation on the laptop (~3 tokens/s).
- Gap found in the audit trail: the trace stored only part of each LLM response, so the failed submissions
  could not be inspected afterwards.

## 12 Dec 2026, ~09:40-09:47: two-phase harness
- Phase 1 (evidence gathering, tool calls) and phase 2 (assessment writing as JSON under a schema enforced by the
  model server, from a compact evidence index). Tool results are shown to the LLM as one line per evidence item.
  Every LLM call's raw output is now logged. num_ctx reduced 8192 -> 4096 to fit the 8 GB laptop.
- Tested with the scripted (non-LLM) policy: complete, 0 submission problems (`INV-20261212T041133-5be9a7`).
  Not yet tested with the real model.

## 12 Dec 2026, ~10:55: parametric-knowledge check (motivates retrieval)
- Asked qwen3:1.7b directly, without tools (llama.cpp b13171, same GGUF file, temperature 0, thinking off):
  "In two sentences, what does Zeek conn_state S0 mean for a TCP connection?"
- Answer: "Zeek conn_state S0 indicates that the connection is in the "established" state, meaning the initial
  handshake has been completed, and the two endpoints are now actively exchanging data. It also means the
  connection is fully formed and ready for data transmission."
- This is wrong. Zeek's definition (knowledge passage ZEEK-CONN-STATE-S0#p1, verbatim from
  base/protocols/conn/main.zeek): "S0: Connection attempt seen, no reply." S0 is the typical state of SYN-flood
  and scan traffic, so this error would invert the interpretation of the evidence.
- Implication: the small model's own knowledge is not reliable for protocol semantics; definitions must come from
  retrieved, citable passages. This supports making retrieve_security_knowledge a required tool.
- Speed in the Linux workspace: model load 54 s; 9.6 prompt tokens/s and 8.5 generated tokens/s on this request.

## 12 Dec 2026, 10:54-11:03: second real-LLM run (two-phase harness, v1)
- Investigation `INV-20261212T052420-7bfbd0`, case C020832 (TCP, conn_state S0, history "S", 5 originator packets,
  0 responder packets, dst_port 21114; detector: bruteforce 0.67, benign 0.2764; true label benign).
- Hardware placement (`ollama ps`): qwen3:1.7b, 1.9 GB, 67%/33% CPU/GPU (NVIDIA MX), context 4096.
- 518 s, 13 LLM calls, 10 tool calls, 39,404 + 2,011 tokens. Phase 1 called the required tools in two LLM calls.
- Failures: (1) the same knowledge query repeated six times (identical results) until the 10-call budget;
  (2) one explain_prediction call with an invented case_id ("INV-...-T10"), refused by the budget;
  (3) phase 2 cited shortened IDs ("E05" instead of "E05.ZEEK-CONN-STATE-S0#p1"); all three attempts rejected.
- The agent's own decision was insufficient_evidence (the detector's was the wrong label bruteforce), but some of
  its statements were wrong in meaning, e.g. "conn_state S0 ... is a normal part of the TCP connection process"
  and "excessive SYN packets" (5 packets were observed). Such errors are semantic: structural checks cannot catch
  them, so the manual audit is needed.

## 12 Dec 2026, ~11:05: harness v2 changes
- Duplicate tool calls (same tool and arguments as an earlier successful call) are not executed; the agent is told
  which call already returned that evidence. Logged as `duplicate_call`.
- Per-tool limits: retrieve_security_knowledge 3, explain_prediction 2, inspect_traffic 2, run_intrusion_detector 1.
- Case scope: a tool call whose case_id differs from the investigated case is refused (`scope_violation`).
- Phase 2: evidence_ids are restricted by the JSON schema (enum) to the IDs in the evidence index, so an invalid ID
  cannot be generated. Consequence for evaluation: reference resolution becomes ~100% by construction and is no
  longer informative on its own; the numeric, SHAP-direction and knowledge checks and the manual audit carry the
  evidence-quality assessment. Repeated passages appear once in the index.
- Correction: the SHAP evidence item described the method as "interventional"; with no background data,
  TreeExplainer uses the path-dependent algorithm. Text corrected.
- Scripted policy fixed for the separate phase-2 context (test code only).

## 12 Dec 2026, 11:09-11:16: third real-LLM run (harness v2): first complete investigation
- Investigation `INV-20261212T053901-3bbec4`, case C020832. Complete in 413 s (7 LLM calls, 6 tool calls,
  21,643 + 1,570 tokens). The duplicate-call guard fired once; 14/14 cited references resolved.
- Decision attack / bruteforce / high (wrong: true label benign; equal to the detector's wrong label).
- Validator: 4 of 7 claims unsupported (security statements without a passage; a value quoted from evidence that
  was not cited). One validator false positive: the "3" in "3-way handshake" was flagged as an unsupported number.
- Semantic errors NOT caught by the validator: "brute force attack ... with a high number of login attempts" (5 SYN
  packets, 0 replies: no login was possible); "S0 ... suggests brute-forcing login credentials" (S0 = no reply);
  "high rate of packets (src_pkt_rate = 1.218)" (about 1 packet/s is low). The agent anchored on the detector's label
  and rationalised it (automation bias) instead of testing it against the evidence.

## Methodological correction: development vs evaluation cases
- C020832 is one of the 25 evaluation (test) cases and was used for three development runs. To keep the evaluation
  unbiased, it is replaced in `configs/eval_cases.json` by C012641 (same group "difficult" benign; separate seeded
  draw, seed 4242; reason recorded in the file). The original list is kept at
  `results/evaluation/eval_cases_v1_original.json`. The other 24 cases are unchanged.
- From now on the agent is developed only on validation cases: `configs/dev_cases.json` (6 cases, seed 7, built by
  `src/select_dev_cases.py`), including a benign flow predicted bruteforce (C123460) and a true SSH brute force
  (C004212), so that every change is checked against both false positives and missed attacks.

## Harness v3 changes (12 Dec 2026, ~11:30)
- inspect_traffic adds training-class profiles (`data/processed/class_profiles.json`, built by
  `src/build_class_profiles.py` from TRAINING labels only): for the observed proto, service, conn_state and
  dst_port, the share of training flows of each class with that value, plus each class's most common ports.
  Purpose: give the agent facts to test the detector's prediction against, rather than only the prediction.
- Procedure step 4 rewritten: test the prediction against the evidence (does the predicted mechanism require
  something that was not observed, e.g. a server reply or an authentication service?).
- Validator: hyphenated counts ("3-way", "5-class") are no longer treated as measured values.

## 12 Dec 2026, 11:34-11:57: development runs on validation cases (harness v3, first try)
- C123460 (benign, detector bruteforce 0.6048): `INV-20261212T060449-5ce233`, 669 s, incomplete. Three assessment
  attempts rejected for the same problem: security_interpretation cited no knowledge passage.
- C004212: `INV-20261212T061811-4e2230`, 561 s, incomplete: Ollama request timed out (300 s) while writing the
  assessment. Generation runs at ~3.5 tokens/s; assessments were 645-725 tokens.
- Both runs: (a) the knowledge query was copied verbatim from the example in the tool description
  ("TCP SYN flood half-open connections S0"), whatever the traffic; (b) explain_prediction was called with
  target_class "web" in the same turn as the detector, i.e. before the model could know the prediction.
- C004212 turned out to be HTTPS traffic (tcp/ssl, port 443) labelled bruteforce: session-level label noise, so a
  poor development case for "recognise a real brute force".
- Lessons: a small model copies examples literally; a requirement that is only stated in the prompt (cite a passage)
  is not reliably followed, while one enforced by the output schema is.

## Harness v3 changes (12 Dec 2026, ~12:05)
- No example query in the tool description; the procedure asks for a query written from this case's evidence.
- explain_prediction: if the model passes a target_class before it has seen the detector result, the class is
  removed and the predicted class is explained (logged as `argument_overridden`).
- Assessment schema: security_interpretation items have a separate passage_ids field (enum = retrieved passage IDs,
  at least one), merged into evidence_ids by the harness. Fewer, shorter items (key findings 2-4, interpretation
  1-2, alternatives and limitations 1-2, one sentence each); phase-1 summary limited to 120 words.
- LLM request timeout 300 -> 600 s (all configurations).
- Development bruteforce case replaced by C031164 (FTP brute force, detector correct, margin 1.0): selection now
  requires service ssh or ftp (an observable field) for that situation.

## 12 Dec 2026, 12:02-12:10: C123460 with harness v3: format solved, reasoning anchored
- `INV-20261212T063236-2832b2`: complete in 429 s, assessment accepted on the first attempt, 20/20 references
  resolve; knowledge queries written from the case (no copied example). One scope_violation (wrong case_id) refused.
- Decision attack / bruteforce / high: the detector's (wrong) label again. Claims called packet counts "large" and
  a "significant deviation from benign" although the cited evidence says src_pkts and dst_pkts are within the
  benign 5-95% range; a brute-force claim cited a passage on Application Exhaustion Flood (T1499.003).
- Conclusion: with schema enforcement the 1.7B model produces well-formed, traceable assessments, but it anchors on
  the detector and rationalises it. To be tested: whether the 4B model reasons better (the baseline/efficiency
  question).

## Validator additions (12 Dec 2026, ~12:20)
- M (magnitude): a statement that calls a cited, mentioned feature high/large/excessive (low/small) is unsupported
  if that feature's evidence places it within (or on the other side of) the benign 5-95% range.
- C (class match): if a statement names exactly one attack class, at least one cited passage must relate to that
  class (passage metadata related_class) or be class-neutral (Zeek definitions).
- Re-validation of all investigations so far: M and C flag exactly the two errors above and nothing else
  (small sample; to be checked against the manual audit during evaluation).
- Portability fix: traces written on Windows stored result_file with backslashes, so validation failed on Linux.
  New traces store forward slashes; the validator accepts both.
- The unsupported-claim rate of INV-20261212T063236-2832b2 changes from 1/5 to 3/5 under the stricter validator.

## 12 Dec 2026, 12:12-12:26: C031164 (true FTP brute force), 1.7B, harness v3
- `INV-20261212T064217-ea18c7`, 829 s, incomplete. Detector: bruteforce 1.0; tcp/ftp, SF, port 21.
- The guessed target_class "probe" (same turn as the detector) was removed by the harness (argument_overridden).
- Knowledge query copied the INSTRUCTION text literally ("observed service, destination port and connection state,
  and the attack class the detector predicted. Then, if useful, ..."). After the example query was removed, the
  model copied the procedure sentence instead.
- Phase 2: all three attempts degenerated into repeating evidence IDs ("E04.CAPEC-486#p1", "E04.CAPEC-482#p1", ...)
  until the 1,024-token output limit, producing truncated, invalid JSON.

## Harness v4 (saved 12:29): bounded output
- Assessment schema bounds: evidence_ids at most 4 per key finding; passage_ids at most 2 and evidence_ids at most
  3 per interpretation; statements and free-text items at most 300 characters. (This edit was made in a session
  turn that was interrupted; the saved file was checked afterwards: it parses and contains all earlier fixes.)

## Harness v5 (12:40): topic-based retrieval
- retrieve_security_knowledge now takes topic (bruteforce, flood, probe, web, connection_state) and case_id; the
  tool builds the search text from the topic's terms plus this case's observed proto, service and conn_state.
  Optional extra keywords (at most 12 words). Reason: the 1.7B model copied the example query, then the instruction
  text. The agent still decides WHAT to look up; retrieval no longer depends on its query writing, and is
  reproducible. The tool returns the query actually used (summary.query_used), so the trace shows it.
- Runs in progress when files change keep the code they loaded at start: C123460 with qwen3:4b
  (`INV-20261212T065850-78f255`, started 12:28) uses harness v3.

## 12 Dec 2026, 12:28-12:53: C123460 with qwen3:4b (harness v3 at start)
- `INV-20261212T065850-78f255`, 1,474 s, incomplete (time budget exhausted during assessment writing); 4 LLM calls,
  3 tool calls, 10,638 + 2,034 tokens. Generation ~1.7 tokens/s (call 3: 952 tokens in 560 s).
- The 4B model narrated its plan as plain text before every tool call ("Okay, let's tackle this step by step...",
  300-950 tokens; thinking mode was off, this is ordinary content), called one tool per turn, and used a wrong
  argument name (`class`), which was rejected as invalid input.
- Its reasoning used the evidence more than the 1.7B model's: it noticed that src_pkt_rate = 22,270 packets/s is
  above the benign 95th percentile (1,182). Its assessment put evidence IDs inside the statements and was rejected
  because explain_prediction and retrieve_security_knowledge had not succeeded (required-tool rule).
- Note for interpretation: src_pkt_rate = src_pkts / (duration + 0.001) becomes very large for very short flows,
  so a high value can reflect a short duration rather than a high sustained packet rate.

## Harness v6 (12:58)
- Evidence gathering: "respond with tool calls only; no plans or explanations between tool calls".
- Time budget 900 -> 1800 s per investigation for ALL configurations (the 4B model cannot finish in 900 s on the
  8 GB laptop; an investigation that cannot finish gives no information on its quality). Configurations still
  differ only in model and name.
- Removed `copied_query_hint` / `query_rejected` (an earlier guard against copied query text from an interrupted
  turn): it treated an empty query as copied and blocked topic-based retrieval. Superseded by topic retrieval.
- Scripted check on C031164: topic=bruteforce retrieves ATTACK-T1110.001 (Password Guessing) and ATTACK-T1110;
  complete, VALID.

## 12 Dec 2026, 13:05-13:19: development check with harness v6: both complete
- C031164 (true FTP brute force): `INV-20261212T073522-30d131`, complete, accepted on the first attempt, 434 s,
  19/19 references resolve. Decision attack / bruteforce (correct). Guards fired as designed: guessed target class
  removed, repeated inspect_traffic not executed.
- C123460 (benign, detector bruteforce 0.6048): `INV-20261212T074322-860e86`, complete, accepted on the first
  attempt, 345 s, 14/14 references resolve. Decision attack / bruteforce (wrong; detector anchoring persists).
  Validator caught values not in the cited evidence (33, 290) and a "high" ratio that is within the benign range.
- Exit criteria for development met (both investigations complete; assessments well-formed and traceable).
  Remaining errors are reasoning errors of the model; they are measured in the evaluation, not tuned further.

## Final development changes before evaluation (v7, ~13:35)
- Validator C tightened: a claim about attack class X must cite a passage related to X; class-neutral Zeek
  definitions alone no longer count. Re-validation: C031164 3/5 unsupported (was 1/5), C123460 3/4 (was 2/4).
- Observed cause: the agent did not look up the predicted class (C031164 queried connection_state and web).
  Harness: if the detector predicts an attack class and no retrieval used that topic, the agent is reminded once
  before finishing (only if its retrieval limit allows); logged as nudge "retrieve_security_knowledge(topic=...)".
- evaluate_agent.py: results saved after every case (run*/rows.jsonl) and resumed when restarted; CodeCarbon in
  offline mode (country LKA) so no network lookup can stall a run; energy (kWh) is unaffected.
- run_overnight.ps1: (1) 1.7B on the 25 evaluation cases, (2) diagnostic run with explain_prediction disabled on
  the first 10 cases, (3) 4B on the 25 cases. Log: results/evaluation/overnight_log.txt.
- Development is frozen from here: harness 2-phase-v7. Any later change would require re-running the evaluation.
