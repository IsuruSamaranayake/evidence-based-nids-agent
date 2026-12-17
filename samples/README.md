# Sample investigations

Three complete investigations, copied unchanged from stored evaluation runs. Samples 1 and 2 come from the
pre-registered run (set A, configuration `agent_qwen3_1.7b` = compact tool outputs, Qwen3-1.7B, run 3, 13 Dec 2026).
Sample 3 comes from the final, detector-anchored agent v13 on the sealed set E (16 Dec 2026). In sample 3 the
readable report is the harness's `report.md`, renamed `incident_report.md`. Each folder holds what the brief asks for:

| File | Content |
|---|---|
| `incident_report.md` | readable incident report (rendered from the assessment and the evidence) |
| `assessment.json` | machine-readable final assessment, status, required-tool status, resource use |
| `trace.jsonl` | execution trace written by the harness as calls happened (LLM calls, tool calls with call ID, arguments, status, duration, result file) |
| `calls/<call_id>.json` | full result of every tool call, referenced from the trace |
| `evidence.json` | every evidence item (evidence ID -> call ID, tool, kind, content) |
| `validation.json` | validator v1 result (used during the runs) |
| `validation_v2.json` | validator v2 result (added afterwards; stricter) |

Re-check a sample without running the model: `python src/investigate.py --validate samples/<folder>`.
Re-run the same case and configuration (needs Ollama and `qwen3:1.7b`):
`python src/investigate.py --rerun samples/<folder>`.

## sample1_attack_web_C114204: attack, complete

- Detector: web, score 0.9996 (margin 0.9993). True label: web. Agent: attack / web / high.
- Six tool calls: inspect, detect, explain (web), knowledge (web), knowledge (connection state), and a follow-up
  explanation of the alternative class bruteforce (score 0.0001; the follow-up was not needed at this margin).
- Validator v1: VALID, 0 of 5 claims unsupported. Validator v2: 1 of 5 unsupported. Key finding 3 calls the
  responder/originator packet ratio "high" and "inconsistent with the benign reference", but the cited evidence
  (`E01.pkt_ratio_dst_src`, 0.7692) lies within the benign 5-95% range.
- Manual note: the security interpretation cites CAPEC-469 (HTTP DoS) in support of an XSS reading. Neither
  validator checks whether a passage matches the specific attack named. This is the kind of error the human audit
  found and why both validator versions are reported.

## sample2_insufficient_evidence_C213396: conflicting evidence -> insufficient evidence

- Detector: benign, score 0.6006, second class bruteforce 0.3539 (margin 0.2467, below the 0.6 / small-margin
  rule in the agent's instructions). True label: bruteforce, so the detector is wrong.
- The agent did not repeat the detector's wrong label: it named the conflicting SHAP contributions and returned
  `insufficient_evidence` with a request for further analysis (packet captures, logs).
- Four tool calls. The agent did not explain the second class or look up bruteforce knowledge, which its
  instructions suggest for a small margin, and it retrieved web-attack passages that do not fit the case.
- Validator v1: VALID, 0 of 3 unsupported. Validator v2: 2 of 3 unsupported (the benign reading is not backed by
  the cited passages).

## sample3_v13_anchored_probe_C064980: final agent (v13), attack, complete

- Configuration `agent_qwen3_1.7b_anchored` (v13), sealed set E, run 1, investigation `INV-20261216T063833-f0e004`.
- Selection rule, fixed before reading any report: the first investigation in that run's `rows.jsonl` whose true
  class is probe, whose label is correct and whose status is complete. It was not chosen for quality.
- Detector: probe, score 0.9671 (margin at least 0.3), so the anchor rule required the decision to follow the
  detector; the `anchor` event in `trace.jsonl` records the restricted choices. Agent: attack / probe / high. True
  label: probe. Six tool calls, 31 s, 25.0k prompt tokens.
- Validator v1: NOT VALID, 4 of 5 claims unsupported. Validator v2: 5 of 5 unsupported. The label is right, but the
  reasoning is weak:
  - Finding 1 invents a "threshold of 0.3 used for classification". 0.3 is the harness's anchor margin, not a
    detector threshold.
  - Finding 3 calls 2 responder packets "high" and 6 originator packets "low", although both lie inside the benign
    5-95% range.
  - The alternatives and limitations repeat one sentence.
  This is the paper's main finding in one case: anchoring makes the decision safe, but the explanation is often
  not supported by the evidence.

These samples were chosen to show one decided attack and one abstention from the earlier agent, and one decision of
the final agent. They are typical of the agent's quality,
including its weaknesses. They were not chosen as its best outputs.
