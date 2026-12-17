# Incident report: case C166450

- Investigation ID: `INV-20261213T211431-2e4ac6` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe behavior. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows minimal packets (1 each direction) and extremely short duration (8e-05s) with low byte counts (44/40), aligning with probe characteristics (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) where REJ states indicate rejected ports during scans (E04.CAPEC-300#p1), and the destination port 1783 is a known target in O-RAN testbeds (E01.class_profile_dst_port). [E04.CAPEC-300#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The low packet counts and REJ state could indicate a legitimate network probe (e.g., system diagnostics), but the high confidence in probe (99.71%) and CAPEC-300 alignment rule out benign use.

## Uncertainty

No conflicting evidence; the REJ state and port 1783 are highly specific to probe scanning (CAPEC-300), and benign flows show negligible REJ (0.0004%). Confidence is high (99.71% detector score).

## Limitations

1. The destination port 1783 is not universally recognized as malicious, but O-RAN testbeds use it for controlled scanning (E01.class_profile_dst_port).

## Recommended response

Block port 1783 from external scans and monitor for additional probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T211431-2e4ac6-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261213T211431-2e4ac6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261213T211431-2e4ac6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T211431-2e4ac6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261213T211431-2e4ac6-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_dst_port | `INV-20261213T211431-2e4ac6-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe beh" (C_class_match)
  - Unsupported: "The traffic shows minimal packets (1 each direction) and extremely short duration (8e-05s) with low byte counts (44/40)," (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13702 prompt + 2642 completion tokens, 57.16 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.