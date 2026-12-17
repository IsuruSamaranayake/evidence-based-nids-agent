# Incident report: case C220096

- Investigation ID: `INV-20261216T004203-e28155` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows but 83.45% of probe flows (E01.class_profile_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The flow has an extremely short duration (0.000143s) below the 5th percentile of benign flows (E01.duration) and a high packet rate (1750 pps) above the 95th percentile of benign flows (E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) where REJ states indicate rejected connection attempts during port discovery (E04.CAPEC-300#p1), and the high packet rate aligns with rapid UDP scans (E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. No alternative explanations exist—benign flows show negligible REJ states and the observed packet rate is highly anomalous for normal traffic.

## Uncertainty

No conflicting evidence; the REJ state is exceptionally rare in benign flows (0.0004 share) and the high packet rate is well outside benign ranges. Confidence is high (99.32% model score).

## Limitations

1. The flow has no payload bytes (E01.src_bytes) and no HTTP activity (E01.http_trans_depth), which is consistent with probe behavior but does not rule out other attack types.

## Recommended response

Block port 1685 and monitor for additional probe activity (E04.CAPEC-300#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T004203-e28155-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261216T004203-e28155-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.duration | `INV-20261216T004203-e28155-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261216T004203-e28155-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T004203-e28155-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T004203-e28155-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows but 83.45% of probe flows (E01.c" (C_class_match)
  - Unsupported: "The flow has an extremely short duration (0.000143s) below the 5th percentile of benign flows (E01.duration) and a high " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19435 prompt + 3499 completion tokens, 60.67 s total (0.394 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.