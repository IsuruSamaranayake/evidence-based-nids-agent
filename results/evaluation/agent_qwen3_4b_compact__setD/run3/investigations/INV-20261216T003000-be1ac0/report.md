# Incident report: case C162181

- Investigation ID: `INV-20261216T003000-be1ac0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (ZEEK-CONN-STATE-REJ#p1) is observed in this flow, which occurs in only 0.0004% of benign reference flows (E01.class_profile_conn_state). [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The connection duration (0.000376 seconds) falls below the 5th percentile of benign flows (E01.duration). [E01.duration]
3. The originator packet rate (1453 packets per second) exceeds the 95th percentile of benign flows (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (CAPEC-300, CAPEC-308, ATT&CK T1046), as the REJ state indicates connection attempts being rejected (E04.CAPEC-300#p1, E04.CAPEC-308#p2, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all metrics align with probe behavior (e.g., REJ state, short duration, high packet rate). Confidence: 99.74% (detector score).

## Limitations

1. No evidence of actual data exfiltration or malicious payload

## Recommended response

Block port 27853 (E01.class_profile_dst_port) and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T003000-be1ac0-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003000-be1ac0-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T003000-be1ac0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000376, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261216T003000-be1ac0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1453.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T003000-be1ac0-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T003000-be1ac0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_dst_port | `INV-20261216T003000-be1ac0-T01` | class_profile | {"field": "dst_port", "observed": 27853, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "This flow exhibits characteristics of a port scan attack (CAPEC-300, CAPEC-308, ATT&CK T1046), as the REJ state indicate" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 19457 prompt + 3555 completion tokens, 61.69 s total (0.393 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.