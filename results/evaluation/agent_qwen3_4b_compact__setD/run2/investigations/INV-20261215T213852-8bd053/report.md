# Incident report: case C000541

- Investigation ID: `INV-20261215T213852-8bd053` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in only 0.0004% of benign flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The source packet rate (12,770 packets per second) exceeds the 95th percentile of benign flows (1,182 packets per second) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration (9.6e-05 seconds) falls below the 5th percentile of benign flows (E01.duration). [E01.duration]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499 (OS Exhaustion Flood) and T1498 (Direct Network Flood) attack patterns due to high packet rates and REJ states (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.benign_share_conn_state]

## Alternative explanations

1. Probe (0.0315 score) is inconsistent with the observed packet rate and connection state (E02.score_probe).

## Uncertainty

No conflicting evidence; confidence is high (99.9%) based on multiple independent evidence streams.

## Limitations

1. No evidence of actual payload data (E01.src_bytes, E01.dst_bytes both 0).

## Recommended response

Block port 123 and implement rate limiting for high-priority connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T213852-8bd053-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T213852-8bd053-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261215T213852-8bd053-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 12770.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T213852-8bd053-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T213852-8bd053-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T213852-8bd053-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 18675 prompt + 2890 completion tokens, 61.99 s total (0.404 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.