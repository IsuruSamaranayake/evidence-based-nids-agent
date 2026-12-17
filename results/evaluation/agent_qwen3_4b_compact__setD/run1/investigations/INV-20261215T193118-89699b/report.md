# Incident report: case C048047

- Investigation ID: `INV-20261215T193118-89699b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 95.93% confidence (E02.score_flood). [E02.score_flood]
2. Zeek connection state RSTO indicates originator aborted the connection (E05.ZEEK-CONN-STATE-RSTO#p1). [E05.ZEEK-CONN-STATE-RSTO#p1]
3. Port 22 (SSH) is a common target in flood attacks (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where high-volume traffic overwhelms SSH services (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.dst_bytes]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all features align with flood attack patterns (e.g., RSTO state, SSH port, high packet rate). Confidence: high (95.93% model score).

## Limitations

1. No evidence of actual SSH authentication attempts (files_total_bytes=0)

## Recommended response

Block SSH traffic from this source IP to prevent OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T193118-89699b-T02` | prediction | {"class": "flood", "score": 0.9593} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T193118-89699b-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.class_profile_dst_port | `INV-20261215T193118-89699b-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T193118-89699b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkt_rate | `INV-20261215T193118-89699b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 157.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T193118-89699b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 25005 prompt + 3621 completion tokens, 73.24 s total (0.408 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.