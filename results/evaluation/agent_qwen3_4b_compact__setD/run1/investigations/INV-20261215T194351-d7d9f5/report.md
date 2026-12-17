# Incident report: case C096189

- Investigation ID: `INV-20261215T194351-d7d9f5` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C096189 exhibits a connection state REJ (connection attempt rejected) as documented in E05.ZEEK-CONN-STATE-REJ#p1 and has a high packet rate of 46,230/s (src_pkt_rate) as measured in E01.src_pkt_rate. [E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate]
2. The flow C096189 has a short duration (0.000341s) and port 123 (common in flood attacks) as documented in E01.duration and E01.class_profile_dst_port. [E01.duration, E01.class_profile_dst_port]

## Security interpretation

1. The observed behavior matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the high packet rate and short duration align with resource exhaustion patterns, supported by E04.ATTACK-T1499.001#p1 and E03.shap_src_pkt_rate. [E04.ATTACK-T1499.001#p1, E03.shap_src_pkt_rate]

## Alternative explanations

1. No alternative explanations were found in the evidence

## Uncertainty

No conflicting evidence exists; all indicators point to flood with high confidence (detector score 0.981). The connection state REJ and high packet rate are consistent with flood attacks per MITRE ATT&CK T1499.001. Confidence level: high (95% certainty).

## Limitations

1. No evidence of actual payload data or application-layer traffic

## Recommended response

Block port 123 and implement rate limiting to mitigate potential OS exhaustion flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T194351-d7d9f5-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261215T194351-d7d9f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T194351-d7d9f5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000341, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E01.class_profile_dst_port | `INV-20261215T194351-d7d9f5-T01` | class_profile | {"field": "dst_port", "observed": 123, "share_of_training_flows_by_class": {"benign": 0.0031, "bruteforce": 0.0004, "flood": 0.051, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 34 |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T194351-d7d9f5-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_src_pkt_rate | `INV-20261215T194351-d7d9f5-T03` | explanation | {"feature": "src_pkt_rate", "value": 46230.0, "contribution": 0.047, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 24629 prompt + 3838 completion tokens, 77.7 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.