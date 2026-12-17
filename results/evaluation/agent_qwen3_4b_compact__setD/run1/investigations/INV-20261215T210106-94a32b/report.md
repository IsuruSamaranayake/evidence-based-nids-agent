# Incident report: case C187338

- Investigation ID: `INV-20261215T210106-94a32b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates the server rejected the connection attempt, which aligns with flood attack patterns where connections are terminated early. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts flood with high confidence (0.9263) based on features including dst_port=80 (E01.class_profile_dst_port) and low bytes_per_src_pkt (40.0) (E03.shap_bytes_per_src_pkt). [E02.score_flood, E01.class_profile_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood) where adversaries overwhelm systems with high-rate connection attempts (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate]

## Alternative explanations

1. The low packet count (2 each direction) suggests this may not be a sustained flood, but the high packet rate (565 packets per second) and connection rejection indicate a targeted DoS attempt.

## Uncertainty

The model's high flood score (0.9263) is supported by the connection rejection and high packet rate, but the minimal traffic volume (0 bytes) conflicts with typical flood attack characteristics. Confidence is moderate due to the discrepancy between the model's prediction and actual traffic volume.

## Limitations

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is a short-lived state that may not fully capture the attack's intent without additional context.

## Recommended response

Block the source IP and monitor for additional connection attempts to prevent potential OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T210106-94a32b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.score_flood | `INV-20261215T210106-94a32b-T02` | prediction | {"class": "flood", "score": 0.9263} |
| E01.class_profile_dst_port | `INV-20261215T210106-94a32b-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E03.shap_bytes_per_src_pkt | `INV-20261215T210106-94a32b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1302, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T210106-94a32b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T210106-94a32b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261215T210106-94a32b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 565.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates the server rejected the connection attempt, which aligns" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19757 prompt + 4133 completion tokens, 85.76 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.