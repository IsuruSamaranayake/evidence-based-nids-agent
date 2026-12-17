# Incident report: case C048047

- Investigation ID: `INV-20261216T000945-a53092` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic flow C048047 exhibits a TCP connection with RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1), indicating the originator aborted the connection after establishing it. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector predicts flood with 95.93% confidence (E02.score_flood), supported by SHAP contributions from features like bytes_per_src_pkt (40.0) and dst_port 22 (E03.shap_bytes_per_src_pkt, E03.shap_dst_port). [E02.score_flood, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]
3. The dst_port 22 (SSH) is a common port for flood attacks in the training data (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) where adversaries target OS resource limits through short-lived connections (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The short connection duration (0.02438s) and low packet counts (4 src, 2 dst) could indicate a probe or brute force attempt (E01.duration, E01.src_pkts, E01.dst_pkts), but the detector's high flood confidence and SHAP features outweigh this possibility.

## Uncertainty

The connection state RSTO is unusual for sustained flood attacks, but the model's high confidence and port 22 in flood's common ports support this as a small-scale OS exhaustion flood. Confidence: high (95.93% model score).

## Limitations

1. The flow duration is very short, which may not align with typical flood attack patterns (E01.duration).

## Recommended response

Block SSH (port 22) traffic from the source IP to prevent OS exhaustion attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T000945-a53092-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.score_flood | `INV-20261216T000945-a53092-T02` | prediction | {"class": "flood", "score": 0.9593} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T000945-a53092-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1205, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T000945-a53092-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.0662, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_dst_port | `INV-20261216T000945-a53092-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T000945-a53092-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19422 prompt + 4024 completion tokens, 67.53 s total (0.387 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.