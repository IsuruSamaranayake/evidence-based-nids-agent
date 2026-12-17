# Incident report: case C187338

- Investigation ID: `INV-20261216T012424-878b5b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt by the server, observed in a flow with destination port 80 (E01.class_profile_dst_port). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port]
2. The detector predicts flood with high confidence (0.9263) based on features including destination port 80 (E03.shap_dst_port) and low bytes per source packet (E03.shap_bytes_per_src_pkt). [E02.score_flood, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as it shows a rejected connection attempt targeting port 80, which could exhaust OS resources during a DoS attack (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The low packet count (2 packets each way) and zero payload bytes (E01.src_bytes) suggest this may be a probe or a rejected connection rather than a sustained flood attack.

## Uncertainty

The connection state REJ has a negative contribution to flood prediction (E03.shap_conn_state_REJ), indicating potential misclassification; however, the high detector score and MITRE T1499 alignment support flood as the most likely class.

## Limitations

1. The flow duration is extremely short (0.00254 seconds), which may not represent a sustained flood attack.

## Recommended response

Block port 80 traffic from this source IP to prevent potential OS exhaustion attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T012424-878b5b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261216T012424-878b5b-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.score_flood | `INV-20261216T012424-878b5b-T02` | prediction | {"class": "flood", "score": 0.9263} |
| E03.shap_dst_port | `INV-20261216T012424-878b5b-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1931, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T012424-878b5b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1302, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T012424-878b5b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19892 prompt + 4144 completion tokens, 68.94 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.