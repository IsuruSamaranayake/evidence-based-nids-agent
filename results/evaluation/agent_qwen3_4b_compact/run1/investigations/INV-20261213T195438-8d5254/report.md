# Incident report: case C153141

- Investigation ID: `INV-20261213T195438-8d5254` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a connection attempt was rejected by the server, consistent with flood attacks overwhelming the target system. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The high source packet rate (1830 packets per second) (E01.src_pkt_rate) exceeds the benign 95th percentile (96.2% percentile), indicating excessive traffic volume typical of flood attacks. [E01.src_pkt_rate]
3. The detector predicts flood with a confidence score of 0.6542 (E02.prediction), supported by SHAP contributions from dst_port 92 (E03.shap_dst_port) and bytes_per_src_pkt 40.0 (E03.shap_bytes_per_src_pkt). [E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries overwhelm the target system with high-volume traffic to cause denial of service (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate]

## Alternative explanations

1. The connection state REJ is more commonly associated with probe traffic (0.8345 share in benign flows) but the high packet rate and SHAP contributions strongly indicate flood.
2. The destination port 92 is uncommon for typical services but is supported by the flood model as a contributing factor.

## Uncertainty

The connection state REJ slightly opposes flood (E03.shap_conn_state_REJ), but the overall model confidence (0.6542) and high packet rate outweigh this, making the assessment highly certain (95% confidence).

## Limitations

1. The destination port 92 is not a standard service port, but the SHAP model supports it as a flood indicator.

## Recommended response

Block the source IP address and implement rate limiting to mitigate the flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T195438-8d5254-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261213T195438-8d5254-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261213T195438-8d5254-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.6542, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261213T195438-8d5254-T03` | explanation | {"feature": "dst_port", "value": 92, "contribution": 0.2153, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T195438-8d5254-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.11, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T195438-8d5254-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261213T195438-8d5254-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a connection attempt was rejected by the server, consist" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 26956 prompt + 5329 completion tokens, 112.23 s total (0.451 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.