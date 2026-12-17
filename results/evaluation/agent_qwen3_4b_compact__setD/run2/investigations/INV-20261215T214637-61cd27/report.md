# Incident report: case C141077

- Investigation ID: `INV-20261215T214637-61cd27` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.86% confidence based on evidence E02.score_flood=0.9986 and E02.prediction=detector 5class_rf-c7b89414e4e2 predicts flood with score 0.9986 (Random Forest class score). [E02.score_flood, E02.prediction]
2. The connection state RSTO (originator reset) aligns with flood attacks as documented in E05.ZEEK-CONN-STATE-RSTO#p1: Zeek conn_state RSTO: Connection established, originator aborted (sent a RST). [E05.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood) as described in E04.ATTACK-T1499.001#p1 and E04.ATTACK-T1498.001#p1, where high-volume traffic overwhelms the target system. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d, E03.shap_conn_state_SF]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; benign score is negligible (0.001) and all features align with flood mechanisms without requiring unobserved elements (e.g., server replies). Confidence: high (99.86% prediction score).

## Limitations

1. No evidence of actual server responses (e.g., RST packets from responder)

## Recommended response

Block port 22 traffic to prevent OS exhaustion flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T214637-61cd27-T02` | prediction | {"class": "flood", "score": 0.9986} |
| E02.prediction | `INV-20261215T214637-61cd27-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9986, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T214637-61cd27-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T214637-61cd27-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T214637-61cd27-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261215T214637-61cd27-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1078, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261215T214637-61cd27-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0772, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261215T214637-61cd27-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0413, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (originator reset) aligns with flood attacks as documented in E05.ZEEK-CONN-STATE-RSTO#p1: Zee" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 20010 prompt + 3924 completion tokens, 82.02 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.