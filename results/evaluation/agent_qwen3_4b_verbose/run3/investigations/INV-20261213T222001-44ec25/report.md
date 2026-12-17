# Incident report: case C213731

- Investigation ID: `INV-20261213T222001-44ec25` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of RSTR (responder sent RST) as documented in E05.ZEEK-CONN-STATE-RSTR#p1, indicating a quick connection termination by the responder. [E05.ZEEK-CONN-STATE-RSTR#p1]
2. The model predicts flood with 99.98% confidence (E02.prediction) supported by SHAP contributions from HTTP GET requests (E03.shap_is_GET_mthd), responder packet rate (E03.shap_bytes_per_dst_pkt), and connection state RSTR (E03.shap_conn_state_RSTR). [E02.prediction, E03.shap_is_GET_mthd, E03.shap_bytes_per_dst_pkt, E03.shap_conn_state_RSTR]

## Security interpretation

1. This behavior aligns with MITRE ATT&CK T1499.002 (HTTP flood) where attackers overwhelm web servers with HTTP requests, as documented in E04.ATTACK-T1499.002#p2 and E04.CAPEC-469#p1. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E03.shap_is_GET_mthd, E03.shap_conn_state_RSTR]

## Alternative explanations

1. No conflicting evidence from benign or other attack classes (E02.score_benign, E02.score_bruteforce, E02.score_flood, E02.score_probe, E02.score_web) or other connection states (E05.ZEEK-CONN-STATE-REJ, E05.ZEEK-CONN-STATE-S1) were observed.

## Uncertainty

High confidence in flood classification (99.98% model score) with no contradictory evidence; the RSTR connection state and HTTP GET requests are consistent with HTTP flood mechanics per security knowledge. No missing evidence conflicts with the assessment.

## Limitations

1. The model's prediction is based on statistical features rather than real-world attack context.

## Recommended response

Block HTTP traffic to port 8080 (E01.dst_port) from the source IP to prevent resource exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261213T222001-44ec25-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.prediction | `INV-20261213T222001-44ec25-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261213T222001-44ec25-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0676, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T222001-44ec25-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 51.0, "contribution": 0.0817, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_RSTR | `INV-20261213T222001-44ec25-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0358, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T222001-44ec25-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261213T222001-44ec25-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 29596 prompt + 4808 completion tokens, 132.24 s total (0.52 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.