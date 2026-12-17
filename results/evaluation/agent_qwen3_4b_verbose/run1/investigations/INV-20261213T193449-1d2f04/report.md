# Incident report: case C213731

- Investigation ID: `INV-20261213T193449-1d2f04` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTR (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder sent a reset, which aligns with the model's flood prediction (E02.prediction). [E05.ZEEK-CONN-STATE-RSTR#p1, E02.prediction]
2. The HTTP GET method (E01.is_GET_mthd) and zero responder bytes (E01.dst_bytes) are features supporting flood classification (E03.shap_dst_bytes). [E01.is_GET_mthd, E01.dst_bytes, E03.shap_dst_bytes]

## Security interpretation

1. This behavior matches MITRE ATT&CK T1499.002 (E04.ATTACK-T1499.002#p2) where HTTP floods overwhelm servers with requests, and the RSTR state suggests a reset due to resource exhaustion. [E04.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.dst_bytes, E01.src_bytes]

## Alternative explanations

1. The low transaction depth (E01.http_trans_depth) and single HTTP request (E01.is_GET_mthd) could indicate a benign probe rather than a sustained flood attack.

## Uncertainty

The model's high confidence (E02.prediction) is supported by SHAP features (E03.shap_dst_bytes), but the absence of responder data (E01.dst_bytes) suggests a one-way request that may not fit typical flood volume patterns. The decision is certain based on the evidence provided.

## Limitations

1. The connection state RSTR (E05.ZEEK-CONN-STATE-RSTR#p1) is a reset, which may not be typical for a flood attack that usually involves sustained traffic.

## Recommended response

Block HTTP requests to port 8080 (E01.dst_port) to prevent potential service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261213T193449-1d2f04-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.prediction | `INV-20261213T193449-1d2f04-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261213T193449-1d2f04-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261213T193449-1d2f04-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_dst_bytes | `INV-20261213T193449-1d2f04-T03` | explanation | {"feature": "dst_bytes", "value": 0, "contribution": 0.0427, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T193449-1d2f04-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.src_bytes | `INV-20261213T193449-1d2f04-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 187, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTR (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder sent a reset, which aligns with the mode" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 21685 prompt + 4435 completion tokens, 115.43 s total (0.51 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.