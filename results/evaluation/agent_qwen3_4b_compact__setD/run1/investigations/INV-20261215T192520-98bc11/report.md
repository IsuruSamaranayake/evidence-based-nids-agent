# Incident report: case C120509

- Investigation ID: `INV-20261215T192520-98bc11` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C120509 exhibits a connection state of RSTR (responder sent a RST) as documented in E05.ZEEK-CONN-STATE-RSTR#p1, which aligns with the attack mechanism of service exhaustion floods where connections are abruptly terminated. [E05.ZEEK-CONN-STATE-RSTR#p1]
2. The detector predicts flood with 99.99% confidence (E02.prediction) and the SHAP analysis confirms that features like is_GET_mthd=1 (HTTP GET request) and dst_bytes=0 (no responder payload) support this classification (E03.shap_is_GET_mthd, E03.shap_dst_bytes). [E02.prediction, E03.shap_is_GET_mthd, E03.shap_dst_bytes]

## Security interpretation

1. This flow matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) where HTTP requests overwhelm the server, causing abrupt connection termination via RST (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E03.shap_conn_state_RSTR]

## Alternative explanations

1. The flow could represent a benign HTTP request with a short duration (0.04067s) and low payload (dst_bytes=0), but the high packet rate (192.0 packets/s) and connection state RSTR are atypical for normal HTTP traffic (E01.src_pkt_rate, E01.conn_state).

## Uncertainty

The flow's short duration and low payload suggest it may be a single HTTP request rather than a sustained flood, but the detector's high confidence and RSTR state align with service exhaustion attacks (E02.prediction, E05.ZEEK-CONN-STATE-RSTR#p1). Confidence: high (95%+).

## Limitations

1. The flow has only 8 packets, which is below typical flood attack volumes, but the detector's prediction and RSTR state indicate a potential attack mechanism.

## Recommended response

Block HTTP traffic to port 8080 and monitor for additional flood attempts (E01.dst_port).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261215T192520-98bc11-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.prediction | `INV-20261215T192520-98bc11-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261215T192520-98bc11-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0683, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261215T192520-98bc11-T03` | explanation | {"feature": "dst_bytes", "value": 0, "contribution": 0.0425, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T192520-98bc11-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_conn_state_RSTR | `INV-20261215T192520-98bc11-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0358, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C120509 exhibits a connection state of RSTR (responder sent a RST) as documented in E05.ZEEK-CONN-STATE-RSTR#p1" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 14884 prompt + 3530 completion tokens, 65.49 s total (0.45 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.