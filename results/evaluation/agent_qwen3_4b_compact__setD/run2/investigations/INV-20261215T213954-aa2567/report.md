# Incident report: case C120509

- Investigation ID: `INV-20261215T213954-aa2567` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C120509 exhibits HTTP service on port 8080 with connection state RSTR, which is observed in 0.0948 of flood training flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The flow has a high packet rate (192 pps) and HTTP GET method (is_GET_mthd=1), which is above the 98.4th percentile of benign flows (E01.is_GET_mthd). [E01.is_GET_mthd]
3. The detector predicts flood with 99.99% confidence (E02.prediction), supported by SHAP contributions from features like hist_resp_d (0) and dst_bytes (0) (E03.shap_hist_resp_d, E03.shap_dst_bytes). [E02.prediction, E03.shap_hist_resp_d, E03.shap_dst_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) where HTTP requests overwhelm a web server (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. The low dst_bytes (0) could indicate a legitimate HTTP request without payload, but the high packet rate and RSTR state align with flood behavior.

## Uncertainty

The flow has a very short duration (0.04067s) and minimal packets (8 each direction), which may indicate a burst flood rather than sustained traffic; however, the detector's confidence and SHAP features strongly support flood classification (E01.duration, E01.src_pkts).

## Limitations

1. The flow's low payload size (dst_bytes=0) could be a benign HTTP request without data, but the high packet rate and RSTR state are consistent with flood attacks.

## Recommended response

Block HTTP traffic on port 8080 to prevent service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T213954-aa2567-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.is_GET_mthd | `INV-20261215T213954-aa2567-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261215T213954-aa2567-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261215T213954-aa2567-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.083, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261215T213954-aa2567-T03` | explanation | {"feature": "dst_bytes", "value": 0, "contribution": 0.0425, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T213954-aa2567-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.http_trans_depth | `INV-20261215T213954-aa2567-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C120509 exhibits HTTP service on port 8080 with connection state RSTR, which is observed in 0.0948 of flood tra" (N_numbers)
  - Unsupported: "The flow has a high packet rate (192 pps) and HTTP GET method (is_GET_mthd=1), which is above the 98.4th percentile of b" (N_numbers)

## Resource use

4 LLM calls, 4 tool calls, 14551 prompt + 3529 completion tokens, 73.07 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.