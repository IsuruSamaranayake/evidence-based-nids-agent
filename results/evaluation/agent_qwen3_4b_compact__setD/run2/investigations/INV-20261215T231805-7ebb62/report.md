# Incident report: case C075847

- Investigation ID: `INV-20261215T231805-7ebb62` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.74% confidence based on evidence E02.prediction and E03.explanation [E02.prediction, E03.explanation]
2. The flow exhibits long duration (328.7s) exceeding benign median (0.2791s) and HTTP GET requests with zero responder bytes (dst_bytes=0), supported by E01.duration and E01.is_GET_mthd [E01.duration, E01.is_GET_mthd]

## Security interpretation

1. This matches MITRE ATT&CK T1499.002 (HTTP flood) where attackers overwhelm servers with high-volume HTTP requests, supported by E04.ATTACK-T1499.002#p2 and E04.CAPEC-469#p1 [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.duration, E01.is_GET_mthd]

## Alternative explanations

1. Benign traffic with similar HTTP GET requests is rare (benign percentile 98.4 for is_GET_mthd=1) and does not explain the high duration

## Uncertainty

No conflicting evidence; margin is clear (99.74% vs 0.26% benign). Confidence: high

## Limitations

1. No direct evidence of attacker origin or malicious intent

## Recommended response

Block HTTP requests to port 8000 and monitor for sustained high-volume traffic patterns

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261215T231805-7ebb62-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261215T231805-7ebb62-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E01.duration | `INV-20261215T231805-7ebb62-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T231805-7ebb62-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T231805-7ebb62-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261215T231805-7ebb62-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20377 prompt + 3984 completion tokens, 85.79 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.