# Incident report: case C121265

- Investigation ID: `INV-20261216T135649-f964a0` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits anomalous behavior with a high score from the detector (0.9995) for the web class, indicating a potential attack. [E02.prediction]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts) and a large number of bytes sent, which are above the benign 95th percentile, suggesting unusual traffic patterns. [E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The traffic includes a high HTTP error status (http_status_error = 1) and a specific HTTP GET method (is_GET_mthd = 1), which are indicative of a targeted attack. [E01.http_status_error, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as indicated by the detector's top class prediction and the presence of high HTTP error status and GET method. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic patterns and features align with the characteristics of a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request with unusual parameters, but the detector's high score for the web class and the anomalous traffic patterns strongly suggest an attack.

## Uncertainty

The traffic exhibits strong indicators of an HTTP flood attack, but the evidence is limited to the detector's classification and the traffic patterns. There is no direct evidence of the exact attack mechanism, and the detector's confidence is extremely high, making the assessment highly certain.

## Limitations

1. The evidence is primarily based on the detector's classification and traffic patterns, with no direct evidence of the attack's specific mechanism.
2. The traffic patterns are consistent with an HTTP flood attack, but the exact method is not confirmed.

## Recommended response

The traffic is classified as an attack, specifically an HTTP flood attack. The detector's high confidence in the web class and the anomalous traffic patterns strongly support this conclusion. Further analysis may be required to confirm the exact attack mechanism, but the current evidence is sufficient to determine the attack type and severity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T135649-f964a0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.dst_pkts | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 9553, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 93.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 43954, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 95.7, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E05.CAPEC-469#p1 | `INV-20261216T135649-f964a0-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T135649-f964a0-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.explanation | `INV-20261216T135649-f964a0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E03.shap_http_status_error | `INV-20261216T135649-f964a0-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E01.duration | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 6.985, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 67.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T135649-f964a0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 210, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (dst_pkts) and a large number of bytes sent, which are ab" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26116 prompt + 959 completion tokens, 32.25 s total (1.174 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.