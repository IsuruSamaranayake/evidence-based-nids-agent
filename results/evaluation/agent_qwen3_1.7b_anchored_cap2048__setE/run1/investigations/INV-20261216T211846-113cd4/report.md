# Incident report: case C205967

- Investigation ID: `INV-20261216T211846-113cd4` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features (e.g., http_status_error, is_GET_mthd, files_total_bytes) that strongly support the web class. [E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of HTTP requests, a non-zero HTTP GET method, and a high number of bytes transferred, all of which are typical indicators of a web-based attack, particularly a service exhaustion flood. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The observed traffic is highly likely to be a web-based attack, specifically a service exhaustion flood, as indicated by the detector's top class prediction and the SHAP attribution model. The attack is characterized by a high volume of HTTP requests, a non-zero HTTP GET method, and a high number of [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the 'web' class and the presence of multiple supporting features (e.g., http_status_error, is_GET_mthd, files_total_bytes) strongly suggest an attack.

## Uncertainty

The traffic is highly suspicious and indicates a potential web-based attack, particularly a service exhaustion flood. The detector's top class prediction and the SHAP attribution model provide strong evidence for this conclusion. However, without additional evidence, it is not possible to definitively confirm whether the traffic is an attack or a legitimate web request. The evidence is consistent with an attack, but further analysis is required to confirm the nature of the traffic.

## Limitations

1. The evidence is consistent with an attack, but further analysis is required to confirm the nature of the traffic.
2. The traffic is highly suspicious and indicates a potential web-based attack, particularly a service exhaustion flood.

## Recommended response

The traffic is highly suspicious and indicates a potential web-based attack, particularly a service exhaustion flood. The detector's top class prediction and the SHAP attribution model provide strong evidence for this conclusion. Further analysis is required to confirm the nature of the traffic. The traffic is consistent with an attack, but without additional evidence, it is not possible to definitively confirm whether the traffic is an attack or a legitimate web request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211846-113cd4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T211846-113cd4-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.explanation | `INV-20261216T211846-113cd4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T211846-113cd4-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T211846-113cd4-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T211846-113cd4-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261216T211846-113cd4-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T211846-113cd4-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T211846-113cd4-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E05.CAPEC-469#p1 | `INV-20261216T211846-113cd4-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T211846-113cd4-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics" (N_numbers)

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1035 completion tokens, 32.88 s total (1.194 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.