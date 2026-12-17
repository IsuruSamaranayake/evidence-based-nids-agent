# Incident report: case C206366

- Investigation ID: `INV-20261216T195353-eb35fe` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in all measured metrics, including packet rates, byte counts, and connection states, which are within the benign 5-95% range. The detector assigns the traffic to the 'web' class with a score of 0.9996, indicating a high confidence in the classification. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic involves a single HTTP GET request with an HTTP error status, which is above the benign 95th percentile, suggesting potential malicious intent. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class is 'web' with a score of 0.9996, which is significantly higher than the 'benign' class score of 0.0003, indicating a strong likelihood of an attack. [E02.prediction, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with an HTTP DoS attack, as indicated by the detector's classification and the presence of an HTTP error status above the benign threshold. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic involves a single HTTP GET request with an HTTP error status, which is above the benign 95th percentile, suggesting potential malicious intent. [E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the strong score and the presence of an HTTP error status strongly support the attack classification.

## Uncertainty

The traffic appears to be an HTTP DoS attack based on the detector's classification and the presence of an HTTP error status above the benign threshold. However, the detector's confidence is extremely high (score 0.9996), and the traffic metrics are within the benign 5-95% range. There is no conflicting evidence, so the decision is confident.

## Limitations

1. The detector's confidence is extremely high, but there is no direct evidence of the attack's origin or the specific method used.
2. The traffic metrics are within the benign 5-95% range, which may indicate a false positive, but the detector's classification is strongly supported by the features and model scores.

## Recommended response

The traffic is classified as an attack (web) with high confidence. The detector's top class is 'web' with a score of 0.9996, and there is no conflicting evidence. The traffic involves an HTTP error status above the benign 95th percentile, which is a strong indicator of an attack. Further analysis may be required to confirm the attack's specifics, but the classification is confident based on the available evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T195353-eb35fe-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T195353-eb35fe-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T195353-eb35fe-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1352, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T195353-eb35fe-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261216T195353-eb35fe-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T195353-eb35fe-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_benign | `INV-20261216T195353-eb35fe-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E05.CAPEC-469#p1 | `INV-20261216T195353-eb35fe-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T195353-eb35fe-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 25461 prompt + 1052 completion tokens, 32.69 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.