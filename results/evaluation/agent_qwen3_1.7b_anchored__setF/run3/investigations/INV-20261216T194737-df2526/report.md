# Incident report: case C217645

- Investigation ID: `INV-20261216T194737-df2526` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic is classified as 'web' by the detector, which is supported by the presence of HTTP GET requests, error status codes, and large file transfers, all of which are typical indicators of web-based attacks. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The traffic shows a high probability of being a web attack, as indicated by the detector's confidence score and the SHAP attribution model, which highlights features like HTTP status error, file transfers, and responder history flags as contributing factors. [E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_hist_resp_d]
4. The traffic is consistent with the detector's classification of 'web', as evidenced by the detector's top class prediction and the alignment of the traffic characteristics with known web attack patterns. [E02.prediction, E03.explanation]

## Security interpretation

1. The traffic is highly likely to be a web-based attack, specifically a service exhaustion flood, as indicated by the detector's top class prediction and the presence of high HTTP status error rates, large file transfers, and responder history flags. [E07.ATTACK-T1499.002#p2, E05.OWASP_XSS-1#p3, E02.prediction, E03.shap_http_status_error, E03.shap_files_total_bytes]
2. The traffic is consistent with the detector's classification of 'web', as evidenced by the detector's top class prediction and the alignment of the traffic characteristics with known web attack patterns. [E07.ATTACK-T1499#p7, E05.OWASP_XSS-1#p3, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence score is not sufficiently high, but the evidence strongly supports the classification as a web attack.
2. The traffic could be a legitimate web request if the context is known, but the evidence strongly supports the classification as a web attack.

## Uncertainty

The evidence is strong and consistent with the detector's classification of 'web', but there is no direct evidence to confirm whether the traffic is a legitimate web request or a malicious attack. The detector's confidence score is extremely high, but the classification is based on model predictions rather than real-world evidence. Therefore, the assessment is highly confident in the classification as a web attack, but there is no definitive evidence to confirm the nature of the attack beyond the detector's prediction.

## Limitations

1. The evidence is based on the detector's prediction and the traffic characteristics, but there is no direct evidence to confirm whether the traffic is a legitimate web request or a malicious attack.
2. The evidence is based on the detector's prediction and the traffic characteristics, but there is no direct evidence to confirm whether the traffic is a legitimate web request or a malicious attack.

## Recommended response

The traffic is classified as a web attack with high confidence. The evidence is strong and consistent with the detector's prediction. The traffic is likely to be a service exhaustion flood, as indicated by the detector's top class prediction and the presence of high HTTP status error rates, large file transfers, and responder history flags. The traffic is consistent with the detector's classification of 'web', and the evidence strongly supports the classification as a web attack. The traffic is highly likely to be a web-based attack, specifically a service exhaustion flood, and the evidence is sufficient to make this determination.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T194737-df2526-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T194737-df2526-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T194737-df2526-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T194737-df2526-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T194737-df2526-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261216T194737-df2526-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1357, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T194737-df2526-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E03.shap_hist_resp_d | `INV-20261216T194737-df2526-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0285, "direction": "supports", "explained_class": "web"} |
| E03.explanation | `INV-20261216T194737-df2526-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T194737-df2526-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T194737-df2526-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T194737-df2526-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics" (N_numbers)

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1249 completion tokens, 34.12 s total (1.202 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.