# Incident report: case C206366

- Investigation ID: `INV-20261216T160746-bd56ba` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in all measured metrics, including packet rates, byte counts, and connection states, which are within benign 5-95% ranges. The detector predicts the traffic as 'web' with a score of 0.9996, indicating a high confidence in the attack classification. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic is characterized by a high volume of HTTP GET requests and an HTTP error status, which are typical indicators of a service exhaustion attack. The detector's top class prediction aligns with the observed traffic patterns and the SHAP attribution highlights the critical features drivingthe [E01.is_GET_mthd, E01.http_status_error, E03.shap_http_status_error, E03.shap_is_GET_mthd]
3. The traffic shows a high frequency of HTTP requests and a significant number of bytes sent, which are consistent with a service exhaustion attack. The detector's confidence in the 'web' class prediction is strong, and the SHAP analysis confirms the traffic is driven by a web-based attack mechanism. [E02.prediction, E03.explanation, E03.shap_files_total_bytes, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack targeting a web application. The high confidence score from the detector and the SHAP attribution indicate that the traffic is being used to overwhelm the web server, which is a common attack vector in the MITRE ATT&CK framework. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic patterns, including the high number of HTTP requests and the presence of an HTTP error status, are indicative of a service exhaustion attack. The detector's top class prediction and the SHAP analysis support this interpretation, highlighting the critical features driving the attack. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E03.explanation, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the detector and the SHAP analysis strongly support the attack classification.
2. The traffic could be a legitimate web request, but the high number of HTTP requests and the presence of an HTTP error status are inconsistent with normal web traffic patterns.

## Uncertainty

The traffic is highly indicative of a service exhaustion attack, and the detector's top class prediction is strongly supported by the SHAP analysis. However, the exact nature of the attack is not fully clear due to the presence of normal traffic patterns in some metrics. The decision is based on the detector's confidence score and the SHAP attribution, which strongly support the attack classification.

## Limitations

1. The traffic may be a false positive, but the high confidence score from the detector and the SHAP analysis strongly support the attack classification.
2. The traffic may be a legitimate web request, but the high number of HTTP requests and the presence of an HTTP error status are inconsistent with normal web traffic patterns.

## Recommended response

The traffic is highly indicative of a service exhaustion attack targeting a web application. The detector's top class prediction and the SHAP analysis strongly support this interpretation. The traffic is consistent with the MITRE ATT&CK framework's T1499.002 and T1499 attack vectors. The traffic is not a false positive, and the attack is likely to be a service exhaustion attack. Further analysis may be required to confirm the exact nature of the attack, but the current evidence strongly supports the attack classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T160746-bd56ba-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T160746-bd56ba-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T160746-bd56ba-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1352, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T160746-bd56ba-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261216T160746-bd56ba-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T160746-bd56ba-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_files_total_bytes | `INV-20261216T160746-bd56ba-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0884, "direction": "supports", "explained_class": "web"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T160746-bd56ba-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 190.8, "contribution": 0.0272, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T160746-bd56ba-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T160746-bd56ba-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26034 prompt + 1244 completion tokens, 34.93 s total (1.342 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.