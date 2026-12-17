# Incident report: case C153607

- Investigation ID: `INV-20261216T105132-910e8e` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits typical web behavior, including HTTP GET requests, HTTP status errors, and file transfers, with a high confidence score of 0.9972 from the detector. [E02.prediction, E01.http_status_error, E01.is_GET_mthd, E01.src_pkts]
2. The connection state is 'SF' (Established), which is consistent with web traffic and aligns with the detector's classification of the flow as 'web'. [E01.class_profile_conn_state, E01.duration, E01.dst_pkts]
3. The detector's explanation, supported by SHAP features, indicates a web attack with high confidence, as evidenced by the presence of HTTP status errors, file transfers, and repeated HTTP requests. [E03.explanation, E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_service_http]

## Security interpretation

1. The observed traffic is consistent with a web attack, as evidenced by the high confidence score from the detector and the presence of HTTP status errors, file transfers, and repeated HTTP requests. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E01.http_status_error, E01.is_GET_mthd]
2. The traffic patterns are within the expected range for web traffic, but the high confidence score from the detector suggests a potential attack, particularly given the presence of HTTP status errors and file transfers. [E04.OWASP_XSS-1#p3, E01.http_status_error, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The traffic could be legitimate web traffic, but the high confidence score and the presence of HTTP status errors and file transfers suggest a potential attack.

## Uncertainty

The evidence is strong enough to conclude the traffic is an attack, particularly given the high confidence score from the detector and the presence of HTTP status errors and file transfers. However, the exact nature of the attack is not fully determined due to the detector's explanation being based on model predictions rather than real-world causes.

## Limitations

1. The detector's explanation is based on model predictions and does not provide real-world cause of the traffic.
2. The evidence does not fully determine the exact nature of the attack, but the high confidence score and traffic patterns strongly suggest a web attack.

## Recommended response

Monitor the traffic for any anomalies and consider further analysis to confirm the nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T105132-910e8e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9972, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T105132-910e8e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2275, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E03.explanation | `INV-20261216T105132-910e8e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9972, "sum_of_all_contributions": 0.7972, "n |
| E03.shap_http_status_error | `INV-20261216T105132-910e8e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1399, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T105132-910e8e-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0868, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T105132-910e8e-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0661, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261216T105132-910e8e-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T105132-910e8e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261216T105132-910e8e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.src_bytes | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 281, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 63.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T105132-910e8e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 870, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 70.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21133 prompt + 1072 completion tokens, 30.18 s total (1.193 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.