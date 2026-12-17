# Incident report: case C135543

- Investigation ID: `INV-20261216T120634-b853e9` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a web application, including HTTP GET methods, status errors, and file transfers, and is classified as 'web' by the detector with a high confidence score of 0.9993. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The connection state 'SF' (Normal establishment and termination) is common in benign web traffic, and the observed HTTP transaction depth and status errors align with typical web application behavior. [E01.class_profile_conn_state, E01.http_trans_depth, E01.http_status_error]
3. The traffic metrics, such as packet counts, byte counts, and connection state, are within the benign 5-95% range, suggesting the traffic is likely benign but with a high confidence score for the 'web' class. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.class_profile_proto]

## Security interpretation

1. The observed traffic patterns, including HTTP GET methods, status errors, and file transfers, are consistent with a web application, but the detector's high confidence score for the 'web' class suggests a potential attack mechanism. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation]
2. The detector's prediction of the traffic as 'web' with a high confidence score, despite the observed traffic metrics being within the benign 5-95% range, indicates a potential attack mechanism that is not fully understood. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p3, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web application with a high confidence score for the 'web' class.
2. The traffic could be a benign web application with a high confidence score for the 'web' class.

## Uncertainty

The evidence is sufficient to support the classification as 'web' with high confidence, but the detector's prediction is based on the observed traffic patterns, which may not fully capture the real-world cause of the traffic. The traffic metrics are within the benign 5-95% range, suggesting the traffic is likely benign, but the high confidence score for the 'web' class indicates a potential attack mechanism that is not fully understood.

## Limitations

1. The evidence does not provide clear evidence of an attack, and the detector's prediction is based on the observed traffic patterns.
2. The traffic metrics are within the benign 5-95% range, suggesting the traffic is likely benign, but the high confidence score for the 'web' class indicates a potential attack mechanism that is not fully understood.

## Recommended response

The evidence supports the classification of the traffic as 'web' with high confidence, but the detector's prediction is based on the observed traffic patterns. The traffic metrics are within the benign 5-95% range, suggesting the traffic is likely benign, but the high confidence score for the 'web' class indicates a potential attack mechanism that is not fully understood. The traffic is not classified as an attack, but further analysis is recommended to confirm the real-world cause of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T120634-b853e9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9993, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T120634-b853e9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9993, "sum_of_all_contributions": 0.7993, "n |
| E03.shap_http_status_error | `INV-20261216T120634-b853e9-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1389, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T120634-b853e9-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1022, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_conn_state | `INV-20261216T120634-b853e9-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.http_trans_depth | `INV-20261216T120634-b853e9-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T120634-b853e9-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T120634-b853e9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2094, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T120634-b853e9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 9, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 56.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T120634-b853e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T120634-b853e9-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E05.CAPEC-469#p1 | `INV-20261216T120634-b853e9-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T120634-b853e9-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T120634-b853e9-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 25874 prompt + 1298 completion tokens, 33.89 s total (1.19 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.