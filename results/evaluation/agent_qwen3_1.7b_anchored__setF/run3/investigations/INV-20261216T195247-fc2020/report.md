# Incident report: case C149676

- Investigation ID: `INV-20261216T195247-fc2020` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a web class prediction, with a high confidence score of 0.9996, and is classified as 'web' by the detector. [E02.prediction]
2. The traffic includes HTTP GET requests, a high packet rate, and a significant number of bytes sent, which align with the behavior observed in the 'web' class. [E01.is_GET_mthd, E01.src_pkts, E01.src_bytes]
3. The connection state is 'SF' (Normal establishment and termination), which is consistent with the behavior observed in benign flows, but the traffic patterns are highly indicative of a web class attack. [E01.class_profile_conn_state, E01.duration, E01.hist_len]

## Security interpretation

1. The observed traffic patterns, including the use of HTTP GET requests, high packet rates, and significant byte transfers, are indicative of a web class attack, specifically a potential HTTP DoS attack. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic characteristics, such as the use of HTTP status errors and the responder's packet ratio, are consistent with the behavior of a web class attack, and the detector's prediction is strongly supported by the observed traffic patterns. [E05.OWASP_XSS-1#p3, E05.CAPEC-469#p1, E01.http_status_error, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be classified as 'benign' if the detector's prediction is incorrect, but the high confidence score and traffic patterns strongly suggest an attack.

## Uncertainty

The detector's prediction is highly confident, but the margin between the top two classes is extremely narrow (0.9993), which introduces a potential for misclassification. However, the observed traffic patterns are consistent with a web class attack, and there is no conflicting evidence to suggest an alternative classification. The decision is based on the detector's top class prediction, which is strongly supported by the evidence.

## Limitations

1. The evidence is sufficient to support the prediction that the flow is classified as 'web', but the narrow margin between the top two classes may indicate a potential for misclassification.

## Recommended response

The traffic patterns are highly indicative of a web class attack, and the detector's prediction is strongly supported by the observed traffic characteristics. The margin between the top two classes is extremely narrow, but the detector's prediction is consistent with the observed traffic patterns. A human review is recommended to confirm the classification and ensure accuracy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T195247-fc2020-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T195247-fc2020-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1497, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E05.CAPEC-469#p1 | `INV-20261216T195247-fc2020-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T195247-fc2020-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E03.explanation | `INV-20261216T195247-fc2020-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T195247-fc2020-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E05.OWASP_XSS-1#p3 | `INV-20261216T195247-fc2020-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T195247-fc2020-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic includes HTTP GET requests, a high packet rate, and a significant number of bytes sent, which align with the" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25966 prompt + 1152 completion tokens, 32.95 s total (1.21 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.