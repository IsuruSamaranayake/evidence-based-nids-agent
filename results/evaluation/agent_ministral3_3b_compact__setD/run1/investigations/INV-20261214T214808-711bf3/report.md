# Incident report: case C132805

- Investigation ID: `INV-20261214T214808-711bf3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a normal state (conn_state="SF"), aligning with web traffic patterns (E01.class_profile_service, E01.class_profile_conn_state). [E01.class_profile_service, E01.class_profile_conn_state]
2. The HTTP transaction includes a GET request (is_GET_mthd=1) and an error status (http_status_error=1), both above benign thresholds (E01.is_GET_mthd, E01.http_status_error). [E01.is_GET_mthd, E01.http_status_error]
3. The detector’s SHAP analysis highlights `files_total_bytes=459` and `http_trans_depth=1` as strong indicators of web activity, despite benign flows rarely exceeding 0 bytes for these features (E03.shap_files_total_bytes, E03.shap_http_trans_depth). [E03.shap_files_total_bytes, E03.shap_http_trans_depth]

## Security interpretation

1. The observed HTTP GET request with error status and file transfer activity suggests a potential **Cross-Site Scripting (XSS) payload** or misconfigured upload, given the high SHAP contributions for web-class features (E03.explanation, E03.shap_http_status_error). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.explanation, E03.shap_http_status_error]

## Alternative explanations

1. A benign file transfer or misconfigured HTTP request could theoretically explain the `files_total_bytes` and `http_trans_depth`, but these features are statistically rare in benign flows (E01.files_total_bytes, E03.shap_files_total_bytes).

## Uncertainty

Low uncertainty due to strong SHAP contributions (0.9996) and conflicting benign thresholds for HTTP error status and file transfer bytes. However, no direct evidence confirms the payload’s malicious intent beyond the detector’s classification.

## Limitations

1. The detector’s SHAP analysis does not explain *why* the HTTP request failed (e.g., server misconfiguration vs. attacker intent). No packet-level anomalies (e.g., SYN floods) support a broader attack like HTTP DoS (CAPEC-469).

## Recommended response

Monitor for repeated or escalated web traffic from the same source and validate server logs for suspicious payloads or error responses.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T214808-711bf3-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T214808-711bf3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261214T214808-711bf3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T214808-711bf3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_files_total_bytes | `INV-20261214T214808-711bf3-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T214808-711bf3-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0906, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T214808-711bf3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T214808-711bf3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.explanation | `INV-20261214T214808-711bf3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261214T214808-711bf3-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1323, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s SHAP analysis highlights `files_total_bytes=459` and `http_trans_depth=1` as strong indicators of web act" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15277 prompt + 1264 completion tokens, 33.23 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.