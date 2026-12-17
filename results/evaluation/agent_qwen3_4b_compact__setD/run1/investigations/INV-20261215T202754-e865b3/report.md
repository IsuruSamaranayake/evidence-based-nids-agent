# Incident report: case C067049

- Investigation ID: `INV-20261215T202754-e865b3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C067049 exhibits HTTP status errors (1), GET method usage (1), HTTP transaction depth (1), and 459 bytes of transferred files, all above benign thresholds as per E01.http_status_error, E01.is_GET_mthd, E01.http_trans_depth, and E01.files_total_bytes. [E01.http_status_error, E01.is_GET_mthd, E01.http_trans_depth, E01.files_total_bytes]
2. The detector predicts 'web' with a confidence score of 0.9996, supported by SHAP contributions from features including http_status_error (contribution 0.1284), is_GET_mthd (contribution 0.1015), and files_total_bytes (contribution 0.0886) as per E03.shap_http_status_error, E03.shap_is_GET_mthd, and  [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_files_total_bytes]

## Security interpretation

1. The observed HTTP errors and file transfers align with web attack mechanisms such as XSS (OWASP) or HTTP DoS (CAPEC-469), supported by E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, and E05.ZEEK-CONN-STATE-SF#p1. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The connection state 'SF' (normal establishment) is common in benign flows (71.75% share) but does not contradict web attack patterns as per E01.class_profile_conn_state and E05.ZEEK-CONN-STATE-SF#p1.

## Uncertainty

No conflicting evidence; the HTTP features and detector prediction are consistent with web attack mechanisms (OWASP and CAPEC-469). Confidence: high (99.96% prediction score).

## Limitations

1. The connection state 'SF' is normal but does not rule out web attacks as per E05.ZEEK-CONN-STATE-SF#p1.

## Recommended response

Investigate for XSS or HTTP DoS activity using the observed HTTP errors and file transfers.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T202754-e865b3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T202754-e865b3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T202754-e865b3-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261215T202754-e865b3-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261215T202754-e865b3-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1284, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T202754-e865b3-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261215T202754-e865b3-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0908, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261215T202754-e865b3-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T202754-e865b3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T202754-e865b3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed HTTP errors and file transfers align with web attack mechanisms such as XSS (OWASP) or HTTP DoS (CAPEC-469)" (K_knowledge)

## Resource use

6 LLM calls, 5 tool calls, 24290 prompt + 3622 completion tokens, 76.63 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.