# Incident report: case C170499

- Investigation ID: `INV-20261213T200207-723d7f` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C170499 exhibits HTTP service (E01.service) with connection state SF (E01.conn_state) and HTTP error status (E01.http_status_error=1) indicating potential web application vulnerability exploitation. [E01.http_status_error, E01.class_profile_service, E01.class_profile_conn_state]
2. The flow has file transfer (E01.is_file_transfered=1) and HTTP GET method (E01.is_GET_mthd=1) with high model confidence (E02.score_web=0.9996) for web class. [E01.is_file_transfered, E01.is_GET_mthd, E02.score_web]

## Security interpretation

1. The high model confidence (E02.score_web=0.9996) and SHAP contributions (E03.shap_http_status_error, E03.shap_is_GET_mthd) indicate a web application attack attempt, specifically cross-site scripting (XSS) exploitation (E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) is normal, but the HTTP error status (E01.http_status_error=1) suggests a failed request that could be part of an attack vector.

## Uncertainty

The flow shows HTTP traffic with error status, but the connection state is normal (E05.ZEEK-CONN-STATE-SF#p1), so the attack is likely a targeted web vulnerability attempt rather than a DoS (E04.CAPEC-469#p1). Confidence: high (99.96% model score).

## Limitations

1. The model's 'web' class may include benign HTTP traffic with errors (E01.http_status_error=1), but the SHAP analysis points to attack indicators.

## Recommended response

Isolate the host and apply XSS prevention measures (E04.OWASP_XSS-1#p2) to mitigate potential cross-site scripting vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261213T200207-723d7f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261213T200207-723d7f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261213T200207-723d7f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_file_transfered | `INV-20261213T200207-723d7f-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261213T200207-723d7f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261213T200207-723d7f-T02` | prediction | {"class": "web", "score": 0.9996} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T200207-723d7f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261213T200207-723d7f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261213T200207-723d7f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261213T200207-723d7f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 18112 prompt + 3299 completion tokens, 72.69 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.