# Incident report: case C158480

- Investigation ID: `INV-20261215T202109-12cd72` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows HTTP service (E02.service) with connection state SF (E02.conn_state) and HTTP GET method (E02.is_GET_mthd) which is above benign percentiles (E02.is_GET_mthd). [E02.is_GET_mthd, E02.class_profile_service, E02.class_profile_conn_state]
2. The HTTP status error (E02.http_status_error) and file transfer (E02.files_total_bytes) are above benign percentiles (E02.http_status_error, E02.files_total_bytes). [E02.http_status_error, E02.files_total_bytes]

## Security interpretation

1. The traffic exhibits characteristics of a web attack (E03.score_web) with SHAP contributions from HTTP status errors (E04.shap_http_status_error) and file transfers (E04.shap_files_total_bytes) indicating potential XSS exploitation (E05.OWASP_XSS-1#p2). [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E04.shap_http_status_error, E04.shap_files_total_bytes]

## Alternative explanations

1. The connection state SF (E06.ZEEK-CONN-STATE-SF#p1) is a normal HTTP connection state, but the HTTP status error (E02.http_status_error) suggests a potential error response that could be exploited in XSS attacks (E05.OWASP_XSS-1#p2).

## Uncertainty

The connection state SF is normal (E06.ZEEK-CONN-STATE-SF#p1), but the HTTP status error (E02.http_status_error) and file transfer (E02.files_total_bytes) are above benign thresholds (E02.http_status_error, E02.files_total_bytes), indicating a high likelihood of a web attack (E03.score_web). Confidence is high due to the model's strong prediction (E03.score_web) and SHAP contributions (E04.shap_http_status_error).

## Limitations

1. The explain_prediction call was invalid due to 'topic' argument (E04.explanation), but the evidence from SHAP contributions (E04.shap_http_status_error) supports the web class.

## Recommended response

Block the traffic and investigate for XSS exploitation attempts using the HTTP status error (E02.http_status_error) and file transfer (E02.files_total_bytes) as indicators.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.is_GET_mthd | `INV-20261215T202109-12cd72-T02` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.class_profile_service | `INV-20261215T202109-12cd72-T02` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E02.class_profile_conn_state | `INV-20261215T202109-12cd72-T02` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.http_status_error | `INV-20261215T202109-12cd72-T02` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.files_total_bytes | `INV-20261215T202109-12cd72-T02` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E05.OWASP_XSS-1#p2 | `INV-20261215T202109-12cd72-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261215T202109-12cd72-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.shap_http_status_error | `INV-20261215T202109-12cd72-T04` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E04.shap_files_total_bytes | `INV-20261215T202109-12cd72-T04` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 29902 prompt + 5505 completion tokens, 113.74 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.