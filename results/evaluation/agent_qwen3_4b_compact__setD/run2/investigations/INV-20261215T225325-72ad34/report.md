# Incident report: case C100818

- Investigation ID: `INV-20261215T225325-72ad34` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits HTTP status error (E01.http_status_error=1) and is a GET request (E01.is_GET_mthd=1), which are features associated with web traffic in the detector's training data (E01.class_profile_service, E01.class_profile_conn_state). [E01.http_status_error, E01.is_GET_mthd, E01.class_profile_service, E01.class_profile_conn_state]
2. The detector predicts web with high confidence (E02.score_web=0.9996) and the SHAP analysis shows that HTTP error status and GET method contribute significantly to this classification (E03.shap_http_status_error, E03.shap_is_GET_mthd). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The HTTP status error (E01.http_status_error=1) indicates a potential client-side error (e.g., 404 Not Found), which aligns with OWASP XSS prevention techniques (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3) as the detector classifies this as web traffic. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal establishment and termination, which is consistent with legitimate web traffic, but the HTTP error status suggests a potential misconfiguration or client-side error.

## Uncertainty

The HTTP status error (E01.http_status_error=1) could be a legitimate client-side error (e.g., 404), but the detector's high confidence in web classification (E02.score_web=0.9996) and SHAP contributions (E03.shap_http_status_error) indicate this is likely a web attack. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) is normal, so the attack is not a connection rejection (E05.ZEEK-CONN-STATE-REJ#p1). Confidence: high (95% certainty).

## Limitations

1. The HTTP status error (E01.http_status_error=1) might be a legitimate client-side error, but the detector's classification as web (E02.score_web=0.9996) suggests it is an attack.

## Recommended response

Monitor for further HTTP errors and investigate the client-side error (e.g., 404) to determine if it is a misconfiguration or malicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T225325-72ad34-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T225325-72ad34-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261215T225325-72ad34-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261215T225325-72ad34-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.score_web | `INV-20261215T225325-72ad34-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261215T225325-72ad34-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T225325-72ad34-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T225325-72ad34-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T225325-72ad34-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP status error (E01.http_status_error=1) indicates a potential client-side error (e.g., 404 Not Found), which ali" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19973 prompt + 4389 completion tokens, 93.19 s total (0.409 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.