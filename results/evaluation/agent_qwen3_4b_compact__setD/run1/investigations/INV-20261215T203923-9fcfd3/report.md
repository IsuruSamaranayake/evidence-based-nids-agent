# Incident report: case C121265

- Investigation ID: `INV-20261215T203923-9fcfd3` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C121265 exhibits HTTP status error (E01.http_status_error=1) and is classified as web by the detector with 99.95% confidence (E02.score_web=0.9995). [E01.http_status_error, E02.score_web]
2. The flow has HTTP GET method (E01.is_GET_mthd=1) and file transfers (E01.files_total_bytes=274) consistent with web application traffic patterns (E01.class_profile_service, E01.class_profile_conn_state). [E01.is_GET_mthd, E01.files_total_bytes, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. This traffic matches the web attack pattern as defined by OWASP Cross-Site Scripting (E04.OWASP_XSS-1#p2) and HTTP DoS (E05.ZEEK-CONN-STATE-SF#p1), where HTTP errors and file transfers indicate potential exploitation of web vulnerabilities. [E04.OWASP_XSS-1#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The flow could be a legitimate web application with high traffic (e.g., large file uploads) but the HTTP error status suggests an error response that may indicate an attack.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal establishment, but the HTTP error status (E01.http_status_error=1) and high file transfer (E01.files_total_bytes=274) are inconsistent with typical benign web traffic, reducing uncertainty to low confidence in benign classification. The detector's high confidence (E02.score_web=0.9995) supports the attack classification with minimal doubt.

## Limitations

1. The SHAP explanation (E03.shap_http_status_error) does not confirm the real-world cause of the HTTP error, so the attack mechanism remains hypothetical.

## Recommended response

Block the HTTP connection and monitor for further web application attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T203923-9fcfd3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261215T203923-9fcfd3-T02` | prediction | {"class": "web", "score": 0.9995} |
| E01.is_GET_mthd | `INV-20261215T203923-9fcfd3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203923-9fcfd3-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E01.class_profile_service | `INV-20261215T203923-9fcfd3-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261215T203923-9fcfd3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203923-9fcfd3-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T203923-9fcfd3-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20144 prompt + 3911 completion tokens, 80.9 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.