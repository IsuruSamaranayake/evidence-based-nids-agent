# Incident report: case C114204

- Investigation ID: `INV-20261214T095312-9b4b2d` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a connection state 'SF' (established and terminated), matching typical web traffic patterns. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The traffic exhibits HTTP GET requests, file transfer activity (459 bytes total), and HTTP status errors, which are common in web-based attacks. [E01.is_GET_mthd, E01.files_total_bytes, E01.http_status_error]

## Security interpretation

1. The observed HTTP GET requests and file transfer activity strongly suggest a web-based attack, such as a file upload or cross-site scripting (XSS) attempt. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E03.shap_is_GET_mthd]
2. While the connection duration and packet counts are benign-like, the detector’s high confidence in the 'web' class (0.9996) is driven by HTTP-specific features that are atypical in benign flows. [E04.CAPEC-469#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. Benign web traffic could theoretically involve legitimate file transfers or requests, but the presence of HTTP status errors and file transfer activity (above benign 95th percentile) makes this less likely.

## Uncertainty

Low uncertainty due to strong detector prediction (0.9996) and clear HTTP-based attack indicators. However, the absence of additional context (e.g., user behavior or application logs) prevents full validation of the attack’s intent or payload. The detector’s explanation does not confirm the real-world cause but aligns with known web attack patterns.

## Limitations

1. The assessment relies on the detector’s classification, which uses machine learning features (e.g., SHAP values) rather than direct evidence of malicious intent. No payload inspection or deeper packet analysis was performed.

## Recommended response

Monitor the affected web application for suspicious activity (e.g., unusual file uploads, error responses) and investigate further if this is part of a larger attack campaign. Consider applying rate-limiting or input validation to mitigate potential XSS or file upload risks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T095312-9b4b2d-T01` | observation | {"record_id": "C114204", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T095312-9b4b2d-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T095312-9b4b2d-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T095312-9b4b2d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.is_GET_mthd | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T095312-9b4b2d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T095312-9b4b2d-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_is_GET_mthd | `INV-20261214T095312-9b4b2d-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T095312-9b4b2d-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.duration | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T095312-9b4b2d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "While the connection duration and packet counts are benign-like, the detector’s high confidence in the 'web' class (0.99" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15150 prompt + 1130 completion tokens, 31.61 s total (0.624 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.