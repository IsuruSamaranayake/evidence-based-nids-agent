# Incident report: case C027814

- Investigation ID: `INV-20261214T235107-723abb` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state "SF", which is common in web traffic but also aligns with normal HTTP request/response cycles (E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E05.ZEEK-CONN-STATE-SF#p1]
2. The flow exhibits HTTP GET method usage (E01.is_GET_mthd) and an HTTP status error (E01.http_status_error), both above the benign 95th percentile, suggesting an attempt to exploit a web vulnerability (E01.is_GET_mthd, E01.http_status_error). [E01.is_GET_mthd, E01.http_status_error]
3. The detector’s SHAP analysis highlights HTTP-specific features (e.g., `http_status_error`, `is_GET_mthd`, `files_total_bytes`) contributing significantly to the web-class prediction (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed HTTP GET request with an error status and file transfer activity strongly suggests a web exploitation attempt, such as Cross-Site Scripting (XSS) or a DoS attack targeting HTTP endpoints (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes, E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The benign reference flow share for HTTP GET (E01.benign_share_service) is low (0.0343), but this does not negate the detector’s confidence, as the model’s SHAP values emphasize HTTP-specific features over general traffic patterns.

## Uncertainty

No conflicting evidence exists to contradict the web-class prediction. However, the detector’s confidence (0.9996) is based on model attribution rather than real-world causality, so while the traffic aligns with web exploitation patterns, the exact attack mechanism cannot be definitively determined from passive analysis alone.

## Limitations

1. The model’s SHAP analysis describes *model* behavior, not the actual attack vector. For example, the presence of HTTP GET and error statuses could indicate legitimate testing or a benign misconfiguration, though the high score suggests the detector prioritizes web traffic over other classes.

## Recommended response

Monitor for repeated or escalated web traffic on the same endpoint, as this may indicate persistent exploitation attempts. Consider implementing rate-limiting or WAF rules to mitigate potential XSS/DoS risks (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235107-723abb-T01` | observation | {"record_id": "C027814", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235107-723abb-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T235107-723abb-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235107-723abb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T235107-723abb-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235107-723abb-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T235107-723abb-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T235107-723abb-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235107-723abb-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235107-723abb-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261214T235107-723abb-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.files_total_bytes | `INV-20261214T235107-723abb-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15098 prompt + 1285 completion tokens, 33.28 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.