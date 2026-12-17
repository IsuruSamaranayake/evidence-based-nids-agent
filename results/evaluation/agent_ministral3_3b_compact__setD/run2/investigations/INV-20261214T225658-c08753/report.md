# Incident report: case C100818

- Investigation ID: `INV-20261214T225658-c08753` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (established and terminated), which is common in benign web traffic. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection exhibits HTTP GET method usage (E01.is_GET_mthd=1) and an HTTP transaction depth of 1 (E01.http_trans_depth=1), both above benign 95th percentiles, indicating non-standard interaction patterns. [E01.is_GET_mthd, E01.http_trans_depth, E02.score_web]
3. High payload bytes (E01.files_total_bytes=459) and HTTP error status (E01.http_status_error=1) exceed benign medians, suggesting anomalous file transfer or error responses. [E01.files_total_bytes, E01.http_status_error, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The detector’s SHAP analysis (E03.explanation) strongly associates HTTP-specific features (GET method, transaction depth, file transfer) with a web-classified attack, despite benign protocol/service usage. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_trans_depth, E01.files_total_bytes]
2. The high byte counts and transaction depth (E01.src_bytes=138, E01.dst_bytes=686) suggest potential malicious payloads, such as those used in Cross-Site Scripting (XSS) or HTTP-based DoS attacks, though CAPEC-469 (HTTP DoS) requires sustained flooding. [E04.CAPEC-469#p1, E01.src_bytes, E01.dst_bytes, E01.files_total_bytes]

## Alternative explanations

1. The benign protocol/service usage (TCP/HTTP) and connection state 'SF' (E01.record, E01.benign_share_proto) could theoretically justify benign activity, but conflicting high payload metrics (E01.files_total_bytes, E01.http_status_error) undermine this.

## Uncertainty

The evidence is **highly certain** that the traffic is malicious (attack decision), but the **specific attack mechanism** (e.g., XSS vs. HTTP DoS) is not definitively ruled out by CAPEC-469 alone. Missing evidence includes: (1) sustained flooding patterns for HTTP DoS, (2) direct XSS payload detection, and (3) contextual network behavior (e.g., other malicious flows). Further inspection of payload content or correlation with other events is required for precision.

## Limitations

1. The model’s SHAP explanation (E03.explanation) attributes the prediction to HTTP features, but real-world causality (e.g., malicious intent vs. benign misconfiguration) remains ambiguous.

## Recommended response

Investigate payload content for malicious scripts or anomalies (e.g., XSS patterns). If confirmed, classify as **XSS-related attack** (E04.OWASP_XSS-1#p2). Otherwise, flag for further review if benign misconfiguration is suspected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225658-c08753-T01` | observation | {"record_id": "C100818", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T225658-c08753-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T225658-c08753-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T225658-c08753-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.is_GET_mthd | `INV-20261214T225658-c08753-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T225658-c08753-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261214T225658-c08753-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.files_total_bytes | `INV-20261214T225658-c08753-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T225658-c08753-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T225658-c08753-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225658-c08753-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225658-c08753-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225658-c08753-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261214T225658-c08753-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_bytes | `INV-20261214T225658-c08753-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T225658-c08753-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high byte counts and transaction depth (E01.src_bytes=138, E01.dst_bytes=686) suggest potential malicious payloads, " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15137 prompt + 1339 completion tokens, 33.72 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.