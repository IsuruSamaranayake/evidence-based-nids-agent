# Incident report: case C048022

- Investigation ID: `INV-20261214T215514-36603a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service=80) with a single HTTP transaction depth of 1, matching common web traffic patterns. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.http_trans_depth]
2. The flow exhibits HTTP GET method usage (above benign 95th percentile) and file transfer activity (459 bytes), indicative of web-based data retrieval or payload delivery. [E01.is_GET_mthd, E01.files_total_bytes, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The observed traffic aligns with web-based exploitation patterns, such as Cross-Site Scripting (XSS) attacks, where payloads are transmitted via HTTP requests and responses. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The detector’s high confidence (score 0.9996) in classifying this flow as 'web' is supported by the presence of HTTP-specific features (GET, error status, file transfer) that are rare in benign traffic. [E04.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The benign reference shares for protocol (TCP) and connection state (SF) overlap with this flow, but the HTTP-specific features (GET, status error, file transfer) strongly deviate from benign expectations.

## Uncertainty

No conflicting evidence exists, but the detector’s classification relies on HTTP-specific features that may not fully capture all benign HTTP interactions (e.g., non-interactive scans or legitimate error responses). The margin of confidence is extremely high, but real-world context (e.g., user behavior, application logic) could refine the assessment further.

## Limitations

1. The detector’s explanation is based on SHAP values and model attribution, not real-world causality. Additional context (e.g., application logs, user activity) would strengthen the interpretation.

## Recommended response

Monitor for further web-based interactions (e.g., additional GET requests, file transfers) and investigate if this flow is part of a larger attack campaign. Consider applying rate-limiting or WAF rules to mitigate potential XSS or similar web exploits.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T215514-36603a-T01` | observation | {"record_id": "C048022", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T215514-36603a-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T215514-36603a-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.http_trans_depth | `INV-20261214T215514-36603a-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T215514-36603a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215514-36603a-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T215514-36603a-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T215514-36603a-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215514-36603a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215514-36603a-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261214T215514-36603a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T215514-36603a-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T215514-36603a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T215514-36603a-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15104 prompt + 1104 completion tokens, 31.7 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.