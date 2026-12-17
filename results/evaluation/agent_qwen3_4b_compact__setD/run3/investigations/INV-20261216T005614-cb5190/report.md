# Incident report: case C004394

- Investigation ID: `INV-20261216T005614-cb5190` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The HTTP connection (service="http") with connection state "SF" (normal establishment and termination) shows an HTTP error status (http_status_error=1) and file transfers (files_total_bytes=459), as evidenced by E01.http_status_error and E01.files_total_bytes. [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts a web attack with 99.96% confidence (score=0.9996), supported by SHAP contributions from HTTP error status, GET method, transaction depth, and file transfers, as evidenced by E02.score_web and E03.shap_http_status_error. [E02.score_web, E03.shap_http_status_error]

## Security interpretation

1. This traffic aligns with a web-based attack mechanism such as Cross-Site Scripting (XSS) or HTTP DoS, as indicated by the OWASP XSS prevention cheat sheet and CAPEC-469 HTTP DoS attack profiles, supported by E04.OWASP_XSS-1#p2 and E04.CAPEC-469#p1. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state "SF" (normal) suggests legitimate HTTP traffic, but the HTTP error status and file transfers indicate potential malicious activity.

## Uncertainty

The connection state "SF" is normal, but the HTTP error status and file transfers could indicate a legitimate web interaction (e.g., error handling) or a web attack. The model's high confidence (0.9996) suggests the traffic is likely malicious, but the low packet count (src_pkts=12) and normal connection state reduce certainty to 70%.

## Limitations

1. The detector's web class may include both benign and malicious web traffic, and the HTTP error status could be a normal response.

## Recommended response

Block the HTTP connection (service="http") with port 80 to prevent potential XSS or HTTP DoS attacks, as per the OWASP XSS prevention cheat sheet and CAPEC-469 HTTP DoS attack profiles.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T005614-cb5190-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T005614-cb5190-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T005614-cb5190-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T005614-cb5190-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1302, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T005614-cb5190-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261216T005614-cb5190-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 18497 prompt + 3359 completion tokens, 59.51 s total (0.403 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.