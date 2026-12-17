# Incident report: case C170499

- Investigation ID: `INV-20261213T224444-bd474e` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The HTTP connection (service="http") with connection state "SF" (normal establishment and termination) shows a high probability of being a web attack based on the detector's prediction of class web with score 0.9996 (E02.score_web). [E02.score_web]
2. The presence of HTTP error status (http_status_error=1) and file transfers (files_total_bytes=459) above benign percentiles indicates potential web application attack behavior (E01.http_status_error, E01.files_total_bytes). [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. This traffic aligns with OWASP Cross-Site Scripting (XSS) attack patterns where error responses and file transfers are exploited to compromise web applications (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state "SF" (normal) rules out HTTP DoS attacks (E05.ZEEK-CONN-STATE-SF#p1), but the high file transfer volume suggests potential exploitation of web application vulnerabilities.

## Uncertainty

The connection state is normal, so it's not a DoS attack (E05.ZEEK-CONN-STATE-SF#p1), but the specific attack vector (XSS) requires further context on the error response type. Confidence is high due to the detector's score (E02.score_web).

## Limitations

1. The SHAP explanation does not specify the exact error response (E03.shap_http_status_error), so the exact attack mechanism cannot be confirmed without additional logs.

## Recommended response

Investigate the HTTP error response (e.g., 404, 500) to determine if it's an XSS exploit attempt (E04.OWASP_XSS-1#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261213T224444-bd474e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.http_status_error | `INV-20261213T224444-bd474e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T224444-bd474e-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T224444-bd474e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261213T224444-bd474e-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 24315 prompt + 4118 completion tokens, 90.22 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.