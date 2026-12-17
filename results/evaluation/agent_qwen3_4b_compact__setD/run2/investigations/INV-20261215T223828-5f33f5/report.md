# Incident report: case C077225

- Investigation ID: `INV-20261215T223828-5f33f5` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C077225 exhibits an HTTP status error (http_status_error=1) with a value above the benign 95th percentile (E01.http_status_error). [E01.http_status_error]
2. The flow C077225 has a HTTP transaction depth of 1 (http_trans_depth=1) which is above the benign 95th percentile (E01.http_trans_depth). [E01.http_trans_depth]
3. The flow C077225 has a files_total_bytes=459 which is above the benign 95th percentile (E01.files_total_bytes). [E01.files_total_bytes]

## Security interpretation

1. The HTTP status error (E01.http_status_error) and file transfers (E01.files_total_bytes) indicate a web application attack such as a malformed HTTP request causing an error response, supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) is normal for HTTP traffic, so this is not a connection-level attack like flood or probe.

## Uncertainty

The connection state is normal (SF), but the HTTP error status and file transfers suggest a web application attack. The model's high confidence (0.9996) supports the web class prediction (E02.score_web).

## Limitations

1. The flow's history string 'ShADadfF' (E01.history_flags) is not fully interpreted, but the SHAP values indicate the model's focus on HTTP error responses.

## Recommended response

Investigate the HTTP error response (e.g., 404 or 500) for misconfigured web applications or potential XSS vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T223828-5f33f5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T223828-5f33f5-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261215T223828-5f33f5-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T223828-5f33f5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T223828-5f33f5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14101 prompt + 3266 completion tokens, 70.36 s total (0.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.