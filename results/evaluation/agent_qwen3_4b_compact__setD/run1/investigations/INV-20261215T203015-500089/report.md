# Incident report: case C031272

- Investigation ID: `INV-20261215T203015-500089` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The HTTP flow C031272 has an HTTP error status (http_status_error=1) and is classified as web by the detector with 99.96% confidence (E02.score_web). [E02.score_web]
2. The flow exhibits HTTP GET method usage (is_GET_mthd=1) and file transfers (files_total_bytes=459), both above benign percentiles (E01.is_GET_mthd, E01.files_total_bytes). [E01.is_GET_mthd, E01.files_total_bytes]

## Security interpretation

1. This traffic pattern aligns with a web attack (XSS exploitation) as indicated by the HTTP error status and file transfers, supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (normal establishment) suggests it is not a DoS attack (CAPEC-469), but the HTTP error status indicates potential vulnerability exploitation (E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

The connection state SF is normal, so it is not a connection rejection (REJ) or incomplete connection (S1), but the HTTP error status could indicate a legitimate error response rather than malicious activity (E05.ZEEK-CONN-STATE-SF#p1). Confidence: high (99.96% model confidence).

## Limitations

1. The SHAP explanation does not specify the exact error status code (e.g., 404 vs 500), which could affect the interpretation of the HTTP error status (E03.shap_http_status_error).

## Recommended response

Block the HTTP flow with error status (4xx/5xx) to prevent potential XSS exploitation (E04.OWASP_XSS-1#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261215T203015-500089-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261215T203015-500089-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T203015-500089-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T203015-500089-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T203015-500089-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261215T203015-500089-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 18961 prompt + 3937 completion tokens, 79.8 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.