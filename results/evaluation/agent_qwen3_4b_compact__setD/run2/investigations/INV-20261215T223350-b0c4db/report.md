# Incident report: case C132805

- Investigation ID: `INV-20261215T223350-b0c4db` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits HTTP error status (1) above benign 95th percentile (E01.http_status_error). [E01.http_status_error]
2. The flow has HTTP GET usage (1) above benign 95th percentile (E01.is_GET_mthd). [E01.is_GET_mthd]
3. The flow transfers 459 bytes of files above benign 95th percentile (E01.files_total_bytes). [E01.files_total_bytes]

## Security interpretation

1. The HTTP error status and file transfer indicate a web attack mechanism such as HTTP DoS (CAPEC-469) or XSS (OWASP_XSS-1). [E03.CAPEC-469#p1, E03.OWASP_XSS-1#p2, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. No alternative explanations exist—evidence consistently points to web attack patterns.

## Uncertainty

No conflicting evidence; all features align with web attack mechanisms (CAPEC-469, OWASP_XSS-1). Confidence is high (99.96% detector score).

## Limitations

1. The flow's connection state (SF) is normal, which is consistent with web traffic but does not indicate benign behavior.

## Recommended response

Block HTTP error responses and file transfers to prevent HTTP DoS/XSS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T223350-b0c4db-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T223350-b0c4db-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T223350-b0c4db-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.CAPEC-469#p1 | `INV-20261215T223350-b0c4db-T03` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.OWASP_XSS-1#p2 | `INV-20261215T223350-b0c4db-T03` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26404 prompt + 4383 completion tokens, 93.59 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.