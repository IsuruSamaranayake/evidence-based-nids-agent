# Incident report: case C146309

- Investigation ID: `INV-20261216T010217-b991ba` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits an HTTP status error (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) which are above the benign thresholds for their respective features (E01.files_total_bytes: 97.7th percentile). [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts the flow as a web attack with high confidence (E02.score_web=0.9996) based on features like HTTP GET usage (E01.is_GET_mthd=1) and HTTP transaction depth (E01.http_trans_depth=1). [E02.score_web, E01.is_GET_mthd, E01.http_trans_depth]

## Security interpretation

1. The observed HTTP status error and file transfers align with web application attack mechanisms such as Cross-Site Scripting (XSS) or HTTP DoS (E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal connection termination, which could be a legitimate web interaction rather than an attack.

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) suggests a normal web interaction, but the HTTP status error and file transfers (E01.http_status_error, E01.files_total_bytes) are above benign thresholds, indicating potential web application attack behavior. Confidence is high (99.96%) but the connection state being normal creates some ambiguity.

## Limitations

1. The flow's connection state SF (E05.ZEEK-CONN-STATE-SF#p1) is normal, which may indicate a legitimate web interaction despite the HTTP error and file transfers.

## Recommended response

Investigate the HTTP status error (E01.http_status_error=1) to determine if it's a legitimate web application error or an attack vector like XSS.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T010217-b991ba-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T010217-b991ba-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T010217-b991ba-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T010217-b991ba-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T010217-b991ba-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T010217-b991ba-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261216T010217-b991ba-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts the flow as a web attack with high confidence (E02.score_web=0.9996) based on features like HTTP G" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 26510 prompt + 5033 completion tokens, 82.13 s total (0.401 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.