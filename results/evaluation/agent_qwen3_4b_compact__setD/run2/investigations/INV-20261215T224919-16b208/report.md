# Incident report: case C048022

- Investigation ID: `INV-20261215T224919-16b208` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The HTTP connection (E01.record) shows a status error (http_status_error=1) and file transfer (files_total_bytes=459), both above benign thresholds, indicating potential web application interaction. [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with 99.96% confidence (E02.score_web) based on HTTP error status and file transfer features. [E02.score_web]

## Security interpretation

1. The HTTP error status (E01.http_status_error) and file transfer (E01.files_total_bytes) align with web attack mechanisms like probe for vulnerabilities or data exfiltration, supported by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2) and HTTP DoS (E05.ZEEK-CONN-STATE-SF#p1). [E04.OWASP_XSS-1#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal termination, which could be benign if the error status is a legitimate HTTP response (e.g., 404), but the high file transfer volume (459 bytes) suggests potential malicious activity.

## Uncertainty

The connection state SF is normal, but the HTTP error status and file transfer volume are unusual for benign flows. The evidence is consistent with a web attack, but the exact attack mechanism (e.g., probe vs. data exfiltration) is not fully confirmed without additional context.

## Limitations

1. The SHAP contributions (E03.shap_http_status_error) do not specify the exact HTTP error code, which could be benign (e.g., 404).

## Recommended response

Investigate the HTTP error status and file transfer activity for signs of web application exploitation (e.g., XSS or HTTP DoS).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T224919-16b208-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T224919-16b208-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261215T224919-16b208-T02` | prediction | {"class": "web", "score": 0.9996} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T224919-16b208-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T224919-16b208-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19471 prompt + 3931 completion tokens, 83.93 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.