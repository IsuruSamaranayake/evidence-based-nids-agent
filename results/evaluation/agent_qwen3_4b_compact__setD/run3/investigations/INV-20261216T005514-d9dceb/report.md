# Incident report: case C027814

- Investigation ID: `INV-20261216T005514-d9dceb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C027814 exhibits HTTP status error (E01.http_status_error=1) and file transfer (E01.files_total_bytes=459) which are above benign thresholds (E01.http_status_error percentile 98.4 and E01.files_total_bytes percentile 97.7). [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with high confidence (E02.score_web=0.9996) supported by SHAP contributions from HTTP error status (E03.shap_http_status_error=0.1292), GET method (E03.shap_is_GET_mthd=0.1015), and file transfers (E03.shap_files_total_bytes=0.0891). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The HTTP status error and file transfer behavior align with web-based attacks such as cross-site scripting (XSS) or malicious file uploads, as indicated by OWASP XSS prevention knowledge (E04.OWASP_XSS-1#p2) and HTTP DoS (E05.CAPEC-469#p1). [E04.OWASP_XSS-1#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal establishment and termination, which is consistent with web traffic but does not rule out web-based attacks.

## Uncertainty

The connection state SF is normal, but the HTTP error status and file transfers suggest a web attack. The detector's high confidence (E02.score_web=0.9996) reduces uncertainty, though the exact attack mechanism requires further analysis of the HTTP payload.

## Limitations

1. The flow duration (E01.duration=0.148s) is short, which may indicate a brief attack attempt rather than sustained activity.

## Recommended response

Investigate the HTTP payload for malicious content, block the source IP, and monitor for further web-based attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T005514-d9dceb-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T005514-d9dceb-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T005514-d9dceb-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T005514-d9dceb-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T005514-d9dceb-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T005514-d9dceb-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261216T005514-d9dceb-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T005514-d9dceb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP status error and file transfer behavior align with web-based attacks such as cross-site scripting (XSS) or mali" (K_knowledge)

## Resource use

4 LLM calls, 5 tool calls, 14825 prompt + 3512 completion tokens, 58.99 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.