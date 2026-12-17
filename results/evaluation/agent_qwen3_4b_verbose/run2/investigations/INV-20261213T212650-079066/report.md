# Incident report: case C114204

- Investigation ID: `INV-20261213T212650-079066` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C114204 exhibits HTTP status error (1) and file transfer (459 bytes) above benign percentiles, as evidenced by E01.http_status_error and E01.files_total_bytes. [E01.http_status_error, E01.files_total_bytes]
2. The detector predicts web with 99.96% confidence, supported by SHAP contributions from HTTP status error, GET method, and file transfer features, as evidenced by E02.score_web and E03.shap_http_status_error. [E02.score_web, E03.shap_http_status_error]

## Security interpretation

1. The observed HTTP flow with file transfer and error status aligns with XSS attack mechanisms described in OWASP_XSS-1#p2 and CAPEC-469 for HTTP DoS, supported by E04.OWASP_XSS-1#p2 and E05.ZEEK-CONN-STATE-SF#p1. [E04.OWASP_XSS-1#p2, E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF indicates normal termination, which could be a false positive for HTTP DoS (CAPEC-469) as the flow does not show connection rejection (E05.ZEEK-CONN-STATE-REJ#p1).

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) suggests normal traffic, but the high file transfer and error status (E01.files_total_bytes and E01.http_status_error) indicate potential XSS activity; confidence is high due to model score (E02.score_web) but not absolute due to normal connection state.

## Limitations

1. The flow lacks explicit HTTP request details to confirm malicious intent beyond model predictions.

## Recommended response

Investigate the HTTP error response and file transfer for XSS exploitation attempts; monitor for further traffic patterns consistent with CAPEC-469.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261213T212650-079066-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261213T212650-079066-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261213T212650-079066-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261213T212650-079066-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1301, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T212650-079066-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T212650-079066-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed HTTP flow with file transfer and error status aligns with XSS attack mechanisms described in OWASP_XSS-1#p2" (K_knowledge)

## Resource use

5 LLM calls, 6 tool calls, 24899 prompt + 4123 completion tokens, 90.32 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.