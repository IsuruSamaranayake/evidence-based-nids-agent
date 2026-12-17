# Incident report: case C027814

- Investigation ID: `INV-20261215T202429-5c71eb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The flow C027814 has a connection state of SF (normal establishment and termination) as per E05.ZEEK-CONN-STATE-SF#p1, but the detector predicts web with 99.96% confidence based on HTTP error status (E01.http_status_error=1), GET method usage (E01.is_GET_mthd=1), and file transfers (E01.files_total_ [E05.ZEEK-CONN-STATE-SF#p1, E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]
2. The HTTP transaction depth is 1 (E01.http_trans_depth=1) and the flow shows file transfers of 459 bytes (E01.files_total_bytes=459), which aligns with web attack patterns as indicated by the OWASP XSS prevention cheat sheet (E04.OWASP_XSS-1#p2). [E01.http_trans_depth, E01.files_total_bytes, E04.OWASP_XSS-1#p2]

## Security interpretation

1. The presence of HTTP error status (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) indicates a potential web attack vector, specifically cross-site scripting (XSS) exploitation, as described in the OWASP XSS prevention cheat sheet (E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The flow could represent a legitimate web traffic with a 404 error page, but the high confidence in web class (E02.score_web=0.9996) and SHAP contributions (E03.shap_http_status_error, E03.shap_files_total_bytes) suggest it is more likely an attack than benign traffic.

## Uncertainty

The flow shows a single HTTP transaction with error status and file transfers, which could be a legitimate 404 response. However, the detector's high confidence (E02.score_web=0.9996) and SHAP features (E03.shap_http_status_error, E03.shap_files_total_bytes) indicate it is more likely an attack than benign traffic. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) confirms normal connection behavior, which is consistent with web attacks rather than floods or probes (E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S1#p1).

## Limitations

1. The flow has a single HTTP transaction (E01.http_trans_depth=1), which is less common in web attacks but could be part of a specific attack pattern.

## Recommended response

Investigate the HTTP error status (E01.http_status_error=1) and file transfers (E01.files_total_bytes=459) to determine if they are part of a cross-site scripting (XSS) attack or a legitimate web traffic error.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T202429-5c71eb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_status_error | `INV-20261215T202429-5c71eb-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T202429-5c71eb-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T202429-5c71eb-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T202429-5c71eb-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T202429-5c71eb-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T202429-5c71eb-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14695 prompt + 3698 completion tokens, 74.64 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.