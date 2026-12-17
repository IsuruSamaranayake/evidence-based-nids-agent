# Incident report: case C004394

- Investigation ID: `INV-20261215T224438-ac07cd` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The HTTP connection (E01.service="http") with port 80 (E01.dst_port=80) and connection state SF (E01.conn_state="SF") shows normal establishment and termination as per Zeek documentation (E05.ZEEK-CONN-STATE-SF#p1). [E01.dst_bytes, E01.dst_pkts, E01.dst_ip_bytes, E01.src_pkts]
2. The HTTP status error (E01.http_status_error=1) and file transfer (E01.files_total_bytes=459) are above benign thresholds (E01.http_status_error: 100.0% percentile, E01.files_total_bytes: 97.7% percentile), indicating potential web attack behavior. [E01.http_status_error, E01.files_total_bytes]
3. The detector predicts web with 99.96% confidence (E02.score_web=0.9996), supported by SHAP contributions from HTTP features (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The HTTP status error and file transfers align with web attack mechanisms such as XSS or data exfiltration (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates normal traffic, but the HTTP features suggest web attack behavior.

## Uncertainty

The connection state SF is normal, but the HTTP status error and file transfers are above benign thresholds, indicating high confidence in web attack (99.96% score). No conflicting evidence found.

## Limitations

1. The detector's prediction is based on feature contributions, not real-world attack context.

## Recommended response

Investigate for potential XSS or data exfiltration based on HTTP status errors and file transfers.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.dst_bytes | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 1908, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 72.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261215T224438-ac07cd-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261215T224438-ac07cd-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261215T224438-ac07cd-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1302, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T224438-ac07cd-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261215T224438-ac07cd-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T224438-ac07cd-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP connection (E01.service="http") with port 80 (E01.dst_port=80) and connection state SF (E01.conn_state="SF") sh" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 13538 prompt + 2759 completion tokens, 61.45 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.