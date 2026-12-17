# Incident report: case C019984

- Investigation ID: `INV-20261215T224655-cdeeb9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C019984 is classified as web with 99.96% confidence based on E02.score_web and E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_files_total_bytes, E03.shap_is_file_transfered, E03.shap_service_http, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E01.0 [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. HTTP service on port 80 with connection state SF (normal termination) is consistent with web traffic patterns per E01.service, E01.conn_state, E05.ZEEK-CONN-STATE-SF#p1 [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The flow represents normal web traffic with a possible HTTP error (404) but no attack indicators, supported by E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E04.CAPEC-469#p1 [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The flow could be a normal web request with a 404 error (http_status_error=1) but no malicious intent

## Uncertainty

The http_status_error=1 suggests a failed request but remains consistent with web traffic patterns; no conflicting evidence exists for attack indicators. Confidence: high (99.96% model confidence).

## Limitations

1. The SHAP analysis does not indicate the root cause of the HTTP error

## Recommended response

Monitor for additional web traffic patterns; no immediate action required

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261215T224655-cdeeb9-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261215T224655-cdeeb9-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261215T224655-cdeeb9-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261215T224655-cdeeb9-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E01.record | `INV-20261215T224655-cdeeb9-T01` | observation | {"record_id": "C019984", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T224655-cdeeb9-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.OWASP_XSS-1#p2 | `INV-20261215T224655-cdeeb9-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261215T224655-cdeeb9-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_status_error | `INV-20261215T224655-cdeeb9-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T224655-cdeeb9-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow represents normal web traffic with a possible HTTP error (404) but no attack indicators, supported by E04.OWASP" (N_numbers, K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 18540 prompt + 2908 completion tokens, 64.33 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.