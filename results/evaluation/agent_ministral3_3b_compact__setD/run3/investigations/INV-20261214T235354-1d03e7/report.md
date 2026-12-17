# Incident report: case C048022

- Investigation ID: `INV-20261214T235354-1d03e7` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a share of 0.0343 in benign reference flows, indicating a high likelihood of web traffic. [E01.benign_share_service]
2. The connection state 'SF' (established and terminated) aligns with normal HTTP traffic, excluding rejected or ongoing connections. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. HTTP GET method and HTTP error status (both above benign 95th percentile) strongly suggest an active web request, supported by high byte transfer (459 bytes). [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
4. The detector’s Random Forest model predicts this flow as 'web' with a score of 0.9996, supported by SHAP contributions for HTTP-specific features. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]

## Security interpretation

1. The observed traffic resembles a legitimate web request, potentially involving file transfer or error handling (e.g., XSS payload delivery or misconfigured web app interaction). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.files_total_bytes, E01.http_status_error]
2. While benign metrics (packet/byte counts) are within ranges, the high SHAP contributions for HTTP-specific features (e.g., GET method, error status) suggest an attack mechanism rather than benign activity. [E04.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error, E02.score_web]

## Alternative explanations

1. The connection could be a benign web interaction (e.g., a misconfigured web app or automated tool), but the detector’s high confidence in 'web' class and SHAP contributions for suspicious HTTP features (GET, error status, file transfer) make this less likely.

## Uncertainty

Low uncertainty due to strong detector prediction (0.9996) and clear HTTP-specific features, but no direct evidence rules out a benign web request (e.g., automated testing or misbehaving service). Further investigation (e.g., payload inspection) would be needed to confirm malicious intent.

## Limitations

1. No packet-level payload inspection available to confirm malicious intent beyond HTTP headers.

## Recommended response

Monitor for repeated suspicious interactions (e.g., multiple GET requests with error statuses) or escalate to security operations if this appears part of a larger attack pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T235354-1d03e7-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.record | `INV-20261214T235354-1d03e7-T01` | observation | {"record_id": "C048022", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T235354-1d03e7-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261214T235354-1d03e7-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T235354-1d03e7-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T235354-1d03e7-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T235354-1d03e7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T235354-1d03e7-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T235354-1d03e7-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T235354-1d03e7-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0908, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235354-1d03e7-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235354-1d03e7-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E04.CAPEC-469#p1 | `INV-20261214T235354-1d03e7-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.score_web | `INV-20261214T235354-1d03e7-T02` | prediction | {"class": "web", "score": 0.9996} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15064 prompt + 1130 completion tokens, 31.85 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.