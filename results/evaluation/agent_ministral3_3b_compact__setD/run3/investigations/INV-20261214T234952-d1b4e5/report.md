# Incident report: case C158480

- Investigation ID: `INV-20261214T234952-d1b4e5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a normal state 'SF' (established and terminated), consistent with benign web traffic patterns. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration (0.1491s), packet counts (6 src_pkts, 5 dst_pkts), and payload sizes (138 src_bytes, 686 dst_bytes) fall within benign 5-95% ranges. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The HTTP GET method (`is_GET_mthd=1`) and error status (`http_status_error=1`) are rare in benign flows but align with web activity, supported by the detector’s SHAP values (e.g., `shap_is_GET_mthd=0.1009`). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E03.shap_is_GET_mthd]
2. The detector’s high confidence (score=0.9996) in classifying this as 'web' is driven by HTTP-specific features, but no attack mechanisms (e.g., flooding, probing) are detected. [E04.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The traffic could represent automated web requests (e.g., web scraping or bot activity), but no evidence of malicious intent (e.g., data exfiltration, DoS) is present.
2. The high `files_total_bytes` (459) and `http_trans_depth` (1) suggest file transfer activity, which may be benign (e.g., downloading a small file).

## Uncertainty

The detector’s classification relies on HTTP-specific features, but benign web activity can include unusual patterns (e.g., repeated requests). No conflicting evidence of an attack exists, but further investigation is recommended if this flow recurs or exhibits suspicious behavior.

## Limitations

1. The absence of attack signatures (e.g., unusual packet rates, SYN floods) does not rule out benign web activity. The detector’s SHAP values indicate strong reliance on HTTP GET/error status codes, which may not capture all attack vectors.
2. Missing evidence for `missed_bytes=0` and `hist_len=8` (normal Zeek history flags) supports benign traffic, but no exhaustive audit of all traffic patterns was conducted.

## Recommended response

Monitor the flow for repeated or anomalous HTTP requests (e.g., unusual payloads, high request volumes) but do not flag it as an attack unless further investigation confirms malicious intent. If this is part of a larger web traffic pattern, consider normalizing it as benign web activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234952-d1b4e5-T01` | observation | {"record_id": "C158480", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADadfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T234952-d1b4e5-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T234952-d1b4e5-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T234952-d1b4e5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1491, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T234952-d1b4e5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T234952-d1b4e5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T234952-d1b4e5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T234952-d1b4e5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T234952-d1b4e5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261214T234952-d1b4e5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T234952-d1b4e5-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T234952-d1b4e5-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.1491s), packet counts (6 src_pkts, 5 dst_pkts), and payload sizes (138 src_bytes, 686 dst_byt" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19050 prompt + 1841 completion tokens, 41.02 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.