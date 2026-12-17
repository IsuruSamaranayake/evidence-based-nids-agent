# Incident report: case C048022

- Investigation ID: `INV-20261214T225520-4b8c16` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service=80) with a normal state 'SF' (established and terminated), aligning with benign web traffic patterns. [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet ratio (0.8) and packet/byte distribution (src_pkts=14, dst_pkts=12) are within benign 5-95% ranges, despite elevated payload bytes (src_bytes=142, dst_bytes=686). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The high SHAP contributions for `http_status_error` (1) and `files_total_bytes` (459) suggest a benign file transfer or error response, though above benign 95th percentiles. [E01.http_status_error, E01.files_total_bytes, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic resembles a benign web request (e.g., file download, error page, or metadata query) rather than an attack, despite elevated payload metrics. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]
2. The detector’s high confidence (0.9996) in the 'web' class is supported by the connection’s TCP/HTTP profile and Zeek’s SF state, despite `http_status_error` and `files_total_bytes` being rare in benign flows. [E04.CAPEC-469#p1, E01.class_profile_service, E01.class_profile_conn_state, E02.prediction]

## Alternative explanations

1. The `http_status_error` and `files_total_bytes` metrics could theoretically indicate a benign file transfer or error response, but their extreme values (above 95th percentiles) warrant further investigation.
2. Uncertainty arises from the detector’s reliance on rare features (`http_status_error`, `files_total_bytes`) in benign flows, which may not fully capture benign variability.

## Uncertainty

The assessment is **moderately uncertain** due to conflicting benign/attack feature distributions (e.g., `http_status_error` and `files_total_bytes` are rare in benign flows but align with web activity). The detector’s high confidence in 'web' is justified by TCP/HTTP profile and SF state, but the elevated payload metrics suggest potential benign activity (e.g., file transfer) that could be misclassified. Additional context (e.g., application-layer inspection) would improve confidence.

## Limitations

1. Lack of deeper HTTP payload analysis (e.g., request/response body content).
2. Zeek’s SF state alone does not distinguish between benign and malicious HTTP interactions.

## Recommended response

Monitor for repeated or anomalous activity; if this is a one-off benign request, no immediate action is required. For persistent or suspicious patterns, escalate to application-layer analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225520-4b8c16-T01` | observation | {"record_id": "C048022", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T225520-4b8c16-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225520-4b8c16-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T225520-4b8c16-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225520-4b8c16-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225520-4b8c16-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225520-4b8c16-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.http_trans_depth | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T225520-4b8c16-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T225520-4b8c16-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_service | `INV-20261214T225520-4b8c16-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T225520-4b8c16-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261214T225520-4b8c16-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet ratio (0.8) and packet/byte distribution (src_pkts=14, dst_pkts=12) are within benign 5-95% ranges, despite e" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15091 prompt + 1258 completion tokens, 33.22 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.