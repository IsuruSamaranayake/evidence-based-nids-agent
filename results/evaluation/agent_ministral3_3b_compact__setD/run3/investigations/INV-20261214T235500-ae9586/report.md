# Incident report: case C146309

- Investigation ID: `INV-20261214T235500-ae9586` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF', which is consistent with benign web traffic patterns, occurring in 0.5506 of benign reference flows (E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration (0.1426 seconds, E01.duration) and packet counts (12 src_pkts, 10 dst_pkts, E01.src_pkts, E01.dst_pkts) fall within benign 5-95% ranges, despite HTTP GET usage (E01.is_GET_mthd) and file transfer activity (459 bytes, E01.files_total_bytes) being above benign percentiles. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.is_GET_mthd]

## Security interpretation

1. The detector strongly predicts this flow as web (E02.prediction, E02.score_web = 0.9996) due to HTTP-specific features like GET method usage, HTTP error status, and file transfer activity (E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The connection state 'SF' (E05.ZEEK-CONN-STATE-SF#p1) and benign packet metrics (E01.src_pkt_rate, E01.pkt_ratio_dst_src) suggest typical HTTP activity, despite HTTP error status and file transfer bytes being atypical for benign flows (E01.http_status_error, E01.files_total_bytes). [E04.CAPEC-469#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.http_status_error]

## Alternative explanations

1. The HTTP error status (E01.http_status_error) could indicate a benign server anomaly or misconfiguration rather than an attack, but further investigation is needed to confirm.
2. The high SHAP contributions for HTTP-specific features (E03.shap_http_status_error, E03.shap_is_GET_mthd) suggest the model interprets this as web traffic, but real-world context may differ.

## Uncertainty

Uncertainty stems from the atypical HTTP error status (E01.http_status_error) and file transfer activity (E01.files_total_bytes), which are above benign percentiles but may represent benign edge cases. The detector’s high confidence (E02.score_web) is strong, but the absence of repeated or malicious patterns (e.g., flood or probe behavior) does not fully exclude benign misconfigurations.

## Limitations

1. The model’s SHAP explanation (E03.explanation) describes model behavior, not the actual cause of the traffic.
2. No evidence of packet flooding or repeated connection attempts excludes attack classes like flood or probe (E01.src_pkt_rate, E01.src_pkts).

## Recommended response

Monitor the flow for repeated or escalated activity. If the HTTP error persists, investigate server-side misconfigurations or request payloads. No immediate action is required unless further suspicious behavior is detected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T235500-ae9586-T01` | observation | {"record_id": "C146309", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T235500-ae9586-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T235500-ae9586-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T235500-ae9586-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1426, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T235500-ae9586-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T235500-ae9586-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261214T235500-ae9586-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T235500-ae9586-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T235500-ae9586-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T235500-ae9586-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 83.56, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_status_error | `INV-20261214T235500-ae9586-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.1426 seconds, E01.duration) and packet counts (12 src_pkts, 10 dst_pkts, E01.src_pkts, E01.ds" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19416 prompt + 2313 completion tokens, 45.58 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.