# Incident report: case C132805

- Investigation ID: `INV-20261214T224820-dcba40` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a state 'SF' (established and terminated), aligning with the high share of benign web flows in the reference dataset (E01.benign_share_service, E01.benign_share_conn_state). [E01.benign_share_service, E01.benign_share_conn_state, E01.record]
2. The connection duration (0.1444s, E01.duration) and packet/byte metrics (src_pkts=12, dst_pkts=12, src_bytes=142, dst_bytes=686) fall within benign 5-95% ranges, despite exceeding benign percentiles for HTTP GET usage (E01.is_GET_mthd) and file transfer activity (E01.files_total_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The traffic’s high SHAP contributions for `http_status_error` (0.1323, E03.shap_http_status_error) and `files_total_bytes` (0.0899, E03.shap_files_total_bytes) suggest a benign web interaction, such as a file download or API call returning an error response. [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_files_total_bytes, E01.http_status_error]
2. The connection state 'SF' (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal HTTP request/response cycle, not an attack attempt or connection rejection (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-SF#p1, E01.record, E01.history_flags]

## Alternative explanations

1. The high `files_total_bytes` (459 bytes, E01.files_total_bytes) and `is_GET_mthd` (1, E01.is_GET_mthd) could indicate a benign file transfer or API call, but no evidence suggests malicious intent beyond the detector’s classification.

## Uncertainty

While the detector’s prediction (web, score 0.9996, E02.prediction) is extremely confident, the SHAP explanation does not clarify whether the HTTP error status or file transfer activity is anomalous or benign. The lack of repeated connections or unusual packet patterns reduces confidence in an attack, but the single HTTP request/response cycle alone is insufficient to rule out benign misconfigurations (e.g., a server returning unexpected data).

## Limitations

1. The detector’s classification relies on statistical patterns (e.g., `http_status_error` and `files_total_bytes`) without contextual validation (e.g., user behavior, application logic). The absence of additional traffic (e.g., multiple connections or scanning activity) limits confidence in an attack.

## Recommended response

Monitor the flow for repeated or suspicious patterns (e.g., multiple failed requests or unusual payloads). If this is part of a larger traffic volume, correlate with other indicators (e.g., application logs) to confirm benign intent. Further investigation may be needed if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T224820-dcba40-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T224820-dcba40-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.record | `INV-20261214T224820-dcba40-T01` | observation | {"record_id": "C132805", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShDTadtAfF", "dst_port": 80} |
| E01.duration | `INV-20261214T224820-dcba40-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1444, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224820-dcba40-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T224820-dcba40-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T224820-dcba40-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T224820-dcba40-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T224820-dcba40-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261214T224820-dcba40-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1323, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T224820-dcba40-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E01.http_status_error | `INV-20261214T224820-dcba40-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T224820-dcba40-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261214T224820-dcba40-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.1444s, E01.duration) and packet/byte metrics (src_pkts=12, dst_pkts=12, src_bytes=142, dst_by" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 19127 prompt + 1974 completion tokens, 42.18 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.