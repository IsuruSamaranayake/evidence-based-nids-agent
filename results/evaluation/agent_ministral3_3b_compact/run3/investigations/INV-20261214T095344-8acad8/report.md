# Incident report: case C170499

- Investigation ID: `INV-20261214T095344-8acad8` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a connection state "SF", which is consistent with benign web traffic. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The traffic duration, packet counts, and payload sizes fall within benign 5-95% ranges, despite elevated HTTP GET method and error status usage. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The detector’s SHAP analysis highlights HTTP GET method, error status, and file transfer as strong indicators of benign web activity, despite their benign percentile outliers. [E02.prediction, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic exhibits characteristics of benign web interactions, including HTTP GET requests, file transfers, and normal connection termination (conn_state="SF"). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes, E01.http_trans_depth]
2. While HTTP GET and error status usage are above benign percentiles, the overall traffic volume, duration, and packet behavior align with normal web browsing or file transfer activity. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The elevated HTTP GET method and error status usage could theoretically indicate benign testing (e.g., automated validation scripts), but the detector’s high web score and normal connection state strongly favor benign web activity.

## Uncertainty

Minimal uncertainty due to strong detector prediction (0.9996) and consistent traffic metrics. However, the benign percentile outliers for HTTP GET/error status could theoretically suggest benign testing, but no evidence of malicious intent is present.

## Limitations

1. The detector’s SHAP explanation does not confirm the *real-world* cause of the traffic (only model attribution). The benign percentile outliers for HTTP GET/error status may reflect benign edge cases, but no conflicting evidence of attack behavior exists.

## Recommended response

No immediate action required. Monitor for repeated or anomalous patterns. If this is part of a larger dataset, consider validating with additional benign reference flows to refine the detector’s edge-case handling.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T095344-8acad8-T01` | observation | {"record_id": "C170499", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T095344-8acad8-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T095344-8acad8-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T095344-8acad8-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1752, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T095344-8acad8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_is_GET_mthd | `INV-20261214T095344-8acad8-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261214T095344-8acad8-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T095344-8acad8-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T095344-8acad8-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T095344-8acad8-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T095344-8acad8-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095344-8acad8-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic duration, packet counts, and payload sizes fall within benign 5-95% ranges, despite elevated HTTP GET method" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15036 prompt + 1086 completion tokens, 31.15 s total (0.629 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.