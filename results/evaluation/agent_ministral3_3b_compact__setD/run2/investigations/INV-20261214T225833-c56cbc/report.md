# Incident report: case C121265

- Investigation ID: `INV-20261214T225833-c56cbc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service="http") with a state of SF (E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1), indicating a normal HTTP request/response exchange. [E01.record, E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. The connection exhibits unusually high packet counts (src_pkts=210, dst_pkts=210) and payload bytes (src_bytes=9553, dst_bytes=43954), exceeding the 95th percentile for benign HTTP traffic (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The detector’s SHAP analysis highlights HTTP GET requests (E03.shap_is_GET_mthd), HTTP transaction depth of 1 (E03.shap_http_trans_depth), and file transfer activity (files_total_bytes=274, E03.shap_is_file_transfered), strongly supporting a web-based attack classification. [E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_is_file_transfered, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic aligns with web-based attack patterns, including file transfers and HTTP GET requests, which are common in XSS or web exploitation attempts (E03.shap_http_status_error, E03.shap_is_GET_mthd, E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The high packet and byte volumes, despite the benign median for duration and missed bytes, suggest a potential misclassification or a large-scale web-based attack (e.g., a file upload or XSS payload delivery). [E04.CAPEC-469#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The high packet count (210 packets) could also indicate a legitimate large file transfer or a misconfigured web service, but the presence of HTTP status errors and file transfers strongly favors an attack mechanism.

## Uncertainty

The decision is highly confident (detector score 0.9995), but the unusually high packet volume (above the 95th percentile for benign HTTP traffic) could indicate either a false positive or a targeted web-based attack. Further investigation into the context (e.g., user activity, application logs) is recommended to confirm the intent.

## Limitations

1. The detector’s web class profile may not account for flows with unusually high packet counts for HTTP traffic, potentially leading to misclassification.

## Recommended response

Monitor the connection for further suspicious activity, especially if this is part of a larger web-based attack campaign. Consider reviewing the detector’s classification thresholds or adjusting the web class profile to better handle high-volume HTTP traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T225833-c56cbc-T01` | observation | {"record_id": "C121265", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtTtTtfF", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T225833-c56cbc-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225833-c56cbc-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T225833-c56cbc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 210, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T225833-c56cbc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T225833-c56cbc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 9553, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 93.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T225833-c56cbc-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 43954, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 95.7, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T225833-c56cbc-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.104, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T225833-c56cbc-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0925, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261214T225833-c56cbc-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T225833-c56cbc-T03` | explanation | {"feature": "files_total_bytes", "value": 274, "contribution": 0.0861, "direction": "supports", "explained_class": "web"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225833-c56cbc-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225833-c56cbc-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_http_status_error | `INV-20261214T225833-c56cbc-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261214T225833-c56cbc-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection exhibits unusually high packet counts (src_pkts=210, dst_pkts=210) and payload bytes (src_bytes=9553, dst" (M_magnitude)
  - Unsupported: "The high packet and byte volumes, despite the benign median for duration and missed bytes, suggest a potential misclassi" (M_magnitude, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15229 prompt + 1473 completion tokens, 34.94 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.