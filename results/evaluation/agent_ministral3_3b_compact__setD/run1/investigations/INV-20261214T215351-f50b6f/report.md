# Incident report: case C019984

- Investigation ID: `INV-20261214T215351-f50b6f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a packet ratio of 0.7143, which is within the benign 5-95% range but aligns with web traffic patterns (E01.pkt_ratio_dst_src, E01.class_profile_service). [E01.pkt_ratio_dst_src, E01.class_profile_service]
2. The connection exhibits HTTP transaction depth of 1 and includes a GET method (is_GET_mthd=1), above the benign 95th percentile, suggesting a file transfer or request (E01.http_trans_depth, E01.is_GET_mthd). [E01.http_trans_depth, E01.is_GET_mthd]
3. The connection includes HTTP status errors (http_status_error=1) and large payload bytes (files_total_bytes=459), both above benign thresholds, indicating anomalous HTTP activity (E01.http_status_error, E01.files_total_bytes). [E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The traffic resembles a web-based attack, such as a cross-site scripting (XSS) attempt or a file transfer exploit, given the HTTP GET method, error responses, and payload size (E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E04.OWASP_XSS-1#p2). [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The connection state SF (established and terminated normally) and benign-like packet counts (src_pkts=6, dst_pkts=5) do not contradict web traffic classification, despite the error responses (E01.duration, E01.src_pkts, E01.dst_pkts, E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The benign-like packet counts and connection state SF could theoretically suggest benign activity, but the HTTP errors and payload size strongly favor an attack mechanism (E01.src_pkts, E01.dst_pkts, E01.http_status_error).

## Uncertainty

Low uncertainty due to strong detector prediction (0.9996) and clear evidence alignment with web traffic, but the presence of HTTP errors and payload anomalies introduces a minor risk of misclassification if the traffic was a legitimate error response (E02.prediction, E03.shap_http_status_error).

## Limitations

1. The model’s SHAP values describe model behavior, not real-world causality (e.g., why the HTTP errors occurred). No direct evidence confirms the attacker’s intent beyond the traffic pattern.

## Recommended response

Monitor for repeated anomalous HTTP requests or escalate if further suspicious activity is detected, given the potential for XSS or file transfer exploits (E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261214T215351-f50b6f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.http_trans_depth | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T215351-f50b6f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T215351-f50b6f-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.prediction | `INV-20261214T215351-f50b6f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T215351-f50b6f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1368, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T215351-f50b6f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T215351-f50b6f-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1619, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T215351-f50b6f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15039 prompt + 1305 completion tokens, 33.51 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.