# Incident report: case C146309

- Investigation ID: `INV-20261214T225624-f04795` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (service='http') with a packet ratio (dst_pkts/(src_pkts+1)) of 0.7692, which is within the benign 5-95% range but aligns with web traffic patterns (E01.pkt_ratio_dst_src, E01.class_profile_service). [E01.pkt_ratio_dst_src, E01.class_profile_service]
2. The connection exhibits HTTP GET method usage (is_GET_mthd=1) and HTTP error status (http_status_error=1), both above the benign 95th percentile, strongly indicative of web-based activity (E01.is_GET_mthd, E01.http_status_error). [E01.is_GET_mthd, E01.http_status_error]
3. The connection includes file transfer activity (files_total_bytes=459), above the benign 95th percentile, which is atypical for benign HTTP traffic but common in web-based attacks (E01.files_total_bytes). [E01.files_total_bytes]

## Security interpretation

1. The observed traffic behavior—HTTP GET requests, HTTP error responses, and file transfers—is consistent with web-based exploitation attempts, such as cross-site scripting (XSS) or other web application attacks (E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_by [E04.OWASP_XSS-1#p2, E04.OWASP_XSS-1#p3, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The connection state (SF) and benign packet/byte metrics (duration=0.1426s, src_pkts=12, src_bytes=138) do not contradict web traffic classification, despite the presence of suspicious HTTP features (E01.duration, E01.src_pkts, E01.src_bytes, E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.src_pkts, E01.src_bytes]

## Alternative explanations

1. The benign packet/byte metrics (e.g., src_pkts=12, src_bytes=138) could be misinterpreted as normal browsing, but the HTTP GET + error status + file transfer strongly deviate from benign traffic profiles (E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes).

## Uncertainty

Low uncertainty due to strong detector prediction (0.9996) and clear attribution of HTTP-specific features to web traffic. However, the absence of additional context (e.g., attacker intent or malicious payload) means the classification is based on probabilistic model behavior rather than direct evidence of malicious intent.

## Limitations

1. The model’s SHAP explanation describes *model behavior* (e.g., feature contributions) rather than the real-world cause of the traffic (E03.explanation).

## Recommended response

Investigate further to confirm if the traffic is malicious (e.g., inspect payloads, correlate with other events, or review logs for suspicious activity). If confirmed as web-based exploitation, prioritize remediation of vulnerable web applications.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261214T225624-f04795-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261214T225624-f04795-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.is_GET_mthd | `INV-20261214T225624-f04795-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T225624-f04795-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T225624-f04795-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T225624-f04795-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.OWASP_XSS-1#p3 | `INV-20261214T225624-f04795-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.prediction | `INV-20261214T225624-f04795-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T225624-f04795-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T225624-f04795-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T225624-f04795-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T225624-f04795-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1426, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T225624-f04795-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T225624-f04795-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15125 prompt + 1340 completion tokens, 33.71 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.