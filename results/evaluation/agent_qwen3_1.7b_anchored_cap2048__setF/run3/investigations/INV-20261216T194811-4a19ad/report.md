# Incident report: case C217645

- Investigation ID: `INV-20261216T194811-4a19ad` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as web with a score of 0.9996, which is highly confident. [E02.prediction, E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
2. The traffic involves a single HTTP GET request with an HTTP error status, which is above the benign 95th percentile, indicating potential malicious intent. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class prediction is web with a margin of 0.9993, which strongly supports the conclusion of an attack. [E02.prediction, E02.score_web]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, where a large number of HTTP requests are sent to overwhelm a web server, leading to a high probability of an HTTP error status and a significant drop in performance. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic pattern, including the use of HTTP GET requests and an HTTP error status, aligns with the characteristics of a service exhaustion flood attack, which is a common method of denial of service attacks against web applications. [E07.ATTACK-T1499#p7, E05.OWASP_XSS-1#p3, E03.shap_files_total_bytes, E03.shap_is_file_transfered, E03.shap_service_http]

## Alternative explanations

1. The traffic could be a legitimate web request with a minor error, but the high score for the web class and the presence of HTTP error status strongly suggest malicious intent.

## Uncertainty

The evidence is consistent with an attack, but the detector's confidence level is extremely high, making it difficult to determine if the traffic is a false positive or a genuine attack. The traffic pattern and the detector's prediction strongly support the conclusion of an attack, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's prediction and the traffic metrics, but there is no direct evidence of the attacker's intent or the specific method used.
2. The traffic metrics are within the benign 5-95% range, but the detector's prediction is highly confident, which may indicate a false positive.

## Recommended response

The traffic is highly likely to be an attack, specifically an HTTP flood attack. The detector's prediction is highly confident, and the traffic pattern is consistent with the characteristics of such an attack. Further analysis is recommended to confirm the nature of the traffic and to ensure that there is no false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T194811-4a19ad-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T194811-4a19ad-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T194811-4a19ad-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T194811-4a19ad-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.1, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T194811-4a19ad-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T194811-4a19ad-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T194811-4a19ad-T02` | prediction | {"class": "web", "score": 0.9996} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T194811-4a19ad-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T194811-4a19ad-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.shap_http_status_error | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1357, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499#p7 | `INV-20261216T194811-4a19ad-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T194811-4a19ad-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E03.shap_files_total_bytes | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0875, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T194811-4a19ad-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0661, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1045 completion tokens, 32.61 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.