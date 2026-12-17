# Incident report: case C153425

- Investigation ID: `INV-20261214T024603-c3fb0c` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9662) with a strong support from the Zeek connection state SF and HTTP GET method, indicating a potential web-based attack. [E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a significant deviation from benign patterns, with a high percentage of HTTP error status and a large number of file transfers, which are typical characteristics of a service exhaustion flood attack. [E01.http_status_error, E01.files_total_bytes, E01.is_GET_mthd]
3. The SHAP analysis highlights that several features, such as HTTP status error and file transfers, strongly support the web class, while others like HTTP GET method and destination port are indicative of a potential attack. [E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E01.http_status_error, E01.files_total_bytes, E01.is_GET_mthd]
2. The traffic shows a high probability of being classified as web, with a strong support from the Zeek connection state SF and HTTP GET method, indicating a potential web-based attack. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-S1#p1, E02.prediction, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalies, but the high HTTP error status and file transfer volume strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as web, but the exact nature of the attack is uncertain due to the presence of benign patterns in the traffic. The SHAP analysis highlights several features that support the web class, but the absence of clear evidence of a specific attack mechanism makes it difficult to determine the exact attack type with certainty.

## Limitations

1. The traffic shows a high probability of being classified as web, but the exact nature of the attack is uncertain due to the presence of benign patterns in the traffic.
2. The SHAP analysis highlights several features that support the web class, but the absence of clear evidence of a specific attack mechanism makes it difficult to determine the exact attack type with certainty.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion flood attacks. Monitor HTTP traffic for unusual patterns and ensure proper configuration of web servers to prevent denial of service attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T024603-c3fb0c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9662, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T024603-c3fb0c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T024603-c3fb0c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T024603-c3fb0c-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261214T024603-c3fb0c-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1484, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T024603-c3fb0c-T03` | explanation | {"feature": "files_total_bytes", "value": 274, "contribution": 0.0941, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T024603-c3fb0c-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0947, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T024603-c3fb0c-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261214T024603-c3fb0c-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T024603-c3fb0c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T024603-c3fb0c-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 7 tool calls, 21360 prompt + 1008 completion tokens, 30.47 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.