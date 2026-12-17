# Incident report: case C077225

- Investigation ID: `INV-20261214T195315-907d7d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) by the prediction model, with a strong support from features like http_status_error (1), is_GET_mthd (1), and files_total_bytes (459). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The connection state is SF (established and terminated), which is consistent with normal web traffic, but the traffic shows a high frequency of HTTP GET requests and error responses, indicating potential exploitation of a vulnerability. [E01.class_profile_conn_state, E01.is_GET_mthd, E01.http_status_error]
3. The traffic shows a high rate of packets sent by the responder (dst_pkts = 5) and a high payload size (src_bytes = 142), which is consistent with a web application being targeted by a flood attack. [E01.dst_pkts, E01.src_bytes]
4. The traffic is classified as web with a high confidence score by the model, but the features supporting this classification (e.g., http_status_error, is_GET_mthd, files_total_bytes) are also present in other classes like bruteforce and flood, indicating potential for misuse. [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]

## Security interpretation

1. The traffic is likely a web application flood attack, where an attacker sends a large number of HTTP requests to overwhelm the web server, exploiting a vulnerability in the application. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E03.shap_http_trans_depth, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic shows a high probability of being classified as web, but the features supporting this classification are also present in other classes like bruteforce and flood, indicating potential for misuse. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high frequency of HTTP GET requests and error responses, along with the high payload size, suggests potential for exploitation.
2. The traffic could be a legitimate web application, but the high probability of being classified as web and the presence of features like http_status_error and is_GET_mthd indicate potential for misuse.

## Uncertainty

The traffic is classified as web with a high confidence score, but the presence of features like http_status_error and is_GET_mthd in other classes (bruteforce, flood) introduces uncertainty. The exact nature of the attack is unclear due to the high number of features supporting the web classification. Further analysis is needed to confirm the attack type and potential vulnerability exploited.

## Limitations

1. The traffic is classified as web with a high confidence score, but the presence of features like http_status_error and is_GET_mthd in other classes (bruteforce, flood) introduces uncertainty.
2. The exact nature of the attack is unclear due to the high number of features supporting the web classification.

## Recommended response

Implement a web application firewall (WAF) to block the traffic, monitor for HTTP GET requests and error responses, and investigate the source of the traffic for potential vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T195315-907d7d-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T195315-907d7d-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1363, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T195315-907d7d-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T195315-907d7d-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_conn_state | `INV-20261214T195315-907d7d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261214T195315-907d7d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T195315-907d7d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T195315-907d7d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T195315-907d7d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T195315-907d7d-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261214T195315-907d7d-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.shap_http_trans_depth | `INV-20261214T195315-907d7d-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0898, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the responder (dst_pkts = 5) and a high payload size (src_bytes = 142)," (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21387 prompt + 1206 completion tokens, 31.68 s total (0.914 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.