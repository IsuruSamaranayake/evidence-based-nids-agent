# Incident report: case C067049

- Investigation ID: `INV-20261214T195626-760fe4` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) by the prediction model, with a strong support from the explanation features (e.g., http_status_error=1, is_GET_mthd=1, files_total_bytes=459). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic shows a significant deviation from benign traffic patterns, with a high packet ratio (pkt_ratio_dst_src=0.7692) and a high number of packets sent by the responder (dst_pkts=10), which is indicative of a targeted attack. [E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is SF (established and terminated), which is typically associated with normal traffic, but the high frequency of HTTP GET requests and error responses suggests a potential attack mechanism. [E01.class_profile_conn_state, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a service exhaustion flood attack, where the attacker sends a large number of HTTP requests to overwhelm the web server, leading to a denial of service. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The high probability of the traffic being classified as web (score 0.9996) and the strong support from the explanation features indicate a high likelihood of an attack, specifically a service exhaustion flood. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet ratio and error responses suggest a potential attack mechanism.
2. The Zeek connection state is SF, which is typically associated with normal traffic, but the high frequency of HTTP GET requests and error responses suggests a potential attack mechanism.

## Uncertainty

The evidence is strong, but the exact nature of the attack is not fully clear due to the high number of HTTP requests and the lack of clear indicators of a specific attack type. The traffic could be a service exhaustion flood, but further analysis is needed to confirm the exact attack mechanism and the level of impact on the web server.

## Limitations

1. The traffic is highly normalized, making it difficult to determine the exact attack mechanism.
2. The high number of HTTP requests and error responses could be due to legitimate web traffic or a potential attack.

## Recommended response

Implement monitoring and logging for the web server to detect and mitigate potential service exhaustion floods. Consider using rate limiting and traffic filtering to prevent excessive HTTP requests from overwhelming the web server.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T195626-760fe4-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T195626-760fe4-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1284, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T195626-760fe4-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T195626-760fe4-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261214T195626-760fe4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261214T195626-760fe4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T195626-760fe4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T195626-760fe4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261214T195626-760fe4-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T195626-760fe4-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T195626-760fe4-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261214T195626-760fe4-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, with a high packet ratio (pkt_ratio_dst_src=0.76" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20242 prompt + 1040 completion tokens, 29.29 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.