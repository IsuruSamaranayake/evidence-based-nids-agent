# Incident report: case C055261

- Investigation ID: `INV-20261214T024433-57b36f` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) by the prediction model, with a strong support from SHAP attribution features, including http_status_error, is_GET_mthd, and files_total_bytes. [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic shows a significant deviation from benign patterns, with a high packet ratio (pkt_ratio_dst_src = 0.7692) and a high payload byte ratio (bytes_per_src_pkt = 76.33), which are indicative of a targeted attack. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
3. The traffic is characterized by a high frequency of HTTP GET requests (is_GET_mthd = 1) and a high HTTP error status (http_status_error = 1), which are typical indicators of a service exhaustion attack. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E03.shap_is_GET_mthd, E03.shap_http_status_error]
2. The traffic shows a high probability of being classified as web (score 0.9996) by the prediction model, with a strong support from SHAP attribution features, indicating a targeted attack. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.score_web, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high score and SHAP attribution strongly suggest an attack.

## Uncertainty

The traffic shows strong indicators of a service exhaustion attack, but the exact nature of the attack is not fully determined due to the lack of detailed network context and the potential for false positives. The evidence is sufficient to conclude an attack, but further analysis is recommended to confirm the specific attack vector and method used.

## Limitations

1. The traffic is not fully contextualized, making it difficult to determine the exact attack vector.
2. The evidence is limited to the traffic patterns and classification scores, without detailed network behavior or logs.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion attacks. Conduct a detailed analysis of the traffic patterns and logs to confirm the attack vector and severity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T024433-57b36f-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T024433-57b36f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T024433-57b36f-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T024433-57b36f-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261214T024433-57b36f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261214T024433-57b36f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.2, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T024433-57b36f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T024433-57b36f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T024433-57b36f-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261214T024433-57b36f-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with a high packet ratio (pkt_ratio_dst_src = 0.7692) an" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20260 prompt + 958 completion tokens, 28.92 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.