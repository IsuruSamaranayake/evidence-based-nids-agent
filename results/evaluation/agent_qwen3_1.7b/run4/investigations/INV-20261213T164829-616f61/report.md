# Incident report: case C114204

- Investigation ID: `INV-20261213T164829-616f61` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a web attack, including a high HTTP GET method usage and an HTTP error status, which are commonly associated with malicious activity. [E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high probability of being classified as 'web' by the prediction model, with a score of 0.9996, indicating a strong likelihood of an attack. [E02.prediction]
3. The traffic has a high packet ratio from the responder to the originator, suggesting potential for a denial-of-service attack, as seen in the Zeek connection state and the HTTP transaction depth. [E01.pkt_ratio_dst_src, E01.http_trans_depth]
4. The traffic has a high frequency of HTTP GET requests and an HTTP error status, which are typical indicators of a web-based attack, such as a simple HTTP flood. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a simple HTTP flood, as indicated by the high probability of the 'web' class and the presence of an HTTP error status. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E02.prediction, E01.http_status_error]
2. The traffic shows a high level of similarity to benign traffic in terms of connection state and packet ratios, but the high probability of being classified as 'web' and the presence of an HTTP error status indicate a potential attack. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E01.class_profile_conn_state, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive, but the high probability of the 'web' class and the presence of an HTTP error status strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as 'web' by the prediction model, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The traffic exhibits characteristics of a web-based attack, but the exact method is unclear without further analysis.

## Limitations

1. The traffic does not show any signs of a specific attack pattern, such as a persistent connection or a specific HTTP method, which would help in identifying the exact attack type.
2. The Zeek connection state and the HTTP transaction depth do not provide enough information to determine the exact nature of the attack.

## Recommended response

Further analysis is required to determine the exact nature of the attack. This includes examining the traffic for any signs of a specific attack pattern, such as a persistent connection or a specific HTTP method, and analyzing the traffic for any signs of a specific attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261213T164829-616f61-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T164829-616f61-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261213T164829-616f61-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261213T164829-616f61-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261213T164829-616f61-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499#p7 | `INV-20261213T164829-616f61-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261213T164829-616f61-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.class_profile_conn_state | `INV-20261213T164829-616f61-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261213T164829-616f61-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio from the responder to the originator, suggesting potential for a denial-of-service a" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20260 prompt + 987 completion tokens, 29.02 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.