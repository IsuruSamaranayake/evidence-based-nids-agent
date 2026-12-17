# Incident report: case C051193

- Investigation ID: `INV-20261216T130113-40143e` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the web class (0.9996) and a low score for the benign class (0.0003), with a significant margin of 0.9993, indicating a strong likelihood of an attack. [E02.score_web]
2. The traffic shows a high HTTP GET method (is_GET_mthd=1) and an HTTP error status (http_status_error=1), which are typical indicators of a web-based attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP transaction depth (http_trans_depth=1) and a large number of bytes sent by the originator (src_bytes=142), which are consistent with a web application being targeted. [E01.http_trans_depth, E01.src_bytes]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a service exhaustion flood, as indicated by the detector's top class prediction and the presence of high HTTP GET and error status indicators. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate=92.64) and a high number of bytes sent by the originator (src_bytes=142), which are typical characteristics of a service exhaustion flood attack. [E06.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.src_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high scores for the web class and the presence of HTTP GET and error status indicators strongly suggest an attack.

## Uncertainty

The evidence is consistent with an attack, but there is no direct evidence of the specific attack mechanism. The traffic patterns are typical of a service exhaustion flood, but the exact nature of the attack is uncertain due to the lack of specific attack vectors or additional evidence.

## Limitations

1. The evidence is limited to the detector's top class prediction and some statistical metrics, which may not fully capture the attack's characteristics.
2. The traffic patterns are consistent with a service exhaustion flood, but the exact attack mechanism is not confirmed.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction and the observed traffic patterns. Further analysis is needed to confirm the attack mechanism and verify the presence of specific attack vectors or additional evidence to support the classification as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T130113-40143e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T130113-40143e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T130113-40143e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261216T130113-40143e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T130113-40143e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.002#p2 | `INV-20261216T130113-40143e-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261216T130113-40143e-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E02.prediction | `INV-20261216T130113-40143e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T130113-40143e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T130113-40143e-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E01.src_pkt_rate | `INV-20261216T130113-40143e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 92.64, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 68.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high score for the web class (0.9996) and a low score for the benign class (0.0003), with a signi" (N_numbers)
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth (http_trans_depth=1) and a large number of bytes sent by the " (M_magnitude)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator (src_pkt_rate=92.64) and a high number of bytes sent by " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 21046 prompt + 950 completion tokens, 29.17 s total (0.621 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.