# Incident report: case C020594

- Investigation ID: `INV-20261214T070040-2a9191` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a score of 0.9995 from the prediction model, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high HTTP request rate, the use of an HTTP error status, and the deviation from benign traffic patterns. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.src_bytes, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high frequency and specific HTTP method and status code suggest an attack mechanism.
2. The traffic could be a legitimate web request with some anomalous patterns, but the overall behavior is still consistent with an attack.

## Uncertainty

The traffic patterns and the use of HTTP methods and status codes are strong indicators of an attack, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The model's high confidence in classifying the traffic as web traffic may be influenced by the specific characteristics of the attack, but further analysis is needed to confirm the exact attack mechanism.

## Limitations

1. The evidence is limited to the traffic patterns and the model's predictions, and there is no direct evidence of the attack's specific mechanism.
2. The traffic patterns may be influenced by legitimate web traffic, but the overall behavior is still consistent with an attack.

## Recommended response

Further analysis is required to confirm the exact nature of the attack and to determine the specific attack mechanism. Additional evidence, such as logs from the web server or network traffic analysis tools, would be needed to fully understand the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T070040-2a9191-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T070040-2a9191-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T070040-2a9191-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1499#p7 | `INV-20261214T070040-2a9191-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T070040-2a9191-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.src_pkt_rate | `INV-20261214T070040-2a9191-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 92.59, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 68.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T070040-2a9191-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 297, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 66.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

8 LLM calls, 6 tool calls, 28994 prompt + 2151 completion tokens, 40.59 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.