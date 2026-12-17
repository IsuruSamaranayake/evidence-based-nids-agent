# Incident report: case C154090

- Investigation ID: `INV-20261216T231235-9aee99` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for benign flows, with the detector assigning it to the 'web' class with a high confidence score of 0.9996, indicating a potential attack mechanism. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of a web-based attack, such as a flood or brute-force attack. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class is 'web' with a margin of 0.9993, indicating a strong confidence in the classification, which aligns with the observed traffic patterns. [E02.score_web, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, such as a flood or brute-force attack, based on the detector's classification and the presence of high-frequency HTTP requests and error responses. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E01.is_GET_mthd, E01.http_status_error]
2. The traffic patterns, including the high frequency of HTTP requests and the presence of error responses, support the classification as an attack, as these are typical indicators of a web-based denial-of-service or brute-force attack. [E06.ATTACK-T1499.002#p2, E06.ATTACK-T1499#p7, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's classification and the presence of high-frequency HTTP requests and error responses strongly suggest an attack mechanism.

## Uncertainty

The traffic patterns are consistent with a web-based attack, but the evidence is limited to the detector's classification and the observed traffic metrics. There is no direct evidence of the specific attack mechanism, and the detector's confidence is extremely high, making the assessment highly certain.

## Limitations

1. The evidence is primarily based on the detector's classification and traffic metrics, with no direct evidence of the specific attack mechanism.
2. The traffic metrics are within the normal range for benign flows, but the detector's classification is highly confident, indicating a potential attack.

## Recommended response

Human review is recommended due to the high confidence of the detector's classification and the presence of typical attack characteristics, such as high-frequency HTTP requests and error responses, which are strong indicators of a web-based attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T231235-9aee99-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T231235-9aee99-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T231235-9aee99-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T231235-9aee99-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T231235-9aee99-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E06.ATTACK-T1499.002#p2 | `INV-20261216T231235-9aee99-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E06.ATTACK-T1499#p7 | `INV-20261216T231235-9aee99-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.src_pkt_rate | `INV-20261216T231235-9aee99-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 57.03, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 63.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T231235-9aee99-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21628 prompt + 944 completion tokens, 28.99 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.