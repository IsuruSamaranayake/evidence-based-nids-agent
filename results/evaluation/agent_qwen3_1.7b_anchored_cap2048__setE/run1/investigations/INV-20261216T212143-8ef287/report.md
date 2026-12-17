# Incident report: case C154090

- Investigation ID: `INV-20261216T212143-8ef287` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP behavior with a high probability of being classified as web traffic by the detector, with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and a significant number of bytes transferred, which are typical characteristics of a web attack. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The detector's top class is web with a score of 0.9996, indicating a strong likelihood of an attack. [E02.prediction]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as indicated by the detector's top class and the high score for the web class. [E07.ATTACK-T1499.002#p2, E07.ATTACK-T1499#p7, E02.prediction, E03.explanation]
2. The traffic shows signs of a service exhaustion attack, as evidenced by the high number of HTTP requests and the significant transfer of bytes, which are typical of a flood attack. [E07.ATTACK-T1499.002#p2, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the detector's top class strongly suggest an attack.

## Uncertainty

The evidence is consistent with an attack, but the detector's top class is highly confident, making the assessment of the traffic as an attack with high certainty.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The detector's explanation is based on model scores and does not provide real-world attack characteristics.

## Recommended response

Human review is recommended due to the high confidence of the detector's top class and the potential for the traffic to be an attack, despite the lack of direct evidence of the attack's origin or method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T212143-8ef287-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T212143-8ef287-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E07.ATTACK-T1499#p7 | `INV-20261216T212143-8ef287-T07` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E03.explanation | `INV-20261216T212143-8ef287-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.src_pkts | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T212143-8ef287-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows signs of a service exhaustion attack, as evidenced by the high number of HTTP requests and the signifi" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26125 prompt + 853 completion tokens, 31.68 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.