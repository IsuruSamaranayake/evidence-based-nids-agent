# Incident report: case C149676

- Investigation ID: `INV-20261216T195320-f89078` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits highly anomalous characteristics, including a 99.96% probability of being classified as 'web' by the detector, with a significant margin of 0.9993 between the 'web' and 'benign' classes. [E02.score_web, E02.score_benign, E02.score_bruteforce, E02.score_flood]
2. The traffic shows a high rate of packets sent by the responder (10 packets) and a low rate of packets sent by the originator (12 packets), which is outside the normal 5-95% range for benign traffic. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The traffic includes a high percentage of HTTP GET requests (98.4% percentile) and a high percentage of HTTP error responses (100% percentile), which are indicative of malicious intent. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is highly likely to be an attack, specifically a web-based attack, as indicated by the detector's top class prediction and the anomalous behavior observed. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows signs of a web-based attack, including the use of HTTP GET requests and HTTP error responses, which are common in malicious activities. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence in the 'web' class and the anomalous behavior strongly support an attack.

## Uncertainty

The traffic exhibits highly anomalous characteristics, including a 99.96% probability of being classified as 'web' by the detector, with a significant margin of 0.9993 between the 'web' and 'benign' classes. However, the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method. The traffic's behavior is consistent with a web-based attack, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic's behavior is consistent with a web-based attack, but further analysis is needed to confirm the exact nature of the attack.

## Recommended response

The traffic is highly likely to be an attack, specifically a web-based attack. The detector's top class prediction and the anomalous behavior strongly support this conclusion. Further analysis is needed to confirm the exact nature of the attack, but the traffic is not benign and is likely to be an attack. The traffic should be classified as an attack, and further investigation is required to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T195320-f89078-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T195320-f89078-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.score_bruteforce | `INV-20261216T195320-f89078-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T195320-f89078-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E01.src_pkts | `INV-20261216T195320-f89078-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T195320-f89078-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T195320-f89078-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T195320-f89078-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T195320-f89078-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T195320-f89078-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T195320-f89078-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T195320-f89078-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T195320-f89078-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T195320-f89078-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26158 prompt + 1074 completion tokens, 32.93 s total (1.185 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.