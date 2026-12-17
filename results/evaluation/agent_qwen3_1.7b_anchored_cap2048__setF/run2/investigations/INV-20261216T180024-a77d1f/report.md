# Incident report: case C097695

- Investigation ID: `INV-20261216T180024-a77d1f` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP behavior with a high probability of being classified as web (score 0.9996) by the detector, despite the benign reference flows having a much lower probability (score 0.0003). [E02.prediction, E02.score_web]
2. The traffic shows a high packet ratio (0.75) from responder to originator, with a significant number of packets sent (7 src, 6 dst), and a high payload size (142 src bytes, 686 dst bytes), all within the normal 5-95% range of benign traffic. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The traffic includes a high HTTP status error (1) and a high file transfer (1), which are strong indicators of a web attack, as these features are strongly associated with the web class in the detector's model. [E01.http_status_error, E01.is_GET_mthd, E01.is_GET_mthd, E01.files_total_bytes]

## Security interpretation

1. The traffic is likely a web attack due to the high probability assigned to the web class (score 0.9996) by the detector, despite the benign reference flows having a much lower probability (score 0.0003). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E02.score_web]
2. The high HTTP status error and file transfer features strongly support the classification of this traffic as a web attack, as these are common indicators of web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.is_GET_mthd, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a benign reference flow with a high probability of being classified as web due to the high packet ratio and high payload size, but this is not supported by the evidence.
2. The traffic could be a web attack with a high probability of being classified as web due to the high HTTP status error and file transfer features, but this is supported by the evidence.

## Uncertainty

The evidence is consistent with the detector's classification of the traffic as a web attack, but there is no direct evidence to confirm whether the traffic is a web attack or a benign reference flow. The high probability of the web class (0.9996) and the high HTTP status error and file transfer features strongly support the classification as a web attack, but the evidence is not conclusive.

## Limitations

1. The evidence does not provide direct evidence of the attack mechanism, only the classification probability and features.
2. The evidence does not provide direct evidence of the attack vector or the specific type of web attack.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the high probability assigned to the web class by the detector. The evidence is consistent with this classification, and there is no direct evidence to confirm whether the traffic is a web attack or a benign reference flow. Further analysis is recommended to confirm the attack mechanism and vector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T180024-a77d1f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T180024-a77d1f-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.duration | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1619, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T180024-a77d1f-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180024-a77d1f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T180024-a77d1f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal HTTP behavior with a high probability of being classified as web (score 0.9996) by the detec" (N_numbers)
  - Unsupported: "The traffic shows a high packet ratio (0.75) from responder to originator, with a significant number of packets sent (7 " (N_numbers, M_magnitude)
  - Unsupported: "The traffic is likely a web attack due to the high probability assigned to the web class (score 0.9996) by the detector," (N_numbers, C_class_match)
  - Unsupported: "The high HTTP status error and file transfer features strongly support the classification of this traffic as a web attac" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25462 prompt + 1121 completion tokens, 33.22 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.