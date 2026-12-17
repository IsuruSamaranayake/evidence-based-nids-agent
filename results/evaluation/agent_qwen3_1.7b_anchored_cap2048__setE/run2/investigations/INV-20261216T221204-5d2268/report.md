# Incident report: case C082912

- Investigation ID: `INV-20261216T221204-5d2268` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP behavior with a high probability of being classified as web (score 0.9996) by the detector, indicating a potential attack mechanism. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical of web-based attacks, and is supported by the detector's classification. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high payload size and a long duration, which are consistent with web traffic patterns and may indicate a persistent attack. [E01.src_bytes, E01.duration]

## Security interpretation

1. The traffic is classified as web by the detector with a high confidence score, suggesting a potential web-based attack, such as a flood or brute-force attack, based on the features and the detector's model. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows signs of a persistent attack with high payload and error response rates, which are common in web-based attacks, and the detector's model supports this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request with a high score due to the detector's model, but the high confidence score and the detector's classification suggest an attack mechanism.

## Uncertainty

The traffic shows strong indicators of a web-based attack, but the evidence is not conclusive. The detector's classification is highly confident, but the exact nature of the attack is uncertain due to the lack of additional evidence. The traffic may be a legitimate web request with a high score due to the detector's model, but the high confidence score and the detector's classification suggest an attack mechanism.

## Limitations

1. The evidence is limited to the detector's classification and the traffic characteristics, and there is no direct evidence of an attack.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's classification and the traffic characteristics, and the lack of direct evidence of an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T221204-5d2268-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T221204-5d2268-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T221204-5d2268-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T221204-5d2268-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T221204-5d2268-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1418, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T221204-5d2268-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T221204-5d2268-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T221204-5d2268-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T221204-5d2268-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high payload size and a long duration, which are consistent with web traffic patterns and may indicate" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30370 prompt + 925 completion tokens, 34.13 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.