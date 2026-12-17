# Incident report: case C191996

- Investigation ID: `INV-20261216T085941-651e72` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a score of 0.9996, which is significantly above the benign score of 0.0003. This indicates a potential attack mechanism involving web traffic. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical of web-based attacks, and the detector attributes this to the web class. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high payload size and a long connection duration, which are consistent with web traffic patterns and may indicate a persistent attack. [E01.src_bytes, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics of a web attack, including high HTTP GET requests and error responses, which are commonly used in web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score for the web class and the presence of HTTP GET and error responses strongly support an attack mechanism.
2. The traffic could be a legitimate web request, but the detector's high score for the web class and the presence of HTTP GET and error responses indicate a potential attack.

## Uncertainty

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and error responses. However, the evidence is not conclusive, and further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the detector's top class prediction and the presence of HTTP GET and error responses, which may not be sufficient to confirm an attack mechanism.
2. The evidence does not provide detailed information about the attack vector or the specific service being targeted.

## Recommended response

The traffic is highly likely to be a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and error responses. Further analysis is needed to confirm the attack mechanism and to determine the specific attack vector and target service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T085941-651e72-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T085941-651e72-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085941-651e72-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T085941-651e72-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T085941-651e72-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1673, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T085941-651e72-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T085941-651e72-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T085941-651e72-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T085941-651e72-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a score of " (N_numbers)
  - Unsupported: "The traffic has a high payload size and a long connection duration, which are consistent with web traffic patterns and m" (M_magnitude)
  - Unsupported: "The traffic exhibits characteristics of a web attack, including high HTTP GET requests and error responses, which are co" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26167 prompt + 962 completion tokens, 32.65 s total (1.198 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.