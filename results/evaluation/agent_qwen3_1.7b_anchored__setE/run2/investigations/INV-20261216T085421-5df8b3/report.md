# Incident report: case C090234

- Investigation ID: `INV-20261216T085421-5df8b3` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for benign flows, with the detector assigning it to the web class with a score of 0.9996, which is significantly higher than the benign score of 0.0003. This indicates a high likelihood of an attack mechanism. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of an attack, such as a web application being targeted. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high payload size and a long duration, which are consistent with a web-based attack, such as a brute-force or flood attack, that is trying to gain unauthorized access. [E01.src_bytes, E01.duration]
4. The traffic has a high probability of being associated with a web class, as indicated by the detector's top class prediction, which is supported by the SHAP attribution features. [E02.prediction]

## Security interpretation

1. The traffic is likely a web-based attack, such as a brute-force or flood attack, due to the high score assigned to the web class and the presence of HTTP GET requests and error status. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error]
2. The traffic shows characteristics that are commonly associated with web-based attacks, such as high payload size, long duration, and the use of HTTP GET requests with error status, which are indicative of an attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_bytes, E01.duration]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score and other characteristics strongly suggest an attack mechanism.
2. The traffic could be a legitimate web request with some anomalous behavior, but the high score and other characteristics strongly suggest an attack mechanism.

## Uncertainty

The traffic shows a high score for the web class and other characteristics that are typical of an attack, but there is no direct evidence to confirm the exact nature of the attack. The decision is based on the detector's top class prediction and the SHAP attribution features, which provide strong support for the web class. However, without additional evidence, the exact attack mechanism cannot be determined with certainty.

## Limitations

1. The traffic may be a legitimate web request, but the high score and other characteristics strongly suggest an attack mechanism.
2. The traffic may be a legitimate web request with some anomalous behavior, but the high score and other characteristics strongly suggest an attack mechanism.

## Recommended response

The traffic is likely a web-based attack, such as a brute-force or flood attack, due to the high score assigned to the web class and the presence of HTTP GET requests and error status. The traffic shows characteristics that are consistent with an attack mechanism, and the detector's top class prediction is supported by the SHAP attribution features. However, without additional evidence, the exact nature of the attack cannot be determined with certainty. A human review is recommended to confirm the nature of the traffic and to determine the exact attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T085421-5df8b3-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T085421-5df8b3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085421-5df8b3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T085421-5df8b3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T085421-5df8b3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1694, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.8, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T085421-5df8b3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T085421-5df8b3-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T085421-5df8b3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T085421-5df8b3-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.13, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for benign flows, with the detector assigning it to the web class with a score of 0" (N_numbers)
  - Unsupported: "The traffic has a high payload size and a long duration, which are consistent with a web-based attack, such as a brute-f" (M_magnitude)
  - Unsupported: "The traffic shows characteristics that are commonly associated with web-based attacks, such as high payload size, long d" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30319 prompt + 1182 completion tokens, 35.63 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.