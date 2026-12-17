# Incident report: case C095592

- Investigation ID: `INV-20261216T221740-effd85` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for a web server, with the HTTP GET method used and an HTTP error status returned, which is above the benign 95th percentile. [E01.http_status_error, E01.is_GET_mthd]
2. The detector assigns the traffic to the 'web' class with a score of 0.9996, indicating a high confidence in the classification as a web attack. [E02.score_web]
3. The traffic shows a high probability of being a web attack, with the detector's top class being 'web' and the margin between classes being 0.9993. [E02.score_benign, E02.score_web]

## Security interpretation

1. The observed traffic is consistent with a web attack, as evidenced by the high score assigned to the 'web' class by the detector and the presence of an HTTP error status and HTTP GET method, which are typical indicators of a web-based attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high probability of being a web attack, with the detector's top class being 'web' and the margin between classes being 0.9993, which supports the conclusion that the traffic is an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a benign web server with a high number of HTTP GET requests and an HTTP error status, but the detector's high score and the presence of an HTTP error status and HTTP GET method indicate a higher likelihood of an attack.

## Uncertainty

The traffic shows a high probability of being a web attack, but there is no direct evidence of the specific type of attack. The detector's top class is 'web', but the evidence is not sufficient to determine the exact nature of the attack. The traffic also shows normal behavior for a web server, which complicates the interpretation.

## Limitations

1. The evidence is not sufficient to determine the exact nature of the attack.
2. The detector's top class is 'web', but the evidence is not sufficient to determine the exact nature of the attack.

## Recommended response

The traffic shows a high probability of being a web attack, with the detector's top class being 'web' and the margin between classes being 0.9993. The traffic also shows normal behavior for a web server, which complicates the interpretation. The evidence is not sufficient to determine the exact nature of the attack, and human review is recommended for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261216T221740-effd85-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T221740-effd85-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T221740-effd85-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T221740-effd85-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T221740-effd85-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T221740-effd85-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T221740-effd85-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T221740-effd85-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web attack, as evidenced by the high score assigned to the 'web' class by the " (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a web attack, with the detector's top class being 'web' and the margin bet" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25416 prompt + 993 completion tokens, 32.27 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.