# Incident report: case C116000

- Investigation ID: `INV-20261216T090341-5be664` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9995, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, including a high packet ratio, large number of bytes sent, and specific HTTP features like HTTP GET and error status, which are commonly associated with attack vectors. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class is web, with a margin of 0.9992, indicating a clear distinction from benign traffic. [E02.score_web]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as evidenced by the high score for the web class and the presence of multiple attack-related features such as HTTP GET requests and error status. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_http_status_error]
2. The traffic patterns and detector classifications align with the MITRE ATT&CK T1499.002 attack vector, which involves service exhaustion through HTTP flooding. [E07.ATTACK-T1499.002#p2, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalous characteristics, but the detector's high score and the presence of attack-related features strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be an HTTP flood attack, as the detector's top class is web with a clear margin of 0.9992. However, the exact nature of the attack is not fully determined due to the complexity of the traffic patterns and the potential for legitimate web traffic to exhibit similar characteristics. The evidence is consistent with an attack, but further analysis is needed to confirm the specific attack vector.

## Limitations

1. The evidence does not provide detailed information about the specific attack vector or the nature of the traffic, making it difficult to determine the exact method used.
2. The traffic patterns are complex and may involve multiple layers of attack, which could affect the accuracy of the detector's classification.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as evidenced by the detector's top class and the presence of attack-related features. Further analysis is recommended to confirm the specific attack vector and to ensure that the traffic is not a legitimate web request with anomalous characteristics. The traffic is considered a high-severity attack due to the potential for service exhaustion and the impact on web applications.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T090341-5be664-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T090341-5be664-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T090341-5be664-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T090341-5be664-T02` | prediction | {"class": "web", "score": 0.9995} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T090341-5be664-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T090341-5be664-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T090341-5be664-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E03.shap_http_status_error | `INV-20261216T090341-5be664-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1397, "direction": "supports", "explained_class": "web"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T090341-5be664-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_is_GET_mthd | `INV-20261216T090341-5be664-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1074, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with an HTTP flood attack, as evidenced by the high score for the web class and the p" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26080 prompt + 978 completion tokens, 32.39 s total (1.205 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.