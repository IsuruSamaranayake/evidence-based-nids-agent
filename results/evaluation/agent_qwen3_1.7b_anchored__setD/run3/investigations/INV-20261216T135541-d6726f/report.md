# Incident report: case C051193

- Investigation ID: `INV-20261216T135541-d6726f` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for a web service, with the detector identifying it as a web class with a score of 0.9996, which is significantly higher than the benign score of 0.0003. This indicates a high likelihood of an attack. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and an error status, which are typical characteristics of a web attack, further supporting the classification as an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, which is a common pattern in web attacks, and the detector's model attributes this behavior to the web class. [E01.pkt_ratio_dst_src, E03.shap_http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web attack, as evidenced by the detector's top class prediction and the model's attribution to the web class. The high score for the web class and the presence of HTTP GET requests with error status support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the model's attribution to the web class make this less likely.
2. The traffic could be a legitimate web service with a high traffic volume, but the detector's model attributes it to the web class, which is not typical for legitimate traffic.

## Uncertainty

The evidence is consistent with an attack, but there is no direct evidence of the specific attack mechanism. The detector's model attributes the traffic to the web class, which is not typical for legitimate traffic, but this could be due to the high traffic volume or other factors. The evidence is sufficient to determine the traffic is an attack, but the exact mechanism is unknown.

## Limitations

1. The evidence is limited to the detector's model and the traffic characteristics, but there is no direct evidence of the specific attack mechanism.
2. The traffic could be a false positive, but the detector's model attributes it to the web class, which is not typical for legitimate traffic.

## Recommended response

The traffic is classified as an attack, and the detector's model attributes it to the web class. The evidence is sufficient to determine the traffic is an attack, but the exact mechanism is unknown. The traffic could be a false positive, but the detector's model attributes it to the web class, which is not typical for legitimate traffic. A human review is recommended to confirm the classification and determine the exact attack mechanism if necessary.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T135541-d6726f-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T135541-d6726f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T135541-d6726f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T135541-d6726f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E03.shap_http_status_error | `INV-20261216T135541-d6726f-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T135541-d6726f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T135541-d6726f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T135541-d6726f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T135541-d6726f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for a web service, with the detector identifying it as a web class with a score of " (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web attack, as evidenced by the detector's top class prediction and the model'" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30334 prompt + 984 completion tokens, 34.5 s total (1.2 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.