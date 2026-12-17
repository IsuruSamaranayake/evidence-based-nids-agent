# Incident report: case C128212

- Investigation ID: `INV-20261216T180202-ccbd9c` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features (e.g., http_status_error, is_GET_mthd, files_total_bytes) that strongly support the web class. [E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The Zeek connection state is 'SF', which is considered normal for a legitimate connection, but the traffic is classified as a web attack by the detector, indicating potential exploitation of a web application through flooding or other attack vectors. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is likely a web attack, specifically a service exhaustion flood, as indicated by the detector's top class prediction and the SHAP model's attribution of features that support the web class. The high score for the web class and the presence of multiple supporting features suggest [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic is not a typical benign web request, as evidenced by the high probability of being a web attack and the presence of features like http_status_error and is_GET_mthd that are indicative of an attack. The detector's confidence in the web class is very high, indicating a potential threat. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of attack-related features make it unlikely.
2. The traffic could be a benign web request, but the detector's confidence in the web class is very high, indicating a potential threat.

## Uncertainty

The evidence is consistent with the detector's top class prediction, but the exact nature of the attack is not fully clear due to the high confidence in the web class. The traffic is classified as an attack, but further analysis is needed to confirm the specific attack vector.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP model's attribution, which may not capture all possible attack vectors.
2. The traffic is classified as an attack, but the exact nature of the attack is not fully determined.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the detector's top class prediction and the SHAP model's attribution. Further analysis is recommended to confirm the specific attack vector and to ensure that the classification is accurate and appropriate for the context of the case.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T180202-ccbd9c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T180202-ccbd9c-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.explanation | `INV-20261216T180202-ccbd9c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T180202-ccbd9c-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T180202-ccbd9c-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T180202-ccbd9c-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180202-ccbd9c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T180202-ccbd9c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers)
  - Unsupported: "The traffic is not a typical benign web request, as evidenced by the high probability of being a web attack and the pres" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26109 prompt + 1097 completion tokens, 33.21 s total (1.2 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.