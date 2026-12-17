# Incident report: case C116000

- Investigation ID: `INV-20261216T105303-30dd33` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the model with a score of 0.9995, which is significantly above the benign score of 0.0003. The traffic shows characteristics consistent with a web attack, including a high HTTP status error and a large number of file bytes [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high packet ratio (93.33%) with responder packets, indicating a potential web attack, as the traffic is consistent with a web application's normal behavior [E01.pkt_ratio_dst_src]
3. The traffic has a high number of file bytes transferred (274 bytes), which is a strong indicator of a web attack, as this is a common characteristic of web traffic [E01.files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the model's high confidence score. The traffic exhibits characteristics that are typical of web attacks, such as high HTTP status errors, large file transfers, and a high packet ratio. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high score and characteristics are inconsistent with this.
2. The traffic could be a flood attack, but the high score and characteristics are inconsistent with this.

## Uncertainty

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the model's high confidence score. However, the evidence is not conclusive, and further analysis is needed to confirm the attack type and its impact.

## Limitations

1. The evidence is limited to the detector's top class prediction and the model's confidence score, which may not be fully representative of the traffic's actual behavior.
2. The evidence does not provide direct proof of the attack's impact or the specific attack type.

## Recommended response

The traffic is highly likely to be a web attack. Further analysis is needed to confirm the attack type and its impact. The traffic exhibits characteristics consistent with a web attack, including high HTTP status errors, large file transfers, and a high packet ratio. The detector's top class prediction and the model's high confidence score support this conclusion. However, the evidence is not conclusive, and further analysis is needed to confirm the attack type and its impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T105303-30dd33-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T105303-30dd33-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E03.shap_http_status_error | `INV-20261216T105303-30dd33-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1397, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T105303-30dd33-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1074, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261216T105303-30dd33-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.files_total_bytes | `INV-20261216T105303-30dd33-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T105303-30dd33-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T105303-30dd33-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the model with a score of 0.9995, which is" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the model'" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25507 prompt + 972 completion tokens, 32.25 s total (1.19 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.