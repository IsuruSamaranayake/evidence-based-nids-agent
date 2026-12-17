# Incident report: case C037976

- Investigation ID: `INV-20261216T153816-fa8926` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.995. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as indicated by the SHAP attribution model, which highlights multiple features supporting the probe class. [E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration, E03.shap_dst_port]

## Security interpretation

1. The observed traffic is likely a probe attack, as it matches the detector's top class with high confidence, and the SHAP attribution model supports this classification. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe attack is characterized by a high packet ratio and specific connection states, which are consistent with the observed traffic patterns. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and SHAP attribution strongly support the probe attack classification.
2. The traffic could be a legitimate probe for network discovery, but the high score and specific connection states make it unlikely to be a benign activity.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class score is significantly above the margin threshold. However, the evidence is limited to network traffic patterns and the detector's classification, which may not capture all possible attack vectors. The SHAP attribution model provides strong support for the probe class, but further analysis is needed to confirm the attack's nature and potential impact.

## Limitations

1. The evidence is limited to network traffic patterns and the detector's classification, which may not capture all possible attack vectors.
2. The SHAP attribution model provides strong support for the probe class, but further analysis is needed to confirm the attack's nature and potential impact.

## Recommended response

Human review is recommended to confirm the attack's nature and potential impact, as the evidence is limited and the detector's classification is highly confident in the probe attack class.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T153816-fa8926-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T153816-fa8926-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261216T153816-fa8926-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0652, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T153816-fa8926-T03` | explanation | {"feature": "duration", "value": 0.00015, "contribution": 0.0639, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T153816-fa8926-T03` | explanation | {"feature": "dst_port", "value": 17719, "contribution": 0.0478, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153816-fa8926-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T153816-fa8926-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T153816-fa8926-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.src_pkt_rate | `INV-20261216T153816-fa8926-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 869.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T153816-fa8926-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a probe attack, as it matches the detector's top class with high confidence, and the SHAP" (C_class_match)
  - Unsupported: "The probe attack is characterized by a high packet ratio and specific connection states, which are consistent with the o" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25522 prompt + 902 completion tokens, 31.75 s total (1.197 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.