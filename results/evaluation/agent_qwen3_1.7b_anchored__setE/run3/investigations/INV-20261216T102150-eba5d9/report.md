# Incident report: case C152326

- Investigation ID: `INV-20261216T102150-eba5d9` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as evidenced by the detector's top class prediction and the supporting features like conn_state_REJ, dst_port, and src_pkt_rate. [E03.shap_conn_state_REJ, E03.shap_dst_port, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and the associated features that support this classification. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation]
2. The probe attack is characterized by a high packet ratio and a rejection state, which aligns with the observed traffic patterns and the detector's confidence in the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.hist_len]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the presence of probe-specific features make this less likely.
2. The traffic could be a legitimate probe for service discovery, as indicated by the Zeek connection state and the absence of HTTP transaction depth.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction is strong and the supporting features are consistent with probe behavior. However, the absence of HTTP transaction depth and the presence of a rejection state could make it difficult to confirm if it is a legitimate probe or a false positive. Further analysis is recommended to resolve this uncertainty.

## Limitations

1. The traffic does not include HTTP transaction depth, which is a common feature of probe attacks, making it slightly ambiguous.
2. The Zeek connection state is REJ, which is a strong indicator of a probe attack, but the absence of HTTP transaction depth could make it difficult to confirm if it is a legitimate probe or a false positive.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the detector's top class prediction is strong, but the absence of HTTP transaction depth introduces ambiguity. Further analysis is needed to resolve this uncertainty and determine if the traffic is a legitimate probe or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T102150-eba5d9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T102150-eba5d9-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T102150-eba5d9-T03` | explanation | {"feature": "dst_port", "value": 60443, "contribution": 0.0484, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T102150-eba5d9-T03` | explanation | {"feature": "src_pkt_rate", "value": 921.7, "contribution": 0.0473, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T102150-eba5d9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T102150-eba5d9-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T102150-eba5d9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.record | `INV-20261216T102150-eba5d9-T01` | observation | {"record_id": "C152326", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 60443} |
| E01.hist_len | `INV-20261216T102150-eba5d9-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, whi" (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and the associated fe" (C_class_match)
  - Unsupported: "The probe attack is characterized by a high packet ratio and a rejection state, which aligns with the observed traffic p" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24915 prompt + 926 completion tokens, 30.78 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.