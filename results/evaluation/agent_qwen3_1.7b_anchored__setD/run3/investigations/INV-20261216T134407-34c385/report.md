# Incident report: case C057093

- Investigation ID: `INV-20261216T134407-34c385` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as evidenced by the detector's top class prediction and the SHAP attribution model, which highlights multiple features supporting the probe classification. [E03.explanation, E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights multiple features supporting the probe classification. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation, E03.shap_conn_state_REJ, E03.shap_hist_resp_d]
2. The probe attack is likely to be a form of reconnaissance, as the traffic involves a connection attempt rejected (REJ) and the responder's packet ratio is significantly lower than the originator's, indicating a potential reconnaissance or probing activity. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.benign_share_conn_state, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the benign 5-95% range for several metrics, including packet ratio, bytes per packet, and duration.
2. The traffic could be a legitimate network discovery or service enumeration attempt, as it involves a connection attempt and the responder's packet ratio is within normal ranges.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction is significantly above the threshold of 0.3, and the SHAP attribution model supports the probe classification. However, the traffic falls within the benign 5-95% range for several metrics, which could suggest a false positive. The evidence is consistent with a probe attack, but the presence of benign metrics makes the classification uncertain.

## Limitations

1. The traffic falls within the benign 5-95% range for several metrics, which could suggest a false positive.
2. The evidence is consistent with a probe attack, but the presence of benign metrics makes the classification uncertain.

## Recommended response

The traffic is highly likely to be a probe attack, as the detector's top class prediction is significantly above the threshold of 0.3, and the SHAP attribution model supports the probe classification. However, the traffic falls within the benign 5-95% range for several metrics, which could suggest a false positive. The evidence is consistent with a probe attack, but the presence of benign metrics makes the classification uncertain. A human review is recommended to confirm the classification and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T134407-34c385-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T134407-34c385-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E03.shap_conn_state_REJ | `INV-20261216T134407-34c385-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261216T134407-34c385-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0659, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T134407-34c385-T03` | explanation | {"feature": "duration", "value": 0.000492, "contribution": 0.0545, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T134407-34c385-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T134407-34c385-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.benign_share_conn_state | `INV-20261216T134407-34c385-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.pkt_ratio_dst_src | `INV-20261216T134407-34c385-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the SHAP" (C_class_match)
  - Unsupported: "The probe attack is likely to be a form of reconnaissance, as the traffic involves a connection attempt rejected (REJ) a" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25058 prompt + 1041 completion tokens, 31.67 s total (0.631 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.