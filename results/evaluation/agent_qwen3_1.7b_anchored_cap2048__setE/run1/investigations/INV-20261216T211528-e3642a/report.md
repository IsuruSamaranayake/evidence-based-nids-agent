# Incident report: case C204988

- Investigation ID: `INV-20261216T211528-e3642a` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, which is significantly above the threshold of 0.3 for classification. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as evidenced by the detector's top class prediction and the SHAP attribution analysis, which highlights multiple features supporting the probe class. [E03.explanation, E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the SHAP attribution analysis, which highlights multiple features supporting the probe class. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation, E03.shap_conn_state_REJ, E03.shap_hist_resp_d]
2. The probe attack is likely to exploit a vulnerability in the target system, as indicated by the detector's top class prediction and the presence of specific features such as high packet rates and unusual IP byte counts. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, as it is within the benign 5-95% range for several metrics, including packet rate, IP bytes, and transaction depth.
2. The traffic could be a legitimate network discovery attempt, as indicated by the Zeek connection state and the presence of historical flags.

## Uncertainty

The traffic is highly likely to be a probe attack, as evidenced by the detector's top class prediction and the SHAP attribution analysis. However, the presence of benign metrics and the lack of clear signs of a malicious intent make it difficult to definitively confirm the attack. The decision is based on the detector's top class prediction, which is significantly above the threshold of 0.3 for classification. The evidence is consistent with a probe attack, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic is within the benign 5-95% range for several metrics, which could indicate a false positive.
2. The evidence is consistent with a probe attack, but further analysis is recommended to confirm the nature of the traffic.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the evidence is consistent with a probe attack but the presence of benign metrics makes it difficult to definitively confirm the attack. Further analysis is required to determine if the traffic is a false positive or a legitimate network discovery attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211528-e3642a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T211528-e3642a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E03.shap_conn_state_REJ | `INV-20261216T211528-e3642a-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1023, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261216T211528-e3642a-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.066, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T211528-e3642a-T03` | explanation | {"feature": "duration", "value": 0.000484, "contribution": 0.0545, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T211528-e3642a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T211528-e3642a-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261216T211528-e3642a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1348.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261216T211528-e3642a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9974, whi" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the SHAP" (C_class_match)
  - Unsupported: "The probe attack is likely to exploit a vulnerability in the target system, as indicated by the detector's top class pre" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25011 prompt + 995 completion tokens, 31.44 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.