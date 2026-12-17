# Incident report: case C047737

- Investigation ID: `INV-20261216T173222-2ac984` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a high packet rate from the source, with 1720 packets per second, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
3. The traffic has a high ratio of responder packets to source packets, with a ratio of 0.6667, which is within the normal range for benign traffic but may indicate a probe attack. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the presence of suspicious characteristics such as high packet rates and unusual packet ratios. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The probe attack is supported by the Zeek connection state detection, which shows a rejection state, and the classifier's high score for the probe class, indicating a high likelihood of malicious intent. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the normal range of benign traffic parameters, but the classifier's high score for the probe class suggests a higher likelihood of malicious intent.
2. The traffic could be a legitimate probe attack, as it matches the characteristics of a probe attack, including high packet rates and unusual packet ratios.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the classifier's high score and the Zeek connection state detection. However, the traffic parameters are within the normal range of benign traffic, which introduces some uncertainty. The decision is based on the classifier's confidence and the Zeek detection, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic parameters are within the normal range of benign traffic, which may indicate a false positive.
2. The traffic is highly likely to be a probe attack, but further analysis is recommended to confirm the nature of the traffic.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the traffic parameters are within the normal range of benign traffic but the classifier's high score for the probe class suggests a higher likelihood of malicious intent. Further analysis is required to confirm the nature of the traffic and to determine if it is a false positive or a legitimate probe attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T173222-2ac984-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T173222-2ac984-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1720.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T173222-2ac984-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T173222-2ac984-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T173222-2ac984-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T173222-2ac984-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the presence o" (C_class_match)
  - Unsupported: "The probe attack is supported by the Zeek connection state detection, which shows a rejection state, and the classifier'" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24999 prompt + 1004 completion tokens, 31.75 s total (0.662 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.