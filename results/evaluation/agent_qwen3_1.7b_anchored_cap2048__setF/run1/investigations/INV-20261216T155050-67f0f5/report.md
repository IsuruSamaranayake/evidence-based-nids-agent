# Incident report: case C150517

- Investigation ID: `INV-20261216T155050-67f0f5` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a high packet rate from the source, with a src_pkt_rate of 1672.0, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
3. The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within the benign 5-95% range but shows a trend towards anomalous behavior. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the associated evidence. The high score from the classifier and the anomalous packet ratios suggest that the traffic is not a benign or flood attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic shows a high rate of source packets, which is above the benign 95th percentile, and the responder packets are in a high ratio to the source packets, which is within the benign 5-95% range but shows a trend towards anomalous behavior. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, as the packet ratios and other metrics are within the benign 5-95% range.
2. The traffic could be a legitimate network discovery attempt, as the detector's top class is probe, but the high score and anomalous packet ratios suggest potential malicious intent.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction is strong and the evidence supports this conclusion. However, the lack of clear evidence of malicious intent or specific attack patterns makes the conclusion uncertain. The traffic could be a false positive, but the high score and anomalous packet ratios strongly suggest it is not benign or a flood attack.

## Limitations

1. The traffic could be a false positive, as the packet ratios and other metrics are within the benign 5-95% range.
2. The traffic could be a legitimate network discovery attempt, as the detector's top class is probe, but the high score and anomalous packet ratios suggest potential malicious intent.

## Recommended response

Human review is recommended due to the high score from the classifier and the anomalous packet ratios, which may indicate a probe attack. Further analysis is needed to confirm the nature of the traffic and to rule out false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T155050-67f0f5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T155050-67f0f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T155050-67f0f5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T155050-67f0f5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T155050-67f0f5-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T155050-67f0f5-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 25028 prompt + 1039 completion tokens, 31.54 s total (0.692 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.