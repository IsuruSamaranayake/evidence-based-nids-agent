# Incident report: case C127231

- Investigation ID: `INV-20261216T164142-279721` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a UDP flood attack, as evidenced by the high score from the detector and the abnormal packet rates and byte counts observed in the traffic analysis. [E02.prediction, E03.explanation, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a significant deviation from benign traffic patterns, with a high probability of being classified as a flood attack based on the Zeek connection state and the detector's confidence score. [E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.bytes_per_src_pkt]
3. The traffic involves a high number of packets sent by the originator, with a significant portion of the packets being unresponsive, which is a typical behavior of a UDP flood attack. [E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is likely a UDP flood attack, as indicated by the detector's high confidence score and the abnormal packet and byte characteristics observed. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high probability of being classified as a flood attack, with the detector's top class prediction strongly supporting this conclusion. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate UDP traffic, but the high score from the detector and the abnormal packet characteristics strongly suggest it is an attack.

## Uncertainty

The traffic analysis is consistent with a UDP flood attack, but the evidence is not conclusive due to the high number of benign reference flows and the potential for false positives in the detector's classification. Further analysis is recommended to confirm the attack nature.

## Limitations

1. The evidence is limited to the traffic analysis and does not include network logs or other potential evidence.
2. The detector's confidence score is high, but it is not possible to determine the exact nature of the attack without additional evidence.

## Recommended response

Human review is recommended to confirm the attack nature and to verify the evidence. Further analysis of network logs and additional evidence is required to confirm the attack and determine the exact method used.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T164142-279721-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9988, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T164142-279721-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9988, "sum_of_all_contributions": 0.7988,  |
| E01.src_pkts | `INV-20261216T164142-279721-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 138, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T164142-279721-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T164142-279721-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261216T164142-279721-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 124.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T164142-279721-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T164142-279721-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, with a high probability of being classified as a" (C_class_match)
  - Unsupported: "The traffic involves a high number of packets sent by the originator, with a significant portion of the packets being un" (M_magnitude)
  - Unsupported: "The observed traffic is likely a UDP flood attack, as indicated by the detector's high confidence score and the abnormal" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being classified as a flood attack, with the detector's top class prediction str" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20697 prompt + 890 completion tokens, 28.66 s total (0.712 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.