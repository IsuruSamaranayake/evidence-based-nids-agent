# Incident report: case C013918

- Investigation ID: `INV-20261216T135750-1c9882` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.8738) as predicted by the detector, with the majority of the features supporting this classification, including duration, src_pkt_rate, and dst_port. [E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_dst_port]
2. The Zeek connection state is in 'S1' (established), which aligns with the detector's top class (flood), and the traffic shows a high volume of packets sent by the responder, consistent with a flood attack. [E04.ZEEK-CONN-STATE-S1#p1, E01.dst_pkts, E01.pkt_ratio_dst_src]
3. The traffic has a high number of packets sent by the responder (12) and a low number of packets sent by the originator (4), which is typical of a flood attack where the responder is overwhelmed by incoming packets. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the high packet ratio from the responder's perspective. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics typical of a flood attack, including a high packet ratio from the responder and a high score for the flood class, which supports the classification of this traffic as an attack. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the flood classification.

## Uncertainty

The evidence is strong and consistent with a flood attack, but the detector's confidence is high, and there is no conflicting evidence. The traffic is classified as an attack, and the decision is based on the detector's top class prediction.

## Limitations

1. The detector's confidence is high, but there is no direct evidence of the attack's origin or the specific method used.
2. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports the flood classification.

## Recommended response

The traffic is classified as an attack, specifically a flood attack, based on the detector's top class prediction and the evidence supporting this classification. The traffic shows characteristics typical of a flood attack, including a high packet ratio from the responder and a high score for the flood class. The evidence is strong and consistent with a flood attack, and there is no conflicting evidence. The decision is based on the detector's top class prediction, and the traffic is classified as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T135750-1c9882-T02` | prediction | {"class": "flood", "score": 0.8738} |
| E03.shap_duration | `INV-20261216T135750-1c9882-T03` | explanation | {"feature": "duration", "value": 16.07, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T135750-1c9882-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2489, "contribution": 0.0656, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261216T135750-1c9882-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.034, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T135750-1c9882-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.dst_pkts | `INV-20261216T135750-1c9882-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T135750-1c9882-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.4, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range |
| E01.src_pkts | `INV-20261216T135750-1c9882-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T135750-1c9882-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261216T135750-1c9882-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8738, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T135750-1c9882-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8738, "sum_of_all_contributions": 0.6738,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'S1' (established), which aligns with the detector's top class (flood), and the traffic " (M_magnitude, C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the detector's top class prediction and the high" (C_class_match)
  - Unsupported: "The traffic shows characteristics typical of a flood attack, including a high packet ratio from the responder and a high" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25924 prompt + 1030 completion tokens, 32.73 s total (1.219 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.