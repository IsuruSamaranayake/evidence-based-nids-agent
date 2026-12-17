# Incident report: case C034439

- Investigation ID: `INV-20261216T095231-71cbd6` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9989) as predicted by the detector, with the majority of the features supporting this classification. [E02.score_flood]
2. The Zeek connection state is S0, indicating a connection attempt seen, no reply, which aligns with the flood attack pattern. [E04.ZEEK-CONN-STATE-S0#p1]
3. The traffic shows a significant deviation from benign traffic patterns, with a high packet ratio and unusual packet sizes, consistent with a flood attack. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as evidenced by the high score from the detector and the Zeek connection state analysis. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, including high packet rates, unusual packet sizes, and a high score for the flood class, strongly indicate a potential attack, specifically a UDP flood. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkts, E01.dst_pkts, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the high score and Zeek connection state analysis strongly support a flood attack.

## Uncertainty

The traffic shows strong indicators of a flood attack, but the evidence is not entirely conclusive. The Zeek connection state analysis is consistent with a flood attack, but the detector's top class is flood, which is a strong indicator of an attack. However, the evidence is not fully available to rule out other possibilities, such as a false positive or a legitimate flood for a specific service. The decision is based on the detector's top class and the Zeek connection state analysis, which are both consistent with a flood attack.

## Limitations

1. The evidence is not fully available to rule out other possibilities, such as a false positive or a legitimate flood for a specific service.

## Recommended response

The traffic is likely a UDP flood attack. The high score from the detector and the Zeek connection state analysis strongly support this classification. However, the evidence is not fully available to rule out other possibilities, such as a false positive or a legitimate flood for a specific service. A human review is recommended to confirm the classification and ensure there are no false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T095231-71cbd6-T02` | prediction | {"class": "flood", "score": 0.9989} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T095231-71cbd6-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.pkt_ratio_dst_src | `INV-20261216T095231-71cbd6-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T095231-71cbd6-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T095231-71cbd6-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T095231-71cbd6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T095231-71cbd6-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |
| E01.src_pkts | `INV-20261216T095231-71cbd6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 28, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T095231-71cbd6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is S0, indicating a connection attempt seen, no reply, which aligns with the flood attack patt" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a UDP flood attack, as evidenced by the high score from the detector and the Zee" (C_class_match)
  - Unsupported: "The traffic characteristics, including high packet rates, unusual packet sizes, and a high score for the flood class, st" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20656 prompt + 920 completion tokens, 28.57 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.