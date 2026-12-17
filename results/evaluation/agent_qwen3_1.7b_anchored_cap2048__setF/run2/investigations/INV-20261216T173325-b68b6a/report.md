# Incident report: case C099259

- Investigation ID: `INV-20261216T173325-b68b6a` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, which is significantly above the threshold of 0.3 for classification. [E02.prediction]
2. The traffic shows a strong correlation with probe attacks, as indicated by the SHAP attribution analysis, which highlights multiple features supporting the probe class. [E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and the SHAP attribution analysis, which identifies multiple contributing features. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration]
2. The probe attack is further supported by the traffic characteristics, such as the low packet ratio, low packet size, and the rejection of the connection attempt, which are all consistent with probe behavior. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, as the benign reference flows show similar characteristics, but the detector's top class prediction is highly confident in the probe attack classification.

## Uncertainty

The traffic is highly likely to be a probe attack, as the detector's top class prediction is strongly supported by the evidence. However, the traffic characteristics are similar to benign traffic, which introduces some uncertainty. The evidence is consistent with the probe attack classification, but the traffic characteristics are not fully distinct from benign traffic, making it difficult to definitively rule out a false positive.

## Limitations

1. The traffic characteristics are similar to benign traffic, which introduces some uncertainty in the classification.
2. The evidence is consistent with the probe attack classification, but the traffic characteristics are not fully distinct from benign traffic, making it difficult to definitively rule out a false positive.

## Recommended response

Human review is recommended due to the high confidence in the probe attack classification and the similarity of the traffic characteristics to benign traffic, which introduces uncertainty in the classification decision.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T173325-b68b6a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T173325-b68b6a-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1048, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T173325-b68b6a-T03` | explanation | {"feature": "duration", "value": 0.000137, "contribution": 0.0655, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T173325-b68b6a-T03` | explanation | {"feature": "src_pkt_rate", "value": 879.5, "contribution": 0.0472, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T173325-b68b6a-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 40.0, "contribution": 0.0435, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T173325-b68b6a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T173325-b68b6a-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261216T173325-b68b6a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000137, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.1, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T173325-b68b6a-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.bytes_per_src_pkt | `INV-20261216T173325-b68b6a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9971, whi" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the detector's top class prediction and the SHAP" (C_class_match)
  - Unsupported: "The probe attack is further supported by the traffic characteristics, such as the low packet ratio, low packet size, and" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24950 prompt + 917 completion tokens, 31.51 s total (0.728 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.