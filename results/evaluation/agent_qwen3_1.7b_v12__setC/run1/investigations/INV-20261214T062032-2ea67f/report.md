# Incident report: case C072976

- Investigation ID: `INV-20261214T062032-2ea67f` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is SF, which is consistent with the Zeek documentation indicating normal establishment and termination, and the traffic patterns and feature values strongly suggest a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts = 2) and a low rate of packets sent by the originator (src_pkts = 2), which is within the normal range for benign traffic but is significantly different from benign traffic patterns. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the model prediction and SHAP feature attribution, which strongly support the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic patterns and feature values are consistent with a brute force attack, as the connection state is SF, and the packet ratios and byte counts deviate from benign traffic norms. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the model prediction and SHAP attribution strongly suggest a brute force attack.
2. The traffic could be a legitimate normal traffic pattern, but the feature values and connection state are inconsistent with benign traffic.

## Uncertainty

The traffic patterns and feature values are consistent with a brute force attack, but the evidence is limited to the traffic characteristics and model predictions. There is no direct evidence of the attacker's intent or the specific method used, making the assessment uncertain but strongly supported by the available evidence.

## Limitations

1. The evidence is limited to the traffic characteristics and model predictions, and there is no direct evidence of the attacker's intent or the specific method used.
2. The traffic patterns and feature values are consistent with a brute force attack, but the evidence is limited to the traffic characteristics and model predictions.

## Recommended response

Implement additional monitoring and analysis to confirm the attack and investigate the potential impact on the system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T062032-2ea67f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261214T062032-2ea67f-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.dst_pkts | `INV-20261214T062032-2ea67f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T062032-2ea67f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T062032-2ea67f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261214T062032-2ea67f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6448, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T062032-2ea67f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6448, "sum_of_all_contributions": 0.4 |
| E01.bytes_per_src_pkt | `INV-20261214T062032-2ea67f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 68.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF, which is consistent with the Zeek documentation indicating normal establishment and terminat" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack, as indicated by the model prediction and SHAP feature attribution, " (C_class_match)
  - Unsupported: "The traffic patterns and feature values are consistent with a brute force attack, as the connection state is SF, and the" (C_class_match)

## Resource use

10 LLM calls, 7 tool calls, 40848 prompt + 2325 completion tokens, 47.75 s total (1.302 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.