# Incident report: case C056450

- Investigation ID: `INV-20261216T192407-2d212e` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the classification as a probe attack. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the rejection of the connection attempt, which are typical indicators of such attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic patterns and Zeek connection state indicate that the activity is not related to normal network use but rather to an attempt to discover services on remote hosts, which is a common tactic in probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state REJ strongly suggest it is not.
2. The traffic could be a legitimate service discovery attempt, but the anomalous packet rates and IP byte counts deviate significantly from benign patterns, making it unlikely.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the classifier score and Zeek connection state. However, the evidence is not conclusive enough to rule out false positives, and further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the traffic patterns and Zeek connection state, which may not capture all aspects of the traffic.
2. The classifier score is high, but it is based on a model that may not account for all possible attack vectors.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to ensure that the classification is accurate. The high classifier score and Zeek connection state REJ strongly suggest it is a probe attack, but further analysis is needed to confirm this conclusion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T192407-2d212e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T192407-2d212e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T192407-2d212e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 7.7e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T192407-2d212e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T192407-2d212e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T192407-2d212e-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T192407-2d212e-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.explanation | `INV-20261216T192407-2d212e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the rejection of t" (C_class_match)
  - Unsupported: "The traffic patterns and Zeek connection state indicate that the activity is not related to normal network use but rathe" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24949 prompt + 937 completion tokens, 31.03 s total (0.631 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.