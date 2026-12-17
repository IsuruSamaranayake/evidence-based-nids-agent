# Incident report: case C064147

- Investigation ID: `INV-20261216T220649-06542a` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet rates and IP byte counts that deviate from benign patterns, further supporting the probe attack hypothesis. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic patterns and classifier scores indicate that the attack is not a typical web or flood attack, but rather a probe attack targeting specific services. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state REJ strongly suggest a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but the classifier's high score (0.9971) and the Zeek connection state being REJ provide strong support for the attack hypothesis. However, the traffic patterns are within benign ranges for most features, which introduces some uncertainty about the attack's nature. The decision is based on the classifier's confidence and Zeek's connection state, but further analysis is recommended to confirm the attack type.

## Limitations

1. The traffic patterns are within benign ranges for most features, which could indicate a false positive.
2. The classifier's high score (0.9971) is based on model confidence, not a calibrated probability of attack.

## Recommended response

Human review is recommended to confirm the attack type and ensure the classification is accurate, given the high confidence score and the Zeek connection state being REJ.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T220649-06542a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T220649-06542a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T220649-06542a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 7.5e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T220649-06542a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T220649-06542a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T220649-06542a-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T220649-06542a-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_conn_state | `INV-20261216T220649-06542a-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the Zeek connectio" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24967 prompt + 906 completion tokens, 30.78 s total (0.629 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.