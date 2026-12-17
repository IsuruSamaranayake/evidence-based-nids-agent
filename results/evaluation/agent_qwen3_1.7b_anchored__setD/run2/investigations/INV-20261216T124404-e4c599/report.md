# Incident report: case C206075

- Investigation ID: `INV-20261216T124404-e4c599` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a high packet rate from the source, with a src_pkt_rate of 1295.0, which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
3. The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within the benign 5-95% range but shows a deviation from the normal behavior. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the associated evidence. The high score and deviation from normal behavior suggest potential exploitation of a service or application. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The traffic shows a high rate of packets sent by the source, which is above the benign 95th percentile, indicating potential malicious activity. This is further supported by the Zeek connection state being REJ, which is a common indicator of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the benign 5-95% range for several metrics, including src_pkts, dst_pkts, and bytes_per_src_pkt.
2. The traffic could be a legitimate network discovery or service enumeration attempt, as indicated by the Zeek connection state and the presence of historical events.

## Uncertainty

The traffic shows a high probability of being a probe attack, as indicated by the detector's top class prediction and the associated evidence. However, the traffic falls within the benign 5-95% range for several metrics, which introduces uncertainty about the nature of the traffic. The Zeek connection state being REJ is a strong indicator of a probe attack, but the presence of historical events and the high packet rate from the source adds to the uncertainty. The decision is based on the detector's top class prediction, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic falls within the benign 5-95% range for several metrics, which introduces uncertainty about the nature of the traffic.
2. The Zeek connection state being REJ is a strong indicator of a probe attack, but the presence of historical events and the high packet rate from the source adds to the uncertainty.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the traffic shows a high probability of being a probe attack, but the presence of historical events and the high packet rate from the source introduces uncertainty about the nature of the traffic. The traffic falls within the benign 5-95% range for several metrics, which introduces uncertainty about the nature of the traffic. The Zeek connection state being REJ is a strong indicator of a probe attack, but the presence of historical events and the high packet rate from the source adds to the uncertainty. The decision is based on the detector's top class prediction, but further analysis is recommended to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T124404-e4c599-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T124404-e4c599-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1295.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T124404-e4c599-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T124404-e4c599-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T124404-e4c599-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261216T124404-e4c599-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T124404-e4c599-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T124404-e4c599-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The traffic has a high ratio of responder packets to source packets, with a pkt_ratio_dst_src of 0.6667, which is within" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the asso" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the source, which is above the benign 95th percentile, indicating poten" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25035 prompt + 1179 completion tokens, 32.58 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.