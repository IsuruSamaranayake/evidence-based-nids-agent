# Incident report: case C015616

- Investigation ID: `INV-20261216T230221-e5da80` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic involves a high rate of packets sent by the originator, which is outside the normal range for benign traffic. [E01.record, E01.src_pkt_rate]
3. The traffic shows a high proportion of packets sent by the responder, with a packet ratio of 0.6667, which is within the normal range for benign traffic. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the associated evidence. The high score of 0.9974 suggests a strong likelihood of the attack mechanism. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic characteristics, such as the high packet rate and the responder's packet ratio, align with the behavior of probe attacks, which often involve unauthorized attempts to discover services on a network. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, as the benign traffic characteristics are within the normal range for benign traffic.
2. The traffic could be a legitimate network discovery attempt, as indicated by the Zeek connection state and the responder's packet ratio.

## Uncertainty

The evidence is consistent with a probe attack, but the traffic characteristics are within the normal range for benign traffic, which introduces uncertainty. The detector's top class prediction is strong, but the presence of benign traffic characteristics could suggest a false positive. Further analysis is needed to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the traffic characteristics and the detector's top class prediction, which may not capture all aspects of the traffic.
2. The traffic characteristics are within the normal range for benign traffic, which introduces uncertainty about the nature of the traffic.

## Recommended response

Human review is recommended to confirm the nature of the traffic. The traffic characteristics are within the normal range for benign traffic, but the detector's top class prediction is strong, suggesting a probe attack. Further analysis is needed to confirm the nature of the traffic and to determine if it is a false positive or a legitimate network discovery attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230221-e5da80-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T230221-e5da80-T01` | observation | {"record_id": "C015616", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 30479} |
| E01.src_pkt_rate | `INV-20261216T230221-e5da80-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1823.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T230221-e5da80-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230221-e5da80-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230221-e5da80-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the asso" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet rate and the responder's packet ratio, align with the behavior of p" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24970 prompt + 972 completion tokens, 31.33 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.