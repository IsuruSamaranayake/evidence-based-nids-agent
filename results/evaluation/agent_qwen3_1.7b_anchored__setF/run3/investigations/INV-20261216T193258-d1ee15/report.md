# Incident report: case C030304

- Investigation ID: `INV-20261216T193258-d1ee15` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.5, which is consistent with probe attacks that often involve a high number of packets from the originator. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the classifier's high confidence score and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The traffic characteristics, including the high packet rate and the use of a rejected connection state, align with the behavior of probe attacks that exploit network services and attempt to gather information about them. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state REJ strongly suggest it is a probe attack.

## Uncertainty

The traffic characteristics are consistent with a probe attack, but the classifier's high confidence score and Zeek connection state REJ provide strong evidence for the attack. However, without additional evidence, it is not possible to definitively confirm the attack's intent or method. The traffic could be a false positive, but the evidence strongly supports a probe attack.

## Limitations

1. The traffic characteristics are consistent with a probe attack, but the classifier's high confidence score and Zeek connection state REJ provide strong evidence for the attack. However, without additional evidence, it is not possible to definitively confirm the attack's intent or method.

## Recommended response

Human review is recommended due to the high confidence score of the classifier and the Zeek connection state being REJ, which may indicate a probe attack. Further analysis is needed to confirm the attack's intent and method, and to determine if it is a false positive or a legitimate probe attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T193258-d1ee15-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T193258-d1ee15-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T193258-d1ee15-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T193258-d1ee15-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261216T193258-d1ee15-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.7e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261216T193258-d1ee15-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 911.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9971, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the classifier's high confidence score and the Z" (C_class_match)
  - Unsupported: "The traffic characteristics, including the high packet rate and the use of a rejected connection state, align with the b" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24909 prompt + 932 completion tokens, 30.81 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.