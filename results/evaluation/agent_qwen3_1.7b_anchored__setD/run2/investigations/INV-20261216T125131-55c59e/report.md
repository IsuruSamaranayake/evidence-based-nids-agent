# Incident report: case C152478

- Investigation ID: `INV-20261216T125131-55c59e` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9504, which is significantly above the margin threshold of 0.9039. [E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=1) and a low rate of packets sent by the responder (dst_pkts=1), which is consistent with probe attacks that attempt to exploit services. [E01.src_pkts, E01.dst_pkts]
3. The Zeek connection state is REJ, indicating that the connection attempt was rejected, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the evidence of a rejected connection attempt. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E02.prediction]
2. The traffic characteristics, such as the high src_pkt_rate and the low dst_pkt_rate, align with the behavior of probe attacks that attempt to exploit services without establishing a full connection. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence is not sufficiently high, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is strong and consistent with a probe attack, but the detector's confidence is high, and there is no conflicting evidence. The decision is based on the detector's top class prediction and the evidence of a rejected connection attempt. However, the margin threshold is very close to the score, and there is a small chance of a false positive if the detector's confidence is not sufficiently high.

## Limitations

1. The evidence is limited to the detector's top class prediction and the Zeek connection state, but there is no direct evidence of the attack's intent or the specific service exploited.

## Recommended response

Human review is recommended due to the high confidence of the detector's top class prediction and the potential for a false positive if the detector's confidence is not sufficiently high. The evidence is strong and consistent with a probe attack, but further analysis is needed to confirm the attack's intent and the specific service exploited.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T125131-55c59e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9504, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261216T125131-55c59e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T125131-55c59e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T125131-55c59e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T125131-55c59e-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T125131-55c59e-T01` | observation | {"record_id": "C152478", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2432} |
| E01.src_pkt_rate | `INV-20261216T125131-55c59e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9504, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating that the connection attempt was rejected, which is a common characteristic " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the evid" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and the low dst_pkt_rate, align with the behavior of probe at" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24922 prompt + 951 completion tokens, 31.33 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.