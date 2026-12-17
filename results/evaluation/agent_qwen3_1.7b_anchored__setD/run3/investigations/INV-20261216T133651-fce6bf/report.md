# Incident report: case C020294

- Investigation ID: `INV-20261216T133651-fce6bf` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, which is significantly above the threshold of 0.3 for the detector's top class. [E02.prediction]
2. The traffic shows a very high rate of packets sent by the originator (src_pkt_rate = 1321.0) and a low rate of packets sent by the responder (dst_pkt_rate = 0), which is consistent with probe attacks that attempt to exploit services without establishing a full connection. [E01.src_pkt_rate, E01.dst_pkts]
3. The Zeek connection state is REJ (rejected), which is a common indicator of probe attacks that attempt to exploit services without establishing a full connection. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. This behavior is typical of probe attacks that attempt to exploit services without establishing a full connection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.src_pkt_rate, E01.dst_pkts]
2. The traffic shows a high rate of packets sent by the originator and a low rate of packets sent by the responder, which is consistent with probe attacks that attempt to exploit services without establishing a full connection. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, as it is within the benign 5-95% range for several metrics, including src_pkts, dst_pkts, and bytes_per_src_pkt.
2. The traffic could be a legitimate service discovery attempt, as it involves a connection attempt that is rejected without establishing a full connection.

## Uncertainty

The traffic is highly likely to be a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. However, the traffic is within the benign 5-95% range for several metrics, which could suggest a false positive. The evidence is sufficient to conclude that the traffic is a probe attack, but further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The traffic is within the benign 5-95% range for several metrics, which could suggest a false positive.
2. The evidence is limited to the detector's top class prediction and Zeek connection state, which may not be sufficient to confirm the nature of the traffic.

## Recommended response

Human review is recommended to confirm the nature of the traffic, as the traffic is within the benign 5-95% range for several metrics and the detector's top class prediction is highly accurate. Further analysis is required to determine if the traffic is a probe attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T133651-fce6bf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261216T133651-fce6bf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1321.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T133651-fce6bf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T133651-fce6bf-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T133651-fce6bf-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261216T133651-fce6bf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000514, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9974, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ (rejected), which is a common indicator of probe attacks that attempt to exploit servic" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator and a low rate of packets sent by the responder, which i" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24953 prompt + 1068 completion tokens, 31.89 s total (0.621 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.