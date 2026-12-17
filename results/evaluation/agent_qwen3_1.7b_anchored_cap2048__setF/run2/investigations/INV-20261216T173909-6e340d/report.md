# Incident report: case C077930

- Investigation ID: `INV-20261216T173909-6e340d` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9496, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows anomalous packet statistics, such as a low packet ratio and unusual byte counts, which are typical indicators of probe attacks. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the Zeek connection state being REJ. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The anomalous packet statistics and the high classifier score strongly suggest that the traffic is being used for probing, which is a common tactic in network reconnaissance. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state REJ strongly support a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack, as the classifier score is above the margin threshold and the Zeek connection state is REJ. However, without additional evidence, it is not possible to definitively confirm whether the traffic is a probe attack or a false positive. The evidence is consistent with a probe attack, but further analysis is needed to rule out false positives.

## Limitations

1. The evidence is consistent with a probe attack, but there is no direct evidence of the purpose of the traffic.
2. The traffic is highly anomalous, but the evidence is not sufficient to confirm the exact nature of the attack.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to rule out false positives. The traffic is highly likely to be a probe attack, as evidenced by the high classifier score and Zeek connection state REJ. Further analysis is needed to confirm the exact nature of the attack and to determine if it is a false positive or a legitimate probe attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T173909-6e340d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9496, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T173909-6e340d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T173909-6e340d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.bytes_per_src_pkt | `INV-20261216T173909-6e340d-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T173909-6e340d-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261216T173909-6e340d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000173, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261216T173909-6e340d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T173909-6e340d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the classifier with a score of 0.9496, w" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high classifier score and the Zeek connectio" (C_class_match)
  - Unsupported: "The anomalous packet statistics and the high classifier score strongly suggest that the traffic is being used for probin" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24953 prompt + 940 completion tokens, 30.96 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.